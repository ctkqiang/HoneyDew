/* SPDX-License-Identifier: MIT */
#include "../include/alerts.h"

#include "../include/dispatcher.h"
#include "../include/json.h"
#include "../include/logger.h"
#include "../include/platform.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <sys/select.h>
#include <unistd.h>
#endif

#define ALERT_QUEUE_SIZE 256

typedef struct {
  audit_record_t record;
} alert_item_t;

static struct {
  int initialized;
  int webhook_enabled;
  char webhook_url[HD_MAX_PATH];
  char webhook_token[256];
  hd_severity webhook_min_severity;
  char syslog_host[HD_MAX_ADDRESS];
  int syslog_port;
  hd_severity syslog_min_severity;
  hd_socket_t syslog_socket;
  char device_name[64];

  alert_item_t queue[ALERT_QUEUE_SIZE];
  size_t head;
  size_t tail;
  size_t count;
  int running;
  hd_mutex_t mutex;
  hd_cond_t cond;
  hd_thread_t worker;
} g_alerts;

static int syslog_severity(audit_severity severity) {
  switch (severity) {
  case AUDIT_SEVERITY_LOW:
    return 6; /* info */
  case AUDIT_SEVERITY_MEDIUM:
    return 5; /* notice */
  case AUDIT_SEVERITY_HIGH:
    return 4; /* warning */
  case AUDIT_SEVERITY_CRITICAL:
    return 2; /* critical */
  default:
    return 6;
  }
}

static void send_syslog(const audit_record_t *record) {
  char timestamp[64];
  char message[4096];
  struct addrinfo hints;
  struct addrinfo *result = NULL;
  char port_text[16];
  int priority = 16 * 8 + syslog_severity(record->severity);

  if (!hd_socket_valid(g_alerts.syslog_socket)) {
    return;
  }

  hd_format_iso8601(record->timestamp_ms, timestamp, sizeof(timestamp));
  snprintf(port_text, sizeof(port_text), "%d", g_alerts.syslog_port);

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  if (getaddrinfo(g_alerts.syslog_host, port_text, &hints, &result) != 0) {
    return;
  }

  char clean_details[AUDIT_MAX_DETAIL_LEN];
  char clean_user[AUDIT_MAX_USER_LEN];
  snprintf(clean_details, sizeof(clean_details), "%s", record->details);
  snprintf(clean_user, sizeof(clean_user), "%s", record->username);
  for (size_t i = 0; clean_details[i]; i++) {
    if (clean_details[i] == '\r' || clean_details[i] == '\n') {
      clean_details[i] = ' ';
    }
  }
  for (size_t i = 0; clean_user[i]; i++) {
    if (clean_user[i] == '\r' || clean_user[i] == '\n') {
      clean_user[i] = ' ';
    }
  }

  snprintf(message, sizeof(message),
           "<%d>1 %s %s honeydew %d - - event=%s severity=%s protocol=%s "
           "src=%s:%d session=%s user=%s detail=\"%s\"",
           priority, timestamp, g_alerts.device_name, (int)hd_getpid(),
           audit_event_name(record->event_type),
           audit_severity_name(record->severity),
           protocol_display_name((protocol_type)record->protocol),
           record->source_ip, record->source_port, record->session_id,
           clean_user, clean_details);

  for (struct addrinfo *address = result; address; address = address->ai_next) {
    if (sendto(g_alerts.syslog_socket, message, (int)strlen(message), 0,
               address->ai_addr, (socklen_t)address->ai_addrlen) >= 0) {
      break;
    }
  }
  freeaddrinfo(result);
}

static hd_socket_t connect_with_timeout(const char *host, int port, int timeout_ms) {
  char port_text[16];
  struct addrinfo hints;
  struct addrinfo *result = NULL;
  hd_socket_t socket_fd = HD_INVALID_SOCKET;

  snprintf(port_text, sizeof(port_text), "%d", port);
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;

  if (getaddrinfo(host, port_text, &hints, &result) != 0) {
    return HD_INVALID_SOCKET;
  }

  for (struct addrinfo *address = result; address; address = address->ai_next) {
    socket_fd = (hd_socket_t)socket(address->ai_family, address->ai_socktype,
                                    address->ai_protocol);
    if (!hd_socket_valid(socket_fd)) {
      continue;
    }

    hd_set_nonblocking(socket_fd, 1);
    int rc = connect(socket_fd, address->ai_addr, (socklen_t)address->ai_addrlen);
    if (rc != 0) {
      fd_set write_set;
      struct timeval timeout;
      FD_ZERO(&write_set);
      FD_SET(socket_fd, &write_set);
      timeout.tv_sec = timeout_ms / 1000;
      timeout.tv_usec = (timeout_ms % 1000) * 1000;
      int selected = select((int)socket_fd + 1, NULL, &write_set, NULL, &timeout);
      if (selected <= 0) {
        hd_socket_close(socket_fd);
        socket_fd = HD_INVALID_SOCKET;
        continue;
      }
      int error = 0;
      socklen_t error_length = sizeof(error);
      if (getsockopt(socket_fd, SOL_SOCKET, SO_ERROR, (char *)&error,
                     &error_length) != 0 ||
          error != 0) {
        hd_socket_close(socket_fd);
        socket_fd = HD_INVALID_SOCKET;
        continue;
      }
    }
    hd_set_nonblocking(socket_fd, 0);
    hd_set_timeouts(socket_fd, timeout_ms, timeout_ms);
    break;
  }

  freeaddrinfo(result);
  return socket_fd;
}

static void post_webhook(const audit_record_t *record) {
  char host[256];
  char path[512];
  const char *cursor;
  int port = 80;
  char body[8192];
  char escaped_detail[AUDIT_MAX_DETAIL_LEN * 2];
  char escaped_user[AUDIT_MAX_USER_LEN * 2];
  char timestamp[64];

  if (!g_alerts.webhook_enabled) {
    return;
  }

  cursor = g_alerts.webhook_url;
  if (strncmp(cursor, "http://", 7) != 0) {
    return;
  }
  cursor += 7;

  const char *slash = strchr(cursor, '/');
  size_t host_length = slash ? (size_t)(slash - cursor) : strlen(cursor);
  if (host_length >= sizeof(host)) {
    return;
  }
  memcpy(host, cursor, host_length);
  host[host_length] = '\0';
  snprintf(path, sizeof(path), "%s", slash ? slash : "/");

  char *colon = strrchr(host, ':');
  if (colon && strchr(host, ']') == NULL) {
    *colon = '\0';
    port = atoi(colon + 1);
  } else if (colon && colon > host && colon[-1] == ']') {
    *colon = '\0';
    port = atoi(colon + 1);
    if (host[0] == '[') {
      memmove(host, host + 1, strlen(host));
      host[strlen(host) - 1] = '\0';
    }
  }

  hd_format_iso8601(record->timestamp_ms, timestamp, sizeof(timestamp));
  json_escape(record->details, escaped_detail, sizeof(escaped_detail));
  json_escape(record->username, escaped_user, sizeof(escaped_user));

  int body_length = snprintf(
      body, sizeof(body),
      "{\"event\":\"%s\",\"severity\":\"%s\",\"protocol\":\"%s\","
      "\"src_ip\":\"%s\",\"src_port\":%d,\"session\":\"%s\","
      "\"user\":\"%s\",\"detail\":\"%s\",\"ts\":\"%s\",\"device\":\"%s\"}",
      audit_event_name(record->event_type),
      audit_severity_name(record->severity),
      protocol_display_name((protocol_type)record->protocol), record->source_ip,
      record->source_port, record->session_id, escaped_user, escaped_detail,
      timestamp, g_alerts.device_name);
  if (body_length < 0 || (size_t)body_length >= sizeof(body)) {
    return;
  }

  hd_socket_t socket_fd = connect_with_timeout(host, port, 5000);
  if (!hd_socket_valid(socket_fd)) {
    UTILITIES_LOG_WARN("webhook connection to %s:%d failed: %s", host, port,
                       hd_socket_error());
    return;
  }

  char request[16384];
  char authorization[320] = "";
  if (g_alerts.webhook_token[0]) {
    snprintf(authorization, sizeof(authorization),
             "Authorization: Bearer %s\r\n", g_alerts.webhook_token);
  }

  int request_length = snprintf(
      request, sizeof(request),
      "POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: HoneyDew/%s\r\n"
      "Content-Type: application/json\r\nContent-Length: %d\r\n"
      "X-Honeydew-Event: %s\r\nX-Honeydew-Severity: %s\r\n"
      "Connection: close\r\n%s\r\n%s",
      path, host, UTILITIES_VERSION, body_length,
      audit_event_name(record->event_type),
      audit_severity_name(record->severity), authorization, body);

  if (request_length < 0 || (size_t)request_length >= sizeof(request)) {
    hd_socket_close(socket_fd);
    return;
  }

  if (hd_send_all(socket_fd, request, (size_t)request_length) < 0) {
    UTILITIES_LOG_WARN("webhook send failed: %s", hd_socket_error());
  } else {
    char response[512];
    hd_recv(socket_fd, response, sizeof(response) - 1);
  }

  hd_socket_close(socket_fd);
}

static void *webhook_worker(void *argument) {
  (void)argument;
  for (;;) {
    hd_mutex_lock(&g_alerts.mutex);
    while (g_alerts.count == 0 && g_alerts.running) {
      hd_cond_wait(&g_alerts.cond, &g_alerts.mutex, 1000);
    }
    if (!g_alerts.running && g_alerts.count == 0) {
      hd_mutex_unlock(&g_alerts.mutex);
      break;
    }

    alert_item_t item = g_alerts.queue[g_alerts.tail];
    g_alerts.tail = (g_alerts.tail + 1) % ALERT_QUEUE_SIZE;
    g_alerts.count--;
    hd_mutex_unlock(&g_alerts.mutex);

    post_webhook(&item.record);
  }
  return NULL;
}

int alerts_init(const honeydew_config_t *config) {
  memset(&g_alerts, 0, sizeof(g_alerts));
  if (!config) {
    return 0;
  }

  snprintf(g_alerts.webhook_url, sizeof(g_alerts.webhook_url), "%s",
           config->webhook_url);
  snprintf(g_alerts.webhook_token, sizeof(g_alerts.webhook_token), "%s",
           config->webhook_token);
  g_alerts.webhook_min_severity = config->webhook_min_severity;
  snprintf(g_alerts.syslog_host, sizeof(g_alerts.syslog_host), "%s",
           config->syslog_host);
  g_alerts.syslog_port = config->syslog_port;
  g_alerts.syslog_min_severity = config->syslog_min_severity;
  snprintf(g_alerts.device_name, sizeof(g_alerts.device_name), "%s",
           config->device_name);
  g_alerts.syslog_socket = HD_INVALID_SOCKET;
  g_alerts.webhook_enabled = g_alerts.webhook_url[0] != '\0';

  if (g_alerts.syslog_host[0]) {
    char port_text[16];
    snprintf(port_text, sizeof(port_text), "%d", g_alerts.syslog_port);
    struct addrinfo hints;
    struct addrinfo *result = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(g_alerts.syslog_host, port_text, &hints, &result) == 0) {
      g_alerts.syslog_socket =
          (hd_socket_t)socket(result->ai_family, result->ai_socktype,
                              result->ai_protocol);
      freeaddrinfo(result);
    }
    if (!hd_socket_valid(g_alerts.syslog_socket)) {
      UTILITIES_LOG_WARN("syslog alerting disabled: cannot resolve %s",
                         g_alerts.syslog_host);
      g_alerts.syslog_host[0] = '\0';
    }
  }

  if (!g_alerts.webhook_enabled) {
    g_alerts.initialized = 1;
    return 0;
  }

  if (hd_mutex_init(&g_alerts.mutex) != 0) {
    return -1;
  }
  if (hd_cond_init(&g_alerts.cond) != 0) {
    hd_mutex_destroy(&g_alerts.mutex);
    return -1;
  }
  g_alerts.running = 1;
  if (hd_thread_create(&g_alerts.worker, webhook_worker, NULL) != 0) {
    UTILITIES_LOG_ERROR("cannot start webhook worker");
    hd_cond_destroy(&g_alerts.cond);
    hd_mutex_destroy(&g_alerts.mutex);
    return -1;
  }

  UTILITIES_LOG_INFO("webhook alerting enabled: %s (min severity %s)",
                     g_alerts.webhook_url,
                     audit_severity_name((audit_severity)g_alerts.webhook_min_severity));
  g_alerts.initialized = 1;
  return 0;
}

void alerts_publish(const audit_record_t *record) {
  if (!g_alerts.initialized || !record) {
    return;
  }

  if (g_alerts.syslog_host[0] &&
      record->severity >= (audit_severity)g_alerts.syslog_min_severity) {
    send_syslog(record);
  }

  if (!g_alerts.webhook_enabled ||
      record->severity < (audit_severity)g_alerts.webhook_min_severity) {
    return;
  }

  hd_mutex_lock(&g_alerts.mutex);
  if (g_alerts.count >= ALERT_QUEUE_SIZE) {
    hd_mutex_unlock(&g_alerts.mutex);
    return;
  }
  g_alerts.queue[g_alerts.head].record = *record;
  g_alerts.head = (g_alerts.head + 1) % ALERT_QUEUE_SIZE;
  g_alerts.count++;
  hd_cond_signal(&g_alerts.cond);
  hd_mutex_unlock(&g_alerts.mutex);
}

void alerts_shutdown(void) {
  if (!g_alerts.initialized) {
    return;
  }

  if (g_alerts.webhook_enabled) {
    hd_mutex_lock(&g_alerts.mutex);
    g_alerts.running = 0;
    hd_cond_signal(&g_alerts.cond);
    hd_mutex_unlock(&g_alerts.mutex);
    hd_thread_join(g_alerts.worker);
    hd_cond_destroy(&g_alerts.cond);
    hd_mutex_destroy(&g_alerts.mutex);
  }

  if (hd_socket_valid(g_alerts.syslog_socket)) {
    hd_socket_close(g_alerts.syslog_socket);
    g_alerts.syslog_socket = HD_INVALID_SOCKET;
  }
  g_alerts.initialized = 0;
}
