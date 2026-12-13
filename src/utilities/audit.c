/* SPDX-License-Identifier: MIT */
#include "../include/audit.h"
#include "../include/alerts.h"
#include "../include/dispatcher.h"
#include "../include/json.h"
#include "../include/logger.h"
#include "../include/platform.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#endif

audit_trail_t g_audit;

const char *audit_event_name(audit_event_type type) {
  switch (type) {
  case AUDIT_EVENT_CONNECTION:
    return "connection";
  case AUDIT_EVENT_DISCONNECTION:
    return "disconnection";
  case AUDIT_EVENT_AUTH_ATTEMPT:
    return "auth_attempt";
  case AUDIT_EVENT_AUTH_SUCCESS:
    return "auth_success";
  case AUDIT_EVENT_AUTH_FAILURE:
    return "auth_failure";
  case AUDIT_EVENT_COMMAND:
    return "command";
  case AUDIT_EVENT_FILE_ACCESS:
    return "file_access";
  case AUDIT_EVENT_FILE_MODIFY:
    return "file_modify";
  case AUDIT_EVENT_DATA_EXFIL:
    return "data_exfil";
  case AUDIT_EVENT_SCAN_PROBE:
    return "scan_probe";
  case AUDIT_EVENT_EXPLOIT_ATTEMPT:
    return "exploit_attempt";
  case AUDIT_EVENT_PROTOCOL_ERROR:
    return "protocol_error";
  case AUDIT_EVENT_CANARY:
    return "canary";
  default:
    return "unknown";
  }
}

const char *audit_severity_name(audit_severity severity) {
  switch (severity) {
  case AUDIT_SEVERITY_LOW:
    return "low";
  case AUDIT_SEVERITY_MEDIUM:
    return "medium";
  case AUDIT_SEVERITY_HIGH:
    return "high";
  case AUDIT_SEVERITY_CRITICAL:
    return "critical";
  default:
    return "low";
  }
}

static int ensure_audit_directory(const char *directory) {
  if (!directory || directory[0] == '\0') {
    directory = "logs/audit";
  }
  if (hd_mkdir_p(directory) != 0) {
    UTILITIES_LOG_ERROR("cannot create audit directory: %s", directory);
    return -1;
  }
  return 0;
}

static int open_audit_file(audit_trail_t *trail) {
  time_t now = time(NULL);
  struct tm local_time;
  char path[1280];

  if (!hd_localtime_r(&now, &local_time)) {
    return -1;
  }

  snprintf(path, sizeof(path), "%s/audit-%04d%02d%02d.jsonl", trail->directory,
           local_time.tm_year + 1900, local_time.tm_mon + 1,
           local_time.tm_mday);

  if (trail->current_log_file &&
      strcmp(trail->current_log_path, path) == 0) {
    return 0;
  }

  if (trail->current_log_file) {
    fflush(trail->current_log_file);
    fclose(trail->current_log_file);
    trail->current_log_file = NULL;
  }

#if defined(_WIN32)
  trail->current_log_file = fopen(path, "a");
#else
  int descriptor = open(path, O_CREAT | O_WRONLY | O_APPEND, 0600);
  if (descriptor < 0) {
    UTILITIES_LOG_ERROR("cannot open audit file %s: %s", path, strerror(errno));
    return -1;
  }
  trail->current_log_file = fdopen(descriptor, "a");
  if (!trail->current_log_file) {
    close(descriptor);
    return -1;
  }
#endif

  snprintf(trail->current_log_path, sizeof(trail->current_log_path), "%s", path);
  return 0;
}

static size_t write_json_record(audit_trail_t *trail,
                                const audit_record_t *record) {
  if (!trail->file_enabled) {
    return 0;
  }
  char escaped_details[AUDIT_MAX_DETAIL_LEN * 2];
  char escaped_user[AUDIT_MAX_USER_LEN * 2];
  char timestamp[64];
  char protocol_text[32];

  if (!trail->current_log_file && open_audit_file(trail) != 0) {
    return 0;
  }

  hd_format_iso8601(record->timestamp_ms, timestamp, sizeof(timestamp));
  json_escape(record->details, escaped_details, sizeof(escaped_details));
  json_escape(record->username, escaped_user, sizeof(escaped_user));
  json_escape(protocol_display_name((protocol_type)record->protocol),
              protocol_text, sizeof(protocol_text));

  int written = fprintf(
      trail->current_log_file,
      "{\"ts\":\"%s\",\"seq\":%llu,\"event\":\"%s\",\"severity\":\"%s\","
      "\"protocol\":\"%s\",\"src_ip\":\"%s\",\"src_port\":%d,"
      "\"session\":\"%s\",\"user\":\"%s\",\"detail\":\"%s\"}\n",
      timestamp, (unsigned long long)record->sequence_number,
      audit_event_name(record->event_type), audit_severity_name(record->severity),
      protocol_text, record->source_ip, record->source_port,
      record->session_id, escaped_user, escaped_details);
  if (written <= 0) {
    return 0;
  }
  fflush(trail->current_log_file);
  return (size_t)written;
}

static void flush_pending(audit_trail_t *trail) {
  while (trail->count > 0) {
    size_t index = (trail->head + trail->capacity - trail->count) %
                   trail->capacity;
    audit_record_t *record = &trail->ring_buffer[index];
    write_json_record(trail, record);
    alerts_publish(record);
    trail->count--;
  }
}

static void *audit_flush_thread(void *argument) {
  audit_trail_t *trail = (audit_trail_t *)argument;

  for (;;) {
    hd_mutex_lock(&trail->mutex);
    if (trail->count == 0 && trail->running) {
      hd_cond_wait(&trail->flush_cond, &trail->mutex, 1000);
    }
    if (!trail->running && trail->count == 0) {
      hd_mutex_unlock(&trail->mutex);
      break;
    }
    flush_pending(trail);
    hd_mutex_unlock(&trail->mutex);
  }
  return NULL;
}

int audit_init(audit_trail_t *trail, const char *directory, int file_enabled,
               int capture_credentials, const char *device_name) {
  memset(trail, 0, sizeof(*trail));
  snprintf(trail->directory, sizeof(trail->directory), "%s",
           directory && directory[0] ? directory : "logs/audit");
  trail->file_enabled = file_enabled;
  trail->capture_credentials = capture_credentials;
  snprintf(trail->device_name, sizeof(trail->device_name), "%s",
           device_name ? device_name : "honeydew");

  if (!trail->capture_credentials) {
    UTILITIES_LOG_WARN("credential capture is disabled; passwords are masked");
  }

  if (ensure_audit_directory(trail->directory) != 0) {
    return -1;
  }

  trail->capacity = AUDIT_RING_BUFFER_SIZE;
  trail->ring_buffer = calloc(trail->capacity, sizeof(audit_record_t));
  if (!trail->ring_buffer) {
    UTILITIES_LOG_ERROR("audit ring buffer allocation failed");
    return -1;
  }

  trail->next_sequence = 1;
  trail->running = 1;

  if (hd_mutex_init(&trail->mutex) != 0) {
    free(trail->ring_buffer);
    return -1;
  }
  if (hd_cond_init(&trail->flush_cond) != 0) {
    hd_mutex_destroy(&trail->mutex);
    free(trail->ring_buffer);
    return -1;
  }

  if (file_enabled && open_audit_file(trail) != 0) {
    hd_cond_destroy(&trail->flush_cond);
    hd_mutex_destroy(&trail->mutex);
    free(trail->ring_buffer);
    return -1;
  }

  if (hd_thread_create(&trail->flush_thread, audit_flush_thread, trail) != 0) {
    UTILITIES_LOG_ERROR("cannot start audit flush thread");
    if (trail->current_log_file) {
      fclose(trail->current_log_file);
    }
    hd_cond_destroy(&trail->flush_cond);
    hd_mutex_destroy(&trail->mutex);
    free(trail->ring_buffer);
    return -1;
  }

  UTILITIES_LOG_INFO("audit trail started: %s (%zu slots, file=%s)",
                     trail->directory, trail->capacity,
                     file_enabled ? "on" : "off");
  return 0;
}

void audit_shutdown(audit_trail_t *trail) {
  if (!trail || !trail->ring_buffer) {
    return;
  }

  hd_mutex_lock(&trail->mutex);
  trail->running = 0;
  hd_cond_signal(&trail->flush_cond);
  hd_mutex_unlock(&trail->mutex);

  hd_thread_join(trail->flush_thread);

  if (trail->current_log_file) {
    fflush(trail->current_log_file);
    fclose(trail->current_log_file);
    trail->current_log_file = NULL;
  }

  UTILITIES_LOG_INFO("audit trail stopped (records=%zu dropped=%zu)",
                     trail->total_records, trail->dropped_records);

  /* The ring buffer and its lock intentionally stay allocated until process
     exit. Detached connection handlers may still call audit_record_event()
     during shutdown; freeing here would turn a slow client into a
     use-after-free. */
  trail->running = 0;
}

void audit_record_event(audit_trail_t *trail, audit_event_type type,
                        audit_severity severity, int protocol,
                        const char *source_ip, int source_port,
                        const char *session_id, const char *username,
                        const char *details_format, ...) {
  if (!trail || !trail->ring_buffer) {
    return;
  }

  hd_mutex_lock(&trail->mutex);

  if (trail->count >= trail->capacity) {
    trail->dropped_records++;
    size_t dropped = trail->dropped_records;
    hd_mutex_unlock(&trail->mutex);
    if (dropped % 1000 == 0) {
      UTILITIES_LOG_WARN("audit ring buffer full: %zu records dropped",
                         dropped);
    }
    return;
  }

  audit_record_t *record = &trail->ring_buffer[trail->head];
  memset(record, 0, sizeof(*record));
  record->timestamp_ms = hd_now_ms();
  record->sequence_number = trail->next_sequence++;
  record->event_type = type;
  record->severity = severity;
  record->protocol = protocol;
  record->source_port = source_port;

  snprintf(record->source_ip, sizeof(record->source_ip), "%s",
           source_ip ? source_ip : "unknown");
  snprintf(record->session_id, sizeof(record->session_id), "%s",
           session_id ? session_id : "-");
  snprintf(record->username, sizeof(record->username), "%s",
           username ? username : "");

  va_list arguments;
  va_start(arguments, details_format);
  vsnprintf(record->details, sizeof(record->details), details_format, arguments);
  va_end(arguments);

  trail->head = (trail->head + 1) % trail->capacity;
  trail->count++;
  trail->total_records++;

  hd_cond_signal(&trail->flush_cond);
  hd_mutex_unlock(&trail->mutex);
}

void audit_record_connection(audit_trail_t *trail, int protocol,
                             const char *ip, int port,
                             const char *session_id) {
  audit_record_event(trail, AUDIT_EVENT_CONNECTION, AUDIT_SEVERITY_LOW,
                     protocol, ip, port, session_id, NULL, "connection");
}

void audit_record_auth(audit_trail_t *trail, int protocol, const char *ip,
                       int port, const char *session_id, const char *username,
                       const char *password, int success) {
  audit_event_type type =
      success ? AUDIT_EVENT_AUTH_SUCCESS : AUDIT_EVENT_AUTH_FAILURE;
  audit_severity severity =
      success ? AUDIT_SEVERITY_HIGH : AUDIT_SEVERITY_MEDIUM;

  if (trail->capture_credentials) {
    audit_record_event(trail, type, severity, protocol, ip, port, session_id,
                       username, "password=\"%s\"",
                       password ? password : "");
  } else {
    audit_record_event(trail, type, severity, protocol, ip, port, session_id,
                       username, "password=<redacted>");
  }
}

void audit_record_command(audit_trail_t *trail, int protocol, const char *ip,
                          int port, const char *session_id,
                          const char *command) {
  const char *safe_command = command ? command : "";
  char redacted[256];

  if (trail && !trail->capture_credentials && command) {
    int sensitive = 0;
    if ((protocol == FTP_PROTOCOL || protocol == POP3_PROTOCOL) &&
        hd_strncasecmp(command, "PASS ", 5) == 0) {
      sensitive = 1;
    } else if (protocol == IMAP_PROTOCOL &&
               (strstr(command, " LOGIN ") || strstr(command, " AUTHENTICATE "))) {
      sensitive = 1;
    } else if (protocol == SMTP_PROTOCOL &&
               (hd_strncasecmp(command, "AUTH ", 5) == 0)) {
      sensitive = 1;
    }
    if (sensitive) {
      snprintf(redacted, sizeof(redacted), "%s <redacted>",
               protocol == FTP_PROTOCOL || protocol == POP3_PROTOCOL
                   ? "PASS"
                   : (protocol == IMAP_PROTOCOL ? "LOGIN" : "AUTH"));
      safe_command = redacted;
    }
  }

  audit_record_event(trail, AUDIT_EVENT_COMMAND, AUDIT_SEVERITY_HIGH, protocol,
                     ip, port, session_id, NULL, "command=\"%s\"",
                     safe_command);
}

void audit_record_disconnect(audit_trail_t *trail, int protocol,
                             const char *ip, int port,
                             const char *session_id) {
  audit_record_event(trail, AUDIT_EVENT_DISCONNECTION, AUDIT_SEVERITY_LOW,
                     protocol, ip, port, session_id, NULL, "connection closed");
}

void audit_record_canary(audit_trail_t *trail, int protocol, const char *ip,
                         int port, const char *session_id, const char *token,
                         const char *context) {
  audit_record_event(trail, AUDIT_EVENT_CANARY, AUDIT_SEVERITY_CRITICAL,
                     protocol, ip, port, session_id, NULL,
                     "canary token %s triggered: %s", token ? token : "",
                     context ? context : "");
}

void audit_generate_session_id(char *buffer, size_t buffer_len) {
  unsigned char random_bytes[16];
  if (!buffer || buffer_len < 37) {
    if (buffer && buffer_len) {
      buffer[0] = '\0';
    }
    return;
  }

  if (hd_random_bytes(random_bytes, sizeof(random_bytes)) != 0) {
    int64_t seed = hd_now_ms() ^ (int64_t)hd_getpid();
    for (size_t i = 0; i < sizeof(random_bytes); i++) {
      seed = seed * 6364136223846793005LL + 1442695040888963407LL;
      random_bytes[i] = (unsigned char)(seed >> 33);
    }
  }

  random_bytes[6] = (unsigned char)((random_bytes[6] & 0x0F) | 0x40);
  random_bytes[8] = (unsigned char)((random_bytes[8] & 0x3F) | 0x80);

  snprintf(buffer, buffer_len,
           "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
           "%02x%02x%02x%02x%02x%02x",
           random_bytes[0], random_bytes[1], random_bytes[2], random_bytes[3],
           random_bytes[4], random_bytes[5], random_bytes[6], random_bytes[7],
           random_bytes[8], random_bytes[9], random_bytes[10], random_bytes[11],
           random_bytes[12], random_bytes[13], random_bytes[14],
           random_bytes[15]);
}
