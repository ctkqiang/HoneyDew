/* SPDX-License-Identifier: MIT
 *
 * HoneyDew attack emulator.
 *
 * Exercises the honeypot with the same protocol shapes an automated scanner
 * or a low-effort attacker would use. It is deliberately non-destructive: it
 * sends fake credentials and small payloads only, and never writes to the
 * target filesystem.
 *
 * Authorized self-testing only.
 */
#include "../include/json.h"
#include "../include/platform.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <sys/select.h>
#endif

#define MAX_TARGETS 32
#define IO_TIMEOUT_MS 2000
#define RESPONSE_SIZE 8192

typedef struct {
  const char *name;
  int development_port;
  int production_port;
  int udp;
  int enabled;
  int port;
} attack_target_t;

static attack_target_t targets[] = {
    {"http", 8080, 80, 0, 1, 8080},
    {"ssh", 2222, 22, 0, 1, 2222},
    {"ftp", 2121, 21, 0, 1, 2121},
    {"telnet", 2323, 23, 0, 1, 2323},
    {"smtp", 2525, 25, 0, 1, 2525},
    {"pop3", 1100, 110, 0, 1, 1100},
    {"imap", 1430, 143, 0, 1, 1430},
    {"dns", 5354, 53, 1, 1, 5354},
    {"dns-tcp", 5354, 53, 0, 1, 5354},
    {"mysql", 13306, 3306, 0, 1, 13306},
    {"postgresql", 15432, 5432, 0, 1, 15432},
    {"redis", 16379, 6379, 0, 1, 16379},
    {"questdb", 18812, 8812, 0, 1, 18812},
    {"vnc", 5901, 5900, 0, 1, 5901},
    {"socks5", 11080, 1080, 0, 1, 11080},
    {"mqtt", 11883, 1883, 0, 1, 11883},
    {"mssql", 11433, 1433, 0, 1, 11433},
    {"smb", 14450, 445, 0, 1, 14450},
    {"memcached", 21211, 11211, 0, 1, 21211},
    {"sip", 15060, 5060, 1, 1, 15060},
    {"snmp", 11161, 161, 1, 1, 11161},
    {"ntp", 11123, 123, 1, 1, 11123},
    {"tftp", 16969, 69, 1, 1, 16969},
    {"elasticsearch", 19200, 9200, 0, 1, 19200},
};
static const size_t target_count = sizeof(targets) / sizeof(targets[0]);

static char g_host[256] = "127.0.0.1";
static char g_config_path[512] = "";
static char g_profile[32] = "dev";
static char g_token[128] = "";
static char g_dns_zone[128] = "";
static char g_audit_dir[512] = "logs/audit";
static char g_only[512] = "";
static int g_timeout_ms = IO_TIMEOUT_MS;
static int g_profile_forced = 0;
static int g_reached = 0;
static int g_failed = 0;
static int g_skipped = 0;

static void usage(FILE *stream) {
  fprintf(stream,
          "HoneyDew attack emulator (authorized self-test only)\n\n"
          "Usage: attack [options]\n\n"
          "  -H, --host <address>     target address (default 127.0.0.1)\n"
          "  -c, --config <path>      HoneyDew JSON config (default: "
          "config/honeydew.json if present)\n"
          "  -p, --profile <name>     dev (default) or production\n"
          "      --token <token>      canary token (default: read "
          "<audit.dir>/canary.token)\n"
          "      --only <names>       comma-separated services, e.g. "
          "http,ftp,redis\n"
          "      --port <name=port>   override one listener port (repeatable)\n"
          "      --timeout <ms>       socket timeout (default 2000)\n"
          "  -h, --help               this help\n"
          "  -v, --version            version\n\n"
          "The emulator sends fake credentials and harmless probe payloads.\n"
          "Use it only against a HoneyDew instance you operate.\n");
}

static attack_target_t *target_find(const char *name) {
  for (size_t i = 0; i < target_count; i++) {
    if (hd_strcasecmp(targets[i].name, name) == 0) {
      return &targets[i];
    }
  }
  return NULL;
}

static int target_selected(const attack_target_t *target) {
  if (!g_only[0]) {
    return 1;
  }
  char copy[sizeof(g_only)];
  snprintf(copy, sizeof(copy), "%s", g_only);
  char *cursor = copy;
  while (cursor && *cursor) {
    char *comma = strchr(cursor, ',');
    if (comma) {
      *comma = '\0';
    }
    while (*cursor == ' ') {
      cursor++;
    }
    if (hd_strcasecmp(cursor, target->name) == 0) {
      return 1;
    }
    cursor = comma ? comma + 1 : NULL;
  }
  return 0;
}

static void report_ok(const char *service, const char *format, ...) {
  va_list arguments;
  printf("[+] %-14s ", service);
  va_start(arguments, format);
  vprintf(format, arguments);
  va_end(arguments);
  printf("\n");
  g_reached++;
}

static void report_fail(const char *service, const char *format, ...) {
  va_list arguments;
  fprintf(stderr, "[-] %-14s ", service);
  va_start(arguments, format);
  vfprintf(stderr, format, arguments);
  va_end(arguments);
  fprintf(stderr, "\n");
  g_failed++;
}

static void report_skip(const char *service, const char *reason) {
  printf("[~] %-14s %s\n", service, reason);
  g_skipped++;
}

static hd_socket_t connect_tcp(const char *host, int port) {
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
    if (rc != 0 && !hd_would_block()) {
      hd_socket_close(socket_fd);
      socket_fd = HD_INVALID_SOCKET;
      continue;
    }
    if (rc != 0) {
      fd_set write_set;
      struct timeval timeout;
      FD_ZERO(&write_set);
      FD_SET(socket_fd, &write_set);
      timeout.tv_sec = g_timeout_ms / 1000;
      timeout.tv_usec = (g_timeout_ms % 1000) * 1000;
      if (select((int)socket_fd + 1, NULL, &write_set, NULL, &timeout) <= 0) {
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
    hd_set_timeouts(socket_fd, g_timeout_ms, g_timeout_ms);
    break;
  }

  freeaddrinfo(result);
  return socket_fd;
}

static hd_ssize_t read_some(hd_socket_t socket_fd, char *buffer, size_t size) {
  return hd_recv(socket_fd, buffer, size);
}

static int read_until(hd_socket_t socket_fd, const char *marker, char *buffer,
                      size_t buffer_size) {
  size_t used = 0;
  buffer[0] = '\0';
  while (used + 1 < buffer_size) {
    hd_ssize_t received = read_some(socket_fd, buffer + used,
                                    buffer_size - used - 1);
    if (received <= 0) {
      break;
    }
    used += (size_t)received;
    buffer[used] = '\0';
    if (marker && marker[0] && strstr(buffer, marker)) {
      return 1;
    }
  }
  return used > 0;
}

static int send_text(hd_socket_t socket_fd, const char *text) {
  return hd_send_all(socket_fd, text, strlen(text)) < 0 ? -1 : 0;
}

static int udp_exchange(const char *host, int port, const unsigned char *payload,
                        size_t payload_size, unsigned char *response,
                        size_t response_size) {
  char port_text[16];
  struct addrinfo hints;
  struct addrinfo *result = NULL;
  int received = -1;

  snprintf(port_text, sizeof(port_text), "%d", port);
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  if (getaddrinfo(host, port_text, &hints, &result) != 0) {
    return -1;
  }

  for (struct addrinfo *address = result; address; address = address->ai_next) {
    hd_socket_t socket_fd =
        (hd_socket_t)socket(address->ai_family, address->ai_socktype,
                            address->ai_protocol);
    if (!hd_socket_valid(socket_fd)) {
      continue;
    }
    hd_set_timeouts(socket_fd, g_timeout_ms, g_timeout_ms);
    struct sockaddr_storage peer;
    socklen_t peer_length = sizeof(peer);
    memcpy(&peer, address->ai_addr, address->ai_addrlen);
    peer_length = (socklen_t)address->ai_addrlen;
    if (hd_sendto(socket_fd, payload, payload_size, &peer, peer_length) < 0) {
      hd_socket_close(socket_fd);
      continue;
    }
    hd_ssize_t n = hd_recv(socket_fd, response, response_size);
    hd_socket_close(socket_fd);
    if (n > 0) {
      received = (int)n;
      break;
    }
  }
  freeaddrinfo(result);
  return received;
}

static int base64_encode(const unsigned char *input, size_t input_length,
                         char *output, size_t output_size) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t out = 0;
  for (size_t i = 0; i < input_length; i += 3) {
    unsigned int value = (unsigned int)input[i] << 16;
    size_t remaining = input_length - i;
    if (remaining > 1) {
      value |= (unsigned int)input[i + 1] << 8;
    }
    if (remaining > 2) {
      value |= input[i + 2];
    }
    if (out + 4 >= output_size) {
      return -1;
    }
    output[out++] = alphabet[(value >> 18) & 0x3F];
    output[out++] = alphabet[(value >> 12) & 0x3F];
    output[out++] = remaining > 1 ? alphabet[(value >> 6) & 0x3F] : '=';
    output[out++] = remaining > 2 ? alphabet[value & 0x3F] : '=';
  }
  output[out] = '\0';
  return (int)out;
}

/* HTTP ------------------------------------------------------------------ */

static int http_probe(int port, const char *method, const char *path,
                      const char *body, const char *expected,
                      const char *label) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char request[4096];
  char response[RESPONSE_SIZE];
  int status = 0;

  if (!hd_socket_valid(socket_fd)) {
    return 0;
  }

  int length = snprintf(request, sizeof(request),
                        "%s %s HTTP/1.1\r\nHost: %s\r\n"
                        "User-Agent: HoneyDew-Attack-Emulator/1.0\r\n"
                        "Accept: */*\r\nConnection: close\r\n",
                        method, path, g_host);
  if (body) {
    length += snprintf(request + length, sizeof(request) - (size_t)length,
                       "Content-Type: application/x-www-form-urlencoded\r\n"
                       "Content-Length: %zu\r\n",
                       strlen(body));
  }
  length += snprintf(request + length, sizeof(request) - (size_t)length,
                     "\r\n%s", body ? body : "");
  if (hd_send_all(socket_fd, request, (size_t)length) < 0) {
    hd_socket_close(socket_fd);
    return 0;
  }

  size_t used = 0;
  response[0] = '\0';
  while (used + 1 < sizeof(response)) {
    hd_ssize_t received = read_some(socket_fd, response + used,
                                    sizeof(response) - used - 1);
    if (received <= 0) {
      break;
    }
    used += (size_t)received;
    response[used] = '\0';
  }
  hd_socket_close(socket_fd);

  if (sscanf(response, "HTTP/%*d.%*d %d", &status) != 1) {
    return 0;
  }
  int success = status >= 200 && status < 400;
  if (success && expected && expected[0] && !strstr(response, expected)) {
    success = 0;
  }
  if (success) {
    report_ok("http", "%s %s -> %d (%s)", method, path, status, label);
  } else {
    report_fail("http", "%s %s -> %d (expected %s)", method, path, status,
                label);
  }
  return success;
}

static void attack_http(int port) {
  http_probe(port, "GET", "/", NULL, "Admin Dashboard", "admin panel");
  http_probe(port, "GET", "/.env", NULL, "DB_PASSWORD", ".env decoy");
  http_probe(port, "GET", "/.git/config", NULL, "canary", ".git decoy");
  http_probe(port, "GET", "/mcp.json", NULL, "mcpServers", "MCP lure");
  http_probe(port, "POST", "/login", "username=attacker&password=Password123",
             "", "login attempt");
  if (g_token[0]) {
    char path[256];
    snprintf(path, sizeof(path), "/canary/%s", g_token);
    http_probe(port, "GET", path, NULL, "GIF", "canary token");
  } else {
    report_skip("http", "canary probe skipped (no token)");
  }
}

static void attack_elasticsearch(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[RESPONSE_SIZE];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("elasticsearch", "connection refused");
    return;
  }
  send_text(socket_fd, "GET / HTTP/1.1\r\nHost: elastic\r\n"
                       "Connection: close\r\n\r\n");
  size_t used = 0;
  while (used + 1 < sizeof(response)) {
    hd_ssize_t received = read_some(socket_fd, response + used,
                                    sizeof(response) - used - 1);
    if (received <= 0) {
      break;
    }
    used += (size_t)received;
  }
  hd_socket_close(socket_fd);
  response[used] = '\0';
  if (strstr(response, "prod-logs") && strstr(response, "Elasticsearch")) {
    report_ok("elasticsearch", "cluster info and _cat indices exposed");
  } else {
    report_fail("elasticsearch", "unexpected response");
  }
}

/* SSH ------------------------------------------------------------------- */

static void attack_ssh(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char banner[512];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("ssh", "connection refused");
    return;
  }
  hd_ssize_t received = read_some(socket_fd, banner, sizeof(banner) - 1);
  if (received > 0) {
    banner[received] = '\0';
    while (*banner && banner[strlen(banner) - 1] == '\n') {
      banner[strlen(banner) - 1] = '\0';
    }
  }
  send_text(socket_fd, "SSH-2.0-OpenSSH_9.0 attack-emulator\r\n");
  hd_sleep_ms(50);
  hd_socket_close(socket_fd);
  if (received > 0 && strncmp(banner, "SSH-2.0-", 8) == 0) {
    report_ok("ssh", "banner %s", banner);
  } else {
    report_fail("ssh", "no SSH banner");
  }
}

/* FTP ------------------------------------------------------------------- */

static void attack_ftp(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[RESPONSE_SIZE];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("ftp", "connection refused");
    return;
  }
  if (!read_until(socket_fd, "\r\n", response, sizeof(response)) ||
      !strstr(response, "220")) {
    hd_socket_close(socket_fd);
    report_fail("ftp", "no 220 banner");
    return;
  }
  send_text(socket_fd, "USER admin\r\n");
  read_until(socket_fd, "\r\n", response, sizeof(response));
  send_text(socket_fd, "PASS one\r\n");
  read_until(socket_fd, "\r\n", response, sizeof(response));
  send_text(socket_fd, "USER admin\r\n");
  read_until(socket_fd, "\r\n", response, sizeof(response));
  send_text(socket_fd, "PASS two\r\n");
  int logged_in = read_until(socket_fd, "\r\n", response, sizeof(response)) &&
                  strstr(response, "230");

  int data_port = 0;
  send_text(socket_fd, "PASV\r\n");
  if (read_until(socket_fd, "\r\n", response, sizeof(response)) &&
      strstr(response, "227")) {
    char *open = strchr(response, '(');
    char *close = strchr(response, ')');
    if (open && close) {
      *close = '\0';
      unsigned int a, b, c, d, p1, p2;
      if (sscanf(open + 1, "%u,%u,%u,%u,%u,%u", &a, &b, &c, &d, &p1, &p2) ==
          6) {
        data_port = (int)(p1 * 256 + p2);
      }
    }
  }

  int listing_ok = 0;
  if (data_port > 0) {
    hd_socket_t data_fd = connect_tcp(g_host, data_port);
    if (hd_socket_valid(data_fd)) {
      send_text(socket_fd, "LIST\r\n");
      char listing[4096];
      size_t used = 0;
      while (used + 1 < sizeof(listing)) {
        hd_ssize_t received = read_some(data_fd, listing + used,
                                        sizeof(listing) - used - 1);
        if (received <= 0) {
          break;
        }
        used += (size_t)received;
      }
      listing[used] = '\0';
      hd_socket_close(data_fd);
      listing_ok = strstr(listing, "backup.sql") != NULL;
      read_until(socket_fd, "226", response, sizeof(response));
    }
  }
  send_text(socket_fd, "QUIT\r\n");
  hd_socket_close(socket_fd);

  if (logged_in && listing_ok) {
    report_ok("ftp", "credential accepted and passive listing served");
  } else {
    report_fail("ftp", "login=%d listing=%d", logged_in, listing_ok);
  }
}

/* Telnet / SMTP / POP3 / IMAP ------------------------------------------- */

static void attack_telnet(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[RESPONSE_SIZE];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("telnet", "connection refused");
    return;
  }
  read_until(socket_fd, "login:", response, sizeof(response));
  send_text(socket_fd, "admin\r\n");
  read_until(socket_fd, "Password:", response, sizeof(response));
  send_text(socket_fd, "password\r\n");
  hd_sleep_ms(100);
  send_text(socket_fd, "id\r\n");
  hd_sleep_ms(100);
  send_text(socket_fd, "uname -a\r\n");
  hd_sleep_ms(100);
  size_t used = 0;
  response[0] = '\0';
  while (used + 1 < sizeof(response)) {
    hd_ssize_t received = read_some(socket_fd, response + used,
                                    sizeof(response) - used - 1);
    if (received <= 0) {
      break;
    }
    used += (size_t)received;
  }
  hd_socket_close(socket_fd);
  response[used] = '\0';
  if (strstr(response, "uid=0") || strstr(response, "root")) {
    report_ok("telnet", "login and shell commands accepted");
  } else {
    report_fail("telnet", "no shell response");
  }
}

static void attack_smtp(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[RESPONSE_SIZE];
  char encoded[256];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("smtp", "connection refused");
    return;
  }
  read_until(socket_fd, "\r\n", response, sizeof(response));
  send_text(socket_fd, "EHLO attack-emulator\r\n");
  read_until(socket_fd, "250 ", response, sizeof(response));
  send_text(socket_fd, "AUTH LOGIN\r\n");
  read_until(socket_fd, "334", response, sizeof(response));
  base64_encode((const unsigned char *)"admin", 5, encoded, sizeof(encoded));
  send_text(socket_fd, encoded);
  send_text(socket_fd, "\r\n");
  read_until(socket_fd, "334", response, sizeof(response));
  base64_encode((const unsigned char *)"secret", 6, encoded, sizeof(encoded));
  send_text(socket_fd, encoded);
  send_text(socket_fd, "\r\n");
  int auth_failed =
      read_until(socket_fd, "535", response, sizeof(response)) &&
      strstr(response, "535");
  send_text(socket_fd, "QUIT\r\n");
  hd_socket_close(socket_fd);
  if (auth_failed) {
    report_ok("smtp", "AUTH LOGIN credentials captured");
  } else {
    report_fail("smtp", "no AUTH failure response");
  }
}

static void attack_pop3(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[RESPONSE_SIZE];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("pop3", "connection refused");
    return;
  }
  read_until(socket_fd, "\r\n", response, sizeof(response));
  send_text(socket_fd, "USER admin\r\nPASS secret\r\nQUIT\r\n");
  hd_sleep_ms(100);
  size_t used = 0;
  response[0] = '\0';
  while (used + 1 < sizeof(response)) {
    hd_ssize_t received =
        read_some(socket_fd, response + used, sizeof(response) - used - 1);
    if (received <= 0) {
      break;
    }
    used += (size_t)received;
  }
  hd_socket_close(socket_fd);
  response[used] = '\0';
  if (strstr(response, "Authentication failed") || strstr(response, "-ERR")) {
    report_ok("pop3", "USER/PASS attempt rejected");
  } else {
    report_fail("pop3", "unexpected response");
  }
}

static void attack_imap(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[RESPONSE_SIZE];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("imap", "connection refused");
    return;
  }
  read_until(socket_fd, "\r\n", response, sizeof(response));
  send_text(socket_fd, "a1 LOGIN admin secret\r\na2 LOGOUT\r\n");
  hd_sleep_ms(100);
  read_until(socket_fd, "AUTHENTICATIONFAILED", response, sizeof(response));
  hd_socket_close(socket_fd);
  if (strstr(response, "AUTHENTICATIONFAILED") || strstr(response, "NO")) {
    report_ok("imap", "LOGIN attempt captured");
  } else {
    report_fail("imap", "unexpected response");
  }
}

/* Databases ------------------------------------------------------------- */

static void attack_mysql(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[RESPONSE_SIZE];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("mysql", "connection refused");
    return;
  }
  hd_ssize_t received = read_some(socket_fd, response, sizeof(response));
  if (received < 5 || response[4] != 10) {
    hd_socket_close(socket_fd);
    report_fail("mysql", "bad greeting");
    return;
  }

  unsigned char packet[256];
  size_t offset = 0;
  uint32_t capabilities = 0x0008F7DF;
  packet[offset++] = (unsigned char)(capabilities & 0xFF);
  packet[offset++] = (unsigned char)((capabilities >> 8) & 0xFF);
  packet[offset++] = (unsigned char)((capabilities >> 16) & 0xFF);
  packet[offset++] = (unsigned char)((capabilities >> 24) & 0xFF);
  packet[offset++] = 0;
  packet[offset++] = 0;
  packet[offset++] = 0;
  packet[offset++] = 1; /* max packet 16 MB */
  packet[offset++] = 33; /* utf8 */
  memset(packet + offset, 0, 23);
  offset += 23;
  memcpy(packet + offset, "root", 4);
  offset += 4;
  packet[offset++] = 0;
  packet[offset++] = 20;
  memset(packet + offset, 0x42, 20);
  offset += 20;
  memcpy(packet + offset, "mysql_native_password", 22);
  offset += 22;

  unsigned char frame[300];
  frame[0] = (unsigned char)(offset & 0xFF);
  frame[1] = (unsigned char)((offset >> 8) & 0xFF);
  frame[2] = (unsigned char)((offset >> 16) & 0xFF);
  frame[3] = 1;
  memcpy(frame + 4, packet, offset);
  hd_send_all(socket_fd, frame, offset + 4);
  hd_ssize_t error = read_some(socket_fd, response, sizeof(response));
  hd_socket_close(socket_fd);
  if (error > 4 && (unsigned char)response[4] == 0xFF) {
    report_ok("mysql", "native handshake login captured");
  } else {
    report_fail("mysql", "no access-denied response");
  }
}

static void attack_postgres_like(const char *service, int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[RESPONSE_SIZE];
  if (!hd_socket_valid(socket_fd)) {
    report_fail(service, "connection refused");
    return;
  }
  unsigned char ssl_request[8] = {0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F};
  hd_send_all(socket_fd, ssl_request, sizeof(ssl_request));
  hd_ssize_t ssl_reply = read_some(socket_fd, response, 1);
  int ssl_rejected = ssl_reply == 1 && response[0] == 'N';

  const char *startup_tail = "user\0attacker\0database\0test\0\0";
  size_t tail_length = strlen("user") + 1 + strlen("attacker") + 1 +
                       strlen("database") + 1 + strlen("test") + 1 + 1;
  size_t total = 8 + tail_length;
  unsigned char startup[128];
  startup[0] = (unsigned char)(total >> 24);
  startup[1] = (unsigned char)(total >> 16);
  startup[2] = (unsigned char)(total >> 8);
  startup[3] = (unsigned char)total;
  startup[4] = 0;
  startup[5] = 3;
  startup[6] = 0;
  startup[7] = 0;
  memcpy(startup + 8, startup_tail, tail_length);
  hd_send_all(socket_fd, startup, total);
  hd_ssize_t auth = read_some(socket_fd, response, sizeof(response));
  hd_socket_close(socket_fd);

  if (ssl_rejected && auth > 0) {
    report_ok(service, "SSL rejected and startup/auth packet captured");
  } else {
    report_fail(service, "ssl=%d auth=%d", ssl_rejected, (int)auth);
  }
}

static void attack_redis(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[RESPONSE_SIZE];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("redis", "connection refused");
    return;
  }
  send_text(socket_fd, "*1\r\n$4\r\nPING\r\n");
  read_until(socket_fd, "\r\n", response, sizeof(response));
  int pong = strstr(response, "PONG") != NULL;
  send_text(socket_fd, "*3\r\n$6\r\nCONFIG\r\n$3\r\nSET\r\n$3\r\ndir\r\n"
                       "$4\r\n/tmp\r\n");
  read_until(socket_fd, "\r\n", response, sizeof(response));
  send_text(socket_fd, "*3\r\n$7\r\nSLAVEOF\r\n$9\r\n127.0.0.1\r\n"
                       "$4\r\n6379\r\n");
  read_until(socket_fd, "\r\n", response, sizeof(response));
  send_text(socket_fd, "*1\r\n$4\r\nINFO\r\n");
  hd_ssize_t info = read_some(socket_fd, response, sizeof(response));
  hd_socket_close(socket_fd);
  if (pong && info > 0) {
    report_ok("redis", "PING, CONFIG SET and SLAVEOF attempts sent");
  } else {
    report_fail("redis", "no PONG/INFO");
  }
}

static void attack_memcached(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[RESPONSE_SIZE];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("memcached", "connection refused");
    return;
  }
  send_text(socket_fd, "version\r\n");
  read_until(socket_fd, "\r\n", response, sizeof(response));
  int version = strstr(response, "VERSION") != NULL;
  send_text(socket_fd, "get session:1\r\n");
  read_until(socket_fd, "END", response, sizeof(response));
  send_text(socket_fd, "set attack 0 60 5\r\nhello\r\n");
  read_until(socket_fd, "\r\n", response, sizeof(response));
  send_text(socket_fd, "quit\r\n");
  hd_socket_close(socket_fd);
  if (version) {
    report_ok("memcached", "version, get and set accepted");
  } else {
    report_fail("memcached", "no VERSION");
  }
}

/* Remote desktop and proxy ---------------------------------------------- */

static void attack_vnc(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[RESPONSE_SIZE];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("vnc", "connection refused");
    return;
  }
  hd_ssize_t received = read_some(socket_fd, response, 12);
  if (received < 12 || strncmp(response, "RFB ", 4) != 0) {
    hd_socket_close(socket_fd);
    report_fail("vnc", "no RFB banner");
    return;
  }
  send_text(socket_fd, "RFB 003.008\n");
  unsigned char security[2];
  if (read_some(socket_fd, (char *)security, 2) == 2 && security[0] == 1) {
    if (security[1] == 2) {
      unsigned char challenge[16];
      unsigned char reply[16];
      memset(reply, 0x42, sizeof(reply));
      if (read_some(socket_fd, (char *)challenge, sizeof(challenge)) == 16) {
        hd_send_all(socket_fd, reply, sizeof(reply));
      }
    }
  }
  hd_socket_close(socket_fd);
  report_ok("vnc", "RFB security negotiation reached");
}

static void attack_socks5(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[64];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("socks5", "connection refused");
    return;
  }
  unsigned char greeting[3] = {0x05, 0x01, 0x00};
  hd_send_all(socket_fd, greeting, sizeof(greeting));
  hd_ssize_t greeting_reply = read_some(socket_fd, response, 2);
  unsigned char request[10] = {0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x00, 0x50};
  hd_send_all(socket_fd, request, sizeof(request));
  hd_ssize_t request_reply = read_some(socket_fd, response, 10);
  hd_socket_close(socket_fd);
  if (greeting_reply == 2 && (unsigned char)response[0] == 0x05 &&
      request_reply > 0) {
    report_ok("socks5", "no-auth greeting and CONNECT attempt");
  } else {
    report_fail("socks5", "unexpected SOCKS5 response");
  }
}

/* Messaging and SMB ----------------------------------------------------- */

static void attack_mqtt(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[RESPONSE_SIZE];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("mqtt", "connection refused");
    return;
  }
  const char *client = "attack-emulator";
  const char *user = "admin";
  const char *password = "secret";
  unsigned char body[256];
  size_t offset = 0;
  body[offset++] = 0;
  body[offset++] = 4;
  memcpy(body + offset, "MQTT", 4);
  offset += 4;
  body[offset++] = 4;
  body[offset++] = 0xC2;
  body[offset++] = 0;
  body[offset++] = 60;
  body[offset++] = 0;
  body[offset++] = (unsigned char)strlen(client);
  memcpy(body + offset, client, strlen(client));
  offset += strlen(client);
  body[offset++] = 0;
  body[offset++] = (unsigned char)strlen(user);
  memcpy(body + offset, user, strlen(user));
  offset += strlen(user);
  body[offset++] = 0;
  body[offset++] = (unsigned char)strlen(password);
  memcpy(body + offset, password, strlen(password));
  offset += strlen(password);

  unsigned char packet[300];
  packet[0] = 0x10;
  packet[1] = (unsigned char)offset;
  memcpy(packet + 2, body, offset);
  hd_send_all(socket_fd, packet, offset + 2);
  hd_ssize_t connack = read_some(socket_fd, response, 4);

  const char *topic = "sensors/temperature";
  const char *payload = "42";
  unsigned char publish[128];
  size_t publish_offset = 0;
  publish[publish_offset++] = 0;
  publish[publish_offset++] = (unsigned char)strlen(topic);
  memcpy(publish + publish_offset, topic, strlen(topic));
  publish_offset += strlen(topic);
  memcpy(publish + publish_offset, payload, strlen(payload));
  publish_offset += strlen(payload);
  unsigned char publish_packet[160];
  publish_packet[0] = 0x30;
  publish_packet[1] = (unsigned char)publish_offset;
  memcpy(publish_packet + 2, publish, publish_offset);
  hd_send_all(socket_fd, publish_packet, publish_offset + 2);
  hd_sleep_ms(100);
  hd_socket_close(socket_fd);

  if (connack >= 2 && (unsigned char)response[0] == 0x20) {
    report_ok("mqtt", "CONNECT credentials and PUBLISH sent");
  } else {
    report_fail("mqtt", "no CONNACK");
  }
}

static void attack_mssql(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[RESPONSE_SIZE];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("mssql", "connection refused");
    return;
  }
  unsigned char prelogin[] = {
      0x12, 0x01, 0x00, 0x2A, 0x00, 0x00, 0x01, 0x00,
      0x00, 0x00, 0x1A, 0x00, 0x06, 0x01, 0x00, 0x1B,
      0x00, 0x01, 0x02, 0x00, 0x1C, 0x00, 0x01, 0x03,
      0x00, 0x1D, 0x00, 0x04, 0x04, 0x00, 0x21, 0x00,
      0x01, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x0F, 0x00, 0x07, 0xD0, 0x00, 0x00, 0x00};
  prelogin[2] = (unsigned char)((sizeof(prelogin) >> 8) & 0xFF);
  prelogin[3] = (unsigned char)(sizeof(prelogin) & 0xFF);
  hd_send_all(socket_fd, prelogin, sizeof(prelogin));
  hd_ssize_t prelogin_reply = read_some(socket_fd, response, sizeof(response));
  if (prelogin_reply < 1 || (unsigned char)response[0] != 0x04) {
    hd_socket_close(socket_fd);
    report_fail("mssql", "no prelogin response");
    return;
  }

  const char *host = "client";
  const char *user = "sa";
  const char *password = "Password123";
  size_t host_length = strlen(host) * 2;
  size_t user_length = strlen(user) * 2;
  size_t password_length = strlen(password) * 2;
  unsigned char fixed[36];
  memset(fixed, 0, sizeof(fixed));
  fixed[0] = 0;
  fixed[1] = 0;
  fixed[2] = 0;
  fixed[3] = 0;
  fixed[4] = 0x04;
  fixed[5] = 0x00;
  fixed[6] = 0x00;
  fixed[7] = 0x74;
  fixed[8] = 0x00;
  fixed[9] = 0x00;
  fixed[10] = 0x10;
  fixed[11] = 0x00;
  unsigned char login[256];
  size_t offset = 0;
  memcpy(login + offset, fixed, sizeof(fixed));
  offset += sizeof(fixed);
  size_t base = 36 + 4 * 4;
  size_t host_offset = base;
  size_t user_offset = host_offset + host_length;
  size_t pass_offset = user_offset + user_length;
  size_t app_offset = pass_offset + password_length;
  uint16_t pairs[8] = {(uint16_t)host_offset, (uint16_t)host_length,
                       (uint16_t)user_offset, (uint16_t)user_length,
                       (uint16_t)pass_offset, (uint16_t)password_length,
                       (uint16_t)app_offset, 0};
  for (int i = 0; i < 4; i++) {
    login[offset++] = (unsigned char)(pairs[i * 2] & 0xFF);
    login[offset++] = (unsigned char)(pairs[i * 2] >> 8);
    login[offset++] = (unsigned char)(pairs[i * 2 + 1] & 0xFF);
    login[offset++] = (unsigned char)(pairs[i * 2 + 1] >> 8);
  }
  for (size_t i = 0; i < strlen(host); i++) {
    login[offset++] = (unsigned char)host[i];
    login[offset++] = 0;
  }
  for (size_t i = 0; i < strlen(user); i++) {
    login[offset++] = (unsigned char)user[i];
    login[offset++] = 0;
  }
  for (size_t i = 0; i < strlen(password); i++) {
    unsigned char c = (unsigned char)password[i];
    c = (unsigned char)(((c << 4) & 0xF0) | ((c >> 4) & 0x0F));
    c ^= 0xA5;
    login[offset++] = c;
    login[offset++] = 0xA5;
  }

  unsigned char packet[300];
  packet[0] = 0x10;
  packet[1] = 0x01;
  packet[2] = (unsigned char)(((offset + 8) >> 8) & 0xFF);
  packet[3] = (unsigned char)((offset + 8) & 0xFF);
  packet[4] = 0;
  packet[5] = 0;
  packet[6] = 1;
  packet[7] = 0;
  memcpy(packet + 8, login, offset);
  hd_send_all(socket_fd, packet, offset + 8);
  hd_ssize_t login_reply = read_some(socket_fd, response, sizeof(response));
  hd_socket_close(socket_fd);
  if (login_reply > 4 && (unsigned char)response[0] == 0x04) {
    report_ok("mssql", "prelogin and LOGIN7 credentials sent");
  } else {
    report_fail("mssql", "no login response");
  }
}

static void attack_smb(int port) {
  hd_socket_t socket_fd = connect_tcp(g_host, port);
  char response[RESPONSE_SIZE];
  if (!hd_socket_valid(socket_fd)) {
    report_fail("smb", "connection refused");
    return;
  }

  unsigned char smb[128];
  size_t offset = 0;
  smb[offset++] = 0xFE;
  smb[offset++] = 'S';
  smb[offset++] = 'M';
  smb[offset++] = 'B';
  smb[offset++] = 64;
  smb[offset++] = 0;
  smb[offset++] = 1;
  smb[offset++] = 0;
  memset(smb + offset, 0, 4);
  offset += 4;
  smb[offset++] = 0;
  smb[offset++] = 0;
  smb[offset++] = 1;
  smb[offset++] = 0;
  memset(smb + offset, 0, 4 + 4 + 8 + 4 + 4 + 8 + 16);
  offset += 4 + 4 + 8 + 4 + 4 + 8 + 16;

  unsigned char body[64];
  size_t body_offset = 0;
  body[body_offset++] = 36;
  body[body_offset++] = 0;
  body[body_offset++] = 2;
  body[body_offset++] = 0;
  body[body_offset++] = 0;
  body[body_offset++] = 0;
  memset(body + body_offset, 0, 4);
  body_offset += 4;
  memset(body + body_offset, 0, 16);
  body_offset += 16;
  memset(body + body_offset, 0, 4);
  body_offset += 4;
  body[body_offset++] = 0x02;
  body[body_offset++] = 0x02;
  body[body_offset++] = 0x10;
  body[body_offset++] = 0x02;

  memcpy(smb + offset, body, body_offset);
  offset += body_offset;

  unsigned char frame[160];
  frame[0] = 0;
  frame[1] = (unsigned char)((offset >> 16) & 0xFF);
  frame[2] = (unsigned char)((offset >> 8) & 0xFF);
  frame[3] = (unsigned char)(offset & 0xFF);
  memcpy(frame + 4, smb, offset);
  hd_send_all(socket_fd, frame, offset + 4);
  hd_ssize_t reply = read_some(socket_fd, response, sizeof(response));
  hd_socket_close(socket_fd);
  if (reply > 8 && (unsigned char)response[4] == 0xFE) {
    report_ok("smb", "SMB2 negotiate reached");
  } else {
    report_fail("smb", "no SMB2 response");
  }
}

/* UDP services ---------------------------------------------------------- */

static void attack_dns(int port) {
  unsigned char query[512];
  size_t offset = 0;
  query[offset++] = 0x12;
  query[offset++] = 0x34;
  query[offset++] = 0x01;
  query[offset++] = 0x00;
  query[offset++] = 0;
  query[offset++] = 1;
  memset(query + offset, 0, 6);
  offset += 6;
  const char *name = "www.example.com";
  const char *part = name;
  while (*part) {
    const char *dot = strchr(part, '.');
    size_t length = dot ? (size_t)(dot - part) : strlen(part);
    query[offset++] = (unsigned char)length;
    memcpy(query + offset, part, length);
    offset += length;
    if (!dot) {
      break;
    }
    part = dot + 1;
  }
  query[offset++] = 0;
  query[offset++] = 0;
  query[offset++] = 1;
  query[offset++] = 0;
  query[offset++] = 1;

  unsigned char response[512];
  int received = udp_exchange(g_host, port, query, offset, response,
                              sizeof(response));
  if (received <= 0) {
    report_fail("dns", "no UDP response");
    return;
  }
  report_ok("dns", "A query answered (%d bytes)", received);

  if (g_token[0]) {
    char canary[256];
    if (g_dns_zone[0]) {
      snprintf(canary, sizeof(canary), "%s.%s", g_token, g_dns_zone);
    } else {
      snprintf(canary, sizeof(canary), "%s.canary.test", g_token);
    }
    unsigned char canary_query[512];
    size_t canary_offset = 0;
    canary_query[canary_offset++] = 0x12;
    canary_query[canary_offset++] = 0x35;
    canary_query[canary_offset++] = 0x01;
    canary_query[canary_offset++] = 0x00;
    canary_query[canary_offset++] = 0;
    canary_query[canary_offset++] = 1;
    memset(canary_query + canary_offset, 0, 6);
    canary_offset += 6;
    const char *canary_part = canary;
    while (*canary_part) {
      const char *dot = strchr(canary_part, '.');
      size_t length = dot ? (size_t)(dot - canary_part) : strlen(canary_part);
      canary_query[canary_offset++] = (unsigned char)length;
      memcpy(canary_query + canary_offset, canary_part, length);
      canary_offset += length;
      if (!dot) {
        break;
      }
      canary_part = dot + 1;
    }
    canary_query[canary_offset++] = 0;
    canary_query[canary_offset++] = 0;
    canary_query[canary_offset++] = 1;
    canary_query[canary_offset++] = 0;
    canary_query[canary_offset++] = 1;
    if (udp_exchange(g_host, port, canary_query, canary_offset, response,
                     sizeof(response)) > 0) {
      report_ok("dns", "canary name %s resolved", canary);
    } else {
      report_fail("dns", "canary name did not resolve");
    }
  }
}

static void attack_sip(int port) {
  const char *request =
      "OPTIONS sip:100@127.0.0.1 SIP/2.0\r\n"
      "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-attack\r\n"
      "From: <sip:scanner@localhost>;tag=attack\r\n"
      "To: <sip:100@127.0.0.1>\r\n"
      "Call-ID: attack-emulator\r\n"
      "CSeq: 1 OPTIONS\r\n"
      "User-Agent: HoneyDew-Attack-Emulator/1.0\r\n"
      "Content-Length: 0\r\n\r\n";
  unsigned char response[2048];
  int received = udp_exchange(g_host, port, (const unsigned char *)request,
                              strlen(request), response, sizeof(response));
  if (received > 0 && strstr((char *)response, "SIP/2.0 200")) {
    report_ok("sip", "OPTIONS answered");
  } else {
    report_fail("sip", "no SIP response");
  }
}

static void attack_snmp(int port) {
  unsigned char oid[] = {0x06, 0x09, 0x2B, 0x06, 0x01, 0x02,
                         0x01, 0x01, 0x01, 0x00};
  unsigned char varbind[32];
  size_t varbind_length = 0;
  varbind[varbind_length++] = 0x30;
  varbind[varbind_length++] = (unsigned char)(sizeof(oid) + 2);
  memcpy(varbind + varbind_length, oid, sizeof(oid));
  varbind_length += sizeof(oid);
  varbind[varbind_length++] = 0x05;
  varbind[varbind_length++] = 0x00;

  unsigned char pdu[64];
  size_t pdu_length = 0;
  pdu[pdu_length++] = 0xA0;
  pdu[pdu_length++] = (unsigned char)(varbind_length + 9);
  pdu[pdu_length++] = 0x02;
  pdu[pdu_length++] = 0x01;
  pdu[pdu_length++] = 0x01;
  pdu[pdu_length++] = 0x02;
  pdu[pdu_length++] = 0x01;
  pdu[pdu_length++] = 0x00;
  pdu[pdu_length++] = 0x02;
  pdu[pdu_length++] = 0x01;
  pdu[pdu_length++] = 0x00;
  memcpy(pdu + pdu_length, varbind, varbind_length);
  pdu_length += varbind_length;

  unsigned char request[128];
  size_t offset = 0;
  request[offset++] = 0x30;
  request[offset++] = (unsigned char)(pdu_length + 11);
  request[offset++] = 0x02;
  request[offset++] = 0x01;
  request[offset++] = 0x01;
  request[offset++] = 0x04;
  request[offset++] = 0x06;
  memcpy(request + offset, "public", 6);
  offset += 6;
  memcpy(request + offset, pdu, pdu_length);
  offset += pdu_length;

  unsigned char response[1024];
  int received = udp_exchange(g_host, port, request, offset, response,
                              sizeof(response));
  if (received > 2 && response[0] == 0x30) {
    report_ok("snmp", "GetRequest answered");
  } else {
    report_fail("snmp", "no SNMP response");
  }
}

static void attack_ntp(int port) {
  unsigned char request[48];
  memset(request, 0, sizeof(request));
  request[0] = 0x1B; /* VN=3, mode=client */
  unsigned char response[48];
  int received = udp_exchange(g_host, port, request, sizeof(request), response,
                              sizeof(response));
  if (received >= 48 && (response[0] & 0x07) == 4) {
    report_ok("ntp", "NTP server response received");
  } else {
    report_fail("ntp", "no NTP response");
  }
}

static void attack_tftp(int port) {
  const unsigned char request[] = {'\0', 1, 'b', 'a', 'c', 'k', 'u', 'p',
                                   '.', 'c', 'f', 'g', '\0', 'o', 'c', 't',
                                   'e', 't', '\0'};
  unsigned char response[256];
  int received = udp_exchange(g_host, port, request, sizeof(request), response,
                              sizeof(response));
  if (received >= 4 && response[0] == 0 && response[1] == 5) {
    report_ok("tftp", "RRQ rejected with ERROR packet");
  } else {
    report_fail("tftp", "no TFTP error response");
  }
}

/* Config / target setup ------------------------------------------------- */

static int load_config(void) {
  char error[256];
  json_value *root = json_parse_file(g_config_path, error, sizeof(error));
  if (!root) {
    fprintf(stderr, "error: %s\n", error);
    return -1;
  }
  const char *profile = json_object_string(root, "profile", NULL);
  if (profile && profile[0] && !g_profile_forced) {
    snprintf(g_profile, sizeof(g_profile), "%s", profile);
  }
  const json_value *audit = json_object_get(root, "audit");
  if (audit && audit->type == JSON_OBJECT) {
    const char *dir = json_object_string(audit, "dir", NULL);
    if (dir && dir[0]) {
      snprintf(g_audit_dir, sizeof(g_audit_dir), "%s", dir);
    }
  }
  const json_value *canary = json_object_get(root, "canary");
  if (canary && canary->type == JSON_OBJECT) {
    const char *value = json_object_string(canary, "http_token", NULL);
    if (value) {
      snprintf(g_token, sizeof(g_token), "%s", value);
    }
    const char *zone = json_object_string(canary, "dns_zone", NULL);
    if (zone) {
      snprintf(g_dns_zone, sizeof(g_dns_zone), "%s", zone);
    }
  }

  const json_value *services = json_object_get(root, "services");
  int opencanary = services && services->type == JSON_OBJECT;
  for (size_t i = 0; i < target_count; i++) {
    attack_target_t *target = &targets[i];
    int production = hd_strcasecmp(g_profile, "production") == 0;
    target->port = production ? target->production_port : target->development_port;
    target->enabled = 1;
    if (opencanary) {
      const json_value *entry = json_object_get(services, target->name);
      if (!entry || entry->type != JSON_OBJECT) {
        target->enabled = hd_strcasecmp(g_profile, "opencanary") != 0;
      } else {
        target->enabled =
            json_object_boolean(entry, "enabled", 1);
        target->port = json_object_integer(entry, "port", target->port);
      }
    }
  }
  json_free(root);
  return 0;
}

static int load_token_file(void) {
  if (g_token[0]) {
    return 0;
  }
  char path[768];
  snprintf(path, sizeof(path), "%s/canary.token", g_audit_dir);
  FILE *file = fopen(path, "r");
  if (!file) {
    snprintf(path, sizeof(path), "/var/lib/honeydew/logs/audit/canary.token");
    file = fopen(path, "r");
  }
  if (!file) {
    return -1;
  }
  if (!fgets(g_token, sizeof(g_token), file)) {
    fclose(file);
    return -1;
  }
  fclose(file);
  g_token[strcspn(g_token, "\r\n")] = '\0';
  return 0;
}

int main(int argc, char **argv) {
  for (int i = 1; i < argc; i++) {
    const char *argument = argv[i];
    if (strcmp(argument, "-h") == 0 || strcmp(argument, "--help") == 0) {
      usage(stdout);
      return 0;
    }
    if (strcmp(argument, "-v") == 0 || strcmp(argument, "--version") == 0) {
      printf("HoneyDew attack emulator %s\n", "1.0.0");
      return 0;
    }
    if ((strcmp(argument, "-H") == 0 || strcmp(argument, "--host") == 0) &&
        i + 1 < argc) {
      snprintf(g_host, sizeof(g_host), "%s", argv[++i]);
    } else if ((strcmp(argument, "-c") == 0 ||
                strcmp(argument, "--config") == 0) &&
               i + 1 < argc) {
      snprintf(g_config_path, sizeof(g_config_path), "%s", argv[++i]);
    } else if ((strcmp(argument, "-p") == 0 ||
                strcmp(argument, "--profile") == 0) &&
               i + 1 < argc) {
      snprintf(g_profile, sizeof(g_profile), "%s", argv[++i]);
      g_profile_forced = 1;
    } else if (strcmp(argument, "--token") == 0 && i + 1 < argc) {
      snprintf(g_token, sizeof(g_token), "%s", argv[++i]);
    } else if (strcmp(argument, "--only") == 0 && i + 1 < argc) {
      snprintf(g_only, sizeof(g_only), "%s", argv[++i]);
    } else if (strcmp(argument, "--timeout") == 0 && i + 1 < argc) {
      g_timeout_ms = atoi(argv[++i]);
      if (g_timeout_ms < 100) {
        g_timeout_ms = 100;
      }
    } else if (strcmp(argument, "--port") == 0 && i + 1 < argc) {
      char *value = argv[++i];
      char *equals = strchr(value, '=');
      if (equals) {
        *equals = '\0';
        attack_target_t *target = target_find(value);
        if (target) {
          target->port = atoi(equals + 1);
        }
      }
    } else {
      fprintf(stderr, "error: unknown option %s\n", argument);
      usage(stderr);
      return 2;
    }
  }

  if (!g_config_path[0]) {
    snprintf(g_config_path, sizeof(g_config_path), "config/honeydew.json");
    if (!hd_path_exists(g_config_path)) {
      g_config_path[0] = '\0';
    }
  }

  if (hd_socket_init() != 0) {
    fprintf(stderr, "error: socket initialisation failed\n");
    return 1;
  }

  if (g_config_path[0]) {
    if (load_config() != 0) {
      hd_socket_cleanup();
      return 1;
    }
  } else {
    int production = hd_strcasecmp(g_profile, "production") == 0;
    for (size_t i = 0; i < target_count; i++) {
      targets[i].port =
          production ? targets[i].production_port : targets[i].development_port;
    }
  }
  load_token_file();

  printf("HoneyDew attack emulator\n");
  printf("target: %s  profile: %s  config: %s\n\n", g_host, g_profile,
         g_config_path[0] ? g_config_path : "none");

  for (size_t i = 0; i < target_count; i++) {
    attack_target_t *target = &targets[i];
    if (!target->enabled || !target_selected(target)) {
      continue;
    }
    if (strcmp(target->name, "http") == 0) {
      attack_http(target->port);
    } else if (strcmp(target->name, "elasticsearch") == 0) {
      attack_elasticsearch(target->port);
    } else if (strcmp(target->name, "ssh") == 0) {
      attack_ssh(target->port);
    } else if (strcmp(target->name, "ftp") == 0) {
      attack_ftp(target->port);
    } else if (strcmp(target->name, "telnet") == 0) {
      attack_telnet(target->port);
    } else if (strcmp(target->name, "smtp") == 0) {
      attack_smtp(target->port);
    } else if (strcmp(target->name, "pop3") == 0) {
      attack_pop3(target->port);
    } else if (strcmp(target->name, "imap") == 0) {
      attack_imap(target->port);
    } else if (strcmp(target->name, "mysql") == 0) {
      attack_mysql(target->port);
    } else if (strcmp(target->name, "postgresql") == 0) {
      attack_postgres_like("postgresql", target->port);
    } else if (strcmp(target->name, "questdb") == 0) {
      attack_postgres_like("questdb", target->port);
    } else if (strcmp(target->name, "redis") == 0) {
      attack_redis(target->port);
    } else if (strcmp(target->name, "memcached") == 0) {
      attack_memcached(target->port);
    } else if (strcmp(target->name, "vnc") == 0) {
      attack_vnc(target->port);
    } else if (strcmp(target->name, "socks5") == 0) {
      attack_socks5(target->port);
    } else if (strcmp(target->name, "mqtt") == 0) {
      attack_mqtt(target->port);
    } else if (strcmp(target->name, "mssql") == 0) {
      attack_mssql(target->port);
    } else if (strcmp(target->name, "smb") == 0) {
      attack_smb(target->port);
    } else if (strcmp(target->name, "dns") == 0) {
      attack_dns(target->port);
    } else if (strcmp(target->name, "dns-tcp") == 0) {
      /* DNS over TCP is exercised by the integration suite; the emulator
         focuses on the UDP path and the canary. */
      report_skip("dns-tcp", "UDP path and canary covered by dns target");
    } else if (strcmp(target->name, "sip") == 0) {
      attack_sip(target->port);
    } else if (strcmp(target->name, "snmp") == 0) {
      attack_snmp(target->port);
    } else if (strcmp(target->name, "ntp") == 0) {
      attack_ntp(target->port);
    } else if (strcmp(target->name, "tftp") == 0) {
      attack_tftp(target->port);
    }
  }

  printf("\nsummary: %d probes reached, %d failed, %d skipped\n", g_reached, g_failed,
         g_skipped);
  hd_socket_cleanup();
  return g_reached > 0 && g_failed == 0 ? 0 : 1;
}
