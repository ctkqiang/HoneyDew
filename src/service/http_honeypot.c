/* SPDX-License-Identifier: MIT */
#include "../include/audit.h"
#include "../include/config.h"
#include "../include/connection.h"
#include "../include/dispatcher.h"
#include "../include/json.h"
#include "../include/logger.h"
#include "../include/platform.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HTTP_MAX_HEADER 16384
#define HTTP_MAX_BODY 16384
#define HTTP_MAX_REQUESTS 20
#define HTTP_CANARY_GIF_LEN 43

typedef struct {
  char method[16];
  char target[2048];
  char path[1024];
  char query[512];
  char version[16];
  char host[256];
  char user_agent[512];
  char authorization[768];
  char content_type[128];
  char cookie[768];
  char connection[32];
  unsigned char *body;
  size_t body_length;
} http_request_t;

static const unsigned char CANARY_GIF[HTTP_CANARY_GIF_LEN] = {
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x21, 0xF9, 0x04, 0x01, 0x00,
    0x00, 0x00, 0x00, 0x2C, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
    0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3B};

static int base64_decode(const char *input, unsigned char *output,
                         size_t output_size) {
  static const int table[256] = {
      ['A'] = 0,  ['B'] = 1,  ['C'] = 2,  ['D'] = 3,  ['E'] = 4,  ['F'] = 5,
      ['G'] = 6,  ['H'] = 7,  ['I'] = 8,  ['J'] = 9,  ['K'] = 10, ['L'] = 11,
      ['M'] = 12, ['N'] = 13, ['O'] = 14, ['P'] = 15, ['Q'] = 16, ['R'] = 17,
      ['S'] = 18, ['T'] = 19, ['U'] = 20, ['V'] = 21, ['W'] = 22, ['X'] = 23,
      ['Y'] = 24, ['Z'] = 25, ['a'] = 26, ['b'] = 27, ['c'] = 28, ['d'] = 29,
      ['e'] = 30, ['f'] = 31, ['g'] = 32, ['h'] = 33, ['i'] = 34, ['j'] = 35,
      ['k'] = 36, ['l'] = 37, ['m'] = 38, ['n'] = 39, ['o'] = 40, ['p'] = 41,
      ['q'] = 42, ['r'] = 43, ['s'] = 44, ['t'] = 45, ['u'] = 46, ['v'] = 47,
      ['w'] = 48, ['x'] = 49, ['y'] = 50, ['z'] = 51, ['0'] = 52, ['1'] = 53,
      ['2'] = 54, ['3'] = 55, ['4'] = 56, ['5'] = 57, ['6'] = 58, ['7'] = 59,
      ['8'] = 60, ['9'] = 61, ['+'] = 62, ['/'] = 63};

  size_t length = strlen(input);
  size_t out = 0;
  unsigned int accumulator = 0;
  int bits = 0;

  for (size_t i = 0; i < length && out + 1 < output_size; i++) {
    unsigned char c = (unsigned char)input[i];
    if (c == '=' || c == '\r' || c == '\n' || c == ' ') {
      continue;
    }
    accumulator = (accumulator << 6) | (unsigned int)table[c];
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      output[out++] = (unsigned char)((accumulator >> bits) & 0xFF);
    }
  }
  output[out] = '\0';
  return (int)out;
}

static void url_decode(const char *input, char *output, size_t output_size) {
  size_t written = 0;
  for (size_t i = 0; input[i] != '\0' && written + 1 < output_size; i++) {
    if (input[i] == '%' && isxdigit((unsigned char)input[i + 1]) &&
        isxdigit((unsigned char)input[i + 2])) {
      char hex[3] = {input[i + 1], input[i + 2], '\0'};
      int value = (int)strtol(hex, NULL, 16);
      if (value != 0) {
        output[written++] = (char)value;
      }
      i += 2;
    } else if (input[i] == '+') {
      output[written++] = ' ';
    } else {
      output[written++] = input[i];
    }
  }
  output[written] = '\0';
}

static void html_escape(const char *input, char *output, size_t output_size) {
  size_t written = 0;
  for (size_t i = 0; input && input[i] && written + 7 < output_size; i++) {
    switch (input[i]) {
    case '<':
      memcpy(output + written, "&lt;", 4);
      written += 4;
      break;
    case '>':
      memcpy(output + written, "&gt;", 4);
      written += 4;
      break;
    case '&':
      memcpy(output + written, "&amp;", 5);
      written += 5;
      break;
    case '"':
      memcpy(output + written, "&quot;", 6);
      written += 6;
      break;
    case '\'':
      memcpy(output + written, "&#39;", 5);
      written += 5;
      break;
    default:
      output[written++] = input[i];
      break;
    }
  }
  if (output_size) {
    output[written] = '\0';
  }
}

static int send_response(connection_t *connection, int status,
                         const char *status_text, const char *content_type,
                         const char *extra_headers, const unsigned char *body,
                         size_t body_length, int keep_alive, int head_only) {
  char timestamp[64];
  time_t now = time(NULL);
  struct tm tm_value;
  char date[64] = "";
  if (hd_gmtime_r(&now, &tm_value)) {
    strftime(date, sizeof(date), "%a, %d %b %Y %H:%M:%S GMT", &tm_value);
  }
  (void)timestamp;

  char header[2048];
  const char *server = "Apache/2.4.49 (Ubuntu)";
  const char *persona = connection->persona;
  if (strncmp(persona, "nginx", 5) == 0) {
    server = "nginx/1.18.0 (Ubuntu)";
  } else if (strncmp(persona, "elastic", 7) == 0) {
    server = "Elasticsearch/7.10.2";
  } else if (strncmp(persona, "iis", 3) == 0) {
    server = "Microsoft-IIS/10.0";
  } else if (hd_strcasecmp(persona, "nasLogin") == 0 ||
             hd_strcasecmp(persona, "synology") == 0) {
    server = "nginx";
  }

  int header_length = snprintf(
      header, sizeof(header),
      "HTTP/1.1 %d %s\r\nDate: %s\r\nServer: %s\r\n"
      "Content-Type: %s\r\nContent-Length: %zu\r\nConnection: %s\r\n"
      "X-Content-Type-Options: nosniff\r\n%s\r\n",
      status, status_text, date, server, content_type, body_length,
      keep_alive ? "keep-alive" : "close", extra_headers ? extra_headers : "");
  if (header_length <= 0) {
    return -1;
  }

  if (hd_send_all(connection->socket_file_descriptor, header,
                  (size_t)header_length) < 0) {
    return -1;
  }
  if (!head_only && body && body_length > 0) {
    if (hd_send_all(connection->socket_file_descriptor, body, body_length) < 0) {
      return -1;
    }
  }
  return 0;
}

static int send_text(connection_t *connection, int status,
                     const char *status_text, const char *content_type,
                     const char *body, int keep_alive, int head_only) {
  return send_response(connection, status, status_text, content_type, NULL,
                       (const unsigned char *)body, strlen(body), keep_alive,
                       head_only);
}

static void trim(char *text) {
  char *start = text;
  while (*start == ' ' || *start == '\t') {
    start++;
  }
  if (start != text) {
    memmove(text, start, strlen(start) + 1);
  }
  size_t length = strlen(text);
  while (length > 0 && (text[length - 1] == ' ' || text[length - 1] == '\t' ||
                        text[length - 1] == '\r' ||
                        text[length - 1] == '\n')) {
    text[--length] = '\0';
  }
}

static const char *header_value(const char *headers, const char *name) {
  static HD_THREAD_LOCAL char value[768];
  size_t name_length = strlen(name);
  const char *line = headers;

  while (line && *line) {
    const char *end = strstr(line, "\r\n");
    size_t line_length = end ? (size_t)(end - line) : strlen(line);
    if (line_length > name_length && hd_strncasecmp(line, name, name_length) == 0 &&
        line[name_length] == ':') {
      const char *start = line + name_length + 1;
      while (*start == ' ' || *start == '\t') {
        start++;
      }
      size_t length = (size_t)(line + line_length - start);
      if (length >= sizeof(value)) {
        length = sizeof(value) - 1;
      }
      memcpy(value, start, length);
      value[length] = '\0';
      trim(value);
      return value;
    }
    if (!end) {
      break;
    }
    line = end + 2;
  }
  return NULL;
}

static size_t read_http_request(connection_t *connection, unsigned char **buffer,
                                size_t *capacity) {
  size_t used = 0;
  *capacity = 8192;
  *buffer = malloc(*capacity);
  if (!*buffer) {
    return 0;
  }

  for (;;) {
    if (used + 2048 >= *capacity) {
      if (*capacity >= HTTP_MAX_HEADER + HTTP_MAX_BODY) {
        break;
      }
      size_t next = *capacity * 2;
      unsigned char *resized = realloc(*buffer, next);
      if (!resized) {
        break;
      }
      *buffer = resized;
      *capacity = next;
    }

    hd_ssize_t received =
        hd_recv(connection->socket_file_descriptor, *buffer + used,
                *capacity - used - 1);
    if (received <= 0) {
      break;
    }
    used += (size_t)received;
    (*buffer)[used] = '\0';

    unsigned char *end = (unsigned char *)strstr((char *)*buffer, "\r\n\r\n");
    if (end) {
      size_t header_size = (size_t)(end - *buffer) + 4;
      const char *length_text = header_value((char *)*buffer, "Content-Length");
      size_t content_length = length_text ? (size_t)strtoul(length_text, NULL, 10)
                                          : 0;
      if (content_length > HTTP_MAX_BODY) {
        content_length = HTTP_MAX_BODY;
      }
      if (used >= header_size + content_length) {
        return used;
      }
      if (used >= HTTP_MAX_HEADER + HTTP_MAX_BODY) {
        return used;
      }
      continue;
    }

    if (used >= HTTP_MAX_HEADER) {
      return used;
    }
  }
  return used;
}

static void parse_request(unsigned char *buffer, size_t length,
                          http_request_t *request) {
  memset(request, 0, sizeof(*request));
  char *text = (char *)buffer;
  char *header_end = strstr(text, "\r\n\r\n");
  if (!header_end) {
    return;
  }
  *header_end = '\0';
  request->body = (unsigned char *)(header_end + 4);
  if ((size_t)(request->body - buffer) < length) {
    request->body_length = length - (size_t)(request->body - buffer);
  }

  char *line = text;
  char *next = strstr(line, "\r\n");
  if (next) {
    *next = '\0';
  }
  char *space1 = strchr(line, ' ');
  if (space1) {
    *space1 = '\0';
    snprintf(request->method, sizeof(request->method), "%s", line);
    char *target = space1 + 1;
    char *space2 = strchr(target, ' ');
    if (space2) {
      *space2 = '\0';
      snprintf(request->version, sizeof(request->version), "%s", space2 + 1);
      snprintf(request->target, sizeof(request->target), "%s", target);
    }
  }
  if (next) {
    line = next + 2;
  } else {
    line = NULL;
  }

  const char *host = header_value(line, "Host");
  if (host) {
    snprintf(request->host, sizeof(request->host), "%s", host);
  }
  const char *user_agent = header_value(line, "User-Agent");
  if (user_agent) {
    snprintf(request->user_agent, sizeof(request->user_agent), "%s", user_agent);
  }
  const char *authorization = header_value(line, "Authorization");
  if (authorization) {
    snprintf(request->authorization, sizeof(request->authorization), "%s",
             authorization);
  }
  const char *content_type = header_value(line, "Content-Type");
  if (content_type) {
    snprintf(request->content_type, sizeof(request->content_type), "%s",
             content_type);
  }
  const char *cookie = header_value(line, "Cookie");
  if (cookie) {
    snprintf(request->cookie, sizeof(request->cookie), "%s", cookie);
  }
  const char *connection_header = header_value(line, "Connection");
  if (connection_header) {
    snprintf(request->connection, sizeof(request->connection), "%s",
             connection_header);
  }

  char *target = request->target;
  if (hd_strncasecmp(target, "http://", 7) == 0) {
    char *slash = strchr(target + 7, '/');
    if (slash) {
      memmove(target, slash, strlen(slash) + 1);
    }
  }

  char *query = strchr(target, '?');
  if (query) {
    *query = '\0';
    snprintf(request->query, sizeof(request->query), "%.511s", query + 1);
  }
  url_decode(target, request->path, sizeof(request->path));
  if (request->path[0] != '/') {
    size_t length = strlen(request->path);
    if (length + 2 > sizeof(request->path)) {
      length = sizeof(request->path) - 2;
    }
    memmove(request->path + 1, request->path, length);
    request->path[0] = '/';
    request->path[length + 1] = '\0';
  }
}

static int is_scanner_agent(const char *agent) {
  static const char *scanners[] = {"sqlmap",  "nikto",   "nuclei", "masscan",
                                   "zgrab",   "nmap",    "gobuster", "feroxbuster",
                                   "ffuf",    "dirbuster", "wpscan", "acunetix",
                                   "netsparker", "burp", "python-requests",
                                   NULL};
  if (!agent) {
    return 0;
  }
  char lowered[512];
  size_t length = strlen(agent);
  if (length >= sizeof(lowered)) {
    length = sizeof(lowered) - 1;
  }
  for (size_t i = 0; i < length; i++) {
    lowered[i] = (char)tolower((unsigned char)agent[i]);
  }
  lowered[length] = '\0';
  for (int i = 0; scanners[i]; i++) {
    if (strstr(lowered, scanners[i])) {
      return 1;
    }
  }
  return 0;
}

static int is_exploit_path(const char *path, const char *query) {
  static const char *markers[] = {
      "../",        "..%2f",      "/etc/passwd", "/etc/shadow",
      "phpunit",    "eval-stdin", "wp-config",   "xmlrpc.php",
      "actuator",   "jndi:",      "${jndi",      "cgi-bin",
      "manager/html", "solr/",    "boaform",     "hnap1",
      "shell",      "cmd.exe",    "autodiscover", "owa/",
      "vendor/",    ".git/",      "jnlp",        "struts",
      "web-inf",    "meta-inf",   "login.action", "console",
      NULL};
  for (int i = 0; markers[i]; i++) {
    if (strstr(path, markers[i]) || (query && strstr(query, markers[i]))) {
      return 1;
    }
  }
  return 0;
}

static int contains_token(const char *text, const char *token) {
  return text && token && token[0] && strstr(text, token) != NULL;
}

static void extract_credentials(connection_t *connection,
                                const http_request_t *request,
                                const char *session_id) {
  char username[192] = "";
  char password[192] = "";

  if (request->body_length > 0) {
    char body[HTTP_MAX_BODY + 1];
    size_t length = request->body_length;
    if (length > HTTP_MAX_BODY) {
      length = HTTP_MAX_BODY;
    }
    memcpy(body, request->body, length);
    body[length] = '\0';

    if (strstr(request->content_type, "application/json")) {
      char error[128];
      json_value *document = json_parse(body, error, sizeof(error));
      if (document) {
        const char *user =
            json_object_string(document, "username", NULL);
        if (!user) {
          user = json_object_string(document, "user", NULL);
        }
        if (!user) {
          user = json_object_string(document, "email", NULL);
        }
        const char *pass =
            json_object_string(document, "password", NULL);
        if (!pass) {
          pass = json_object_string(document, "pass", NULL);
        }
        if (user) {
          snprintf(username, sizeof(username), "%s", user);
        }
        if (pass) {
          snprintf(password, sizeof(password), "%s", pass);
        }
        json_free(document);
      }
    } else {
      char *cursor = body;
      while (cursor && *cursor) {
        char *ampersand = strchr(cursor, '&');
        if (ampersand) {
          *ampersand = '\0';
        }
        char key[64];
        char value[192];
        char *equals = strchr(cursor, '=');
        if (equals) {
          *equals = '\0';
          url_decode(cursor, key, sizeof(key));
          url_decode(equals + 1, value, sizeof(value));
          if (hd_strcasecmp(key, "username") == 0 ||
              hd_strcasecmp(key, "user") == 0 ||
              hd_strcasecmp(key, "email") == 0 ||
              hd_strcasecmp(key, "login") == 0) {
            snprintf(username, sizeof(username), "%s", value);
          }
          if (hd_strcasecmp(key, "password") == 0 ||
              hd_strcasecmp(key, "pass") == 0 ||
              hd_strcasecmp(key, "passwd") == 0) {
            snprintf(password, sizeof(password), "%s", value);
          }
        }
        cursor = ampersand ? ampersand + 1 : NULL;
      }
    }
  }

  if (!username[0] && request->authorization[0]) {
    const char *basic = strstr(request->authorization, "Basic ");
    if (!basic) {
      basic = strstr(request->authorization, "basic ");
    }
    if (basic) {
      unsigned char decoded[512];
      if (base64_decode(basic + 6, decoded, sizeof(decoded)) > 0) {
        char *colon = strchr((char *)decoded, ':');
        if (colon) {
          *colon = '\0';
          snprintf(username, sizeof(username), "%.191s", (char *)decoded);
          snprintf(password, sizeof(password), "%.191s", colon + 1);
        }
      }
    }
  }

  if (username[0] || password[0]) {
    audit_record_auth(&g_audit, connection->protocol, connection->remote_ip,
                      connection->remote_port, session_id, username, password,
                      0);
    UTILITIES_LOG_WARN("[http] credential captured user=\"%s\" pass=\"%s\" "
                       "from %s:%d",
                       username, password, connection->remote_ip,
                       connection->remote_port);
  }
}

static int is_decoy_path(const char *path) {
  static const char *decoys[] = {
      "/.git/config",
      "/.git/HEAD",
      "/.git/index",
      "/.env",
      "/.env.bak",
      "/.env.production",
      "/.aws/credentials",
      "/.docker/config.json",
      "/.ssh/id_rsa",
      "/id_rsa",
      "/wp-config.php.bak",
      "/wp-config.php~",
      "/backup.sql",
      "/backup.zip",
      "/backup.tar",
      "/backup.tar",
      "/database.sql",
      "/docker-compose.yml",
      "/docker-compose.yaml",
      "/config.json",
      "/config.yml",
      "/composer.lock",
      "/package-lock.json",
      "/server-status",
      "/phpinfo.php",
      "/info.php",
      "/actuator/env",
      "/actuator/health",
      "/actuator",
      "/mcp.json",
      "/.well-known/mcp.json",
      "/openapi.json",
      "/swagger.json",
      "/api-docs",
      "/swagger-ui.html",
      "/graphql",
      "/.DS_Store",
      "/WEB-INF/web.xml",
      "/administrator/manifests/files/joomla.xml",
      "/CHANGELOG.md",
      "/debug.log",
      "/error.log",
      "/.svn/entries",
      "/.hg/hgrc",
      NULL};
  for (int i = 0; decoys[i]; i++) {
    if (strcmp(path, decoys[i]) == 0) {
      return 1;
    }
  }
  return 0;
}

static void build_canary_url(char *buffer, size_t buffer_len,
                             const http_request_t *request,
                             connection_t *connection) {
  const honeydew_config_t *config = config_active();
  const char *host = request->host[0] ? request->host : "";
  char safe_host[256] = "";
  size_t written = 0;
  for (size_t i = 0; host[i] && written + 1 < sizeof(safe_host); i++) {
    unsigned char c = (unsigned char)host[i];
    if (isalnum(c) || c == '.' || c == ':' || c == '-' || c == '[' ||
        c == ']') {
      safe_host[written++] = host[i];
    }
  }
  safe_host[written] = '\0';
  if (!safe_host[0]) {
    snprintf(safe_host, sizeof(safe_host), "%s:%d", connection->remote_ip,
             connection->local_port);
  }
  snprintf(buffer, buffer_len, "http://%s%s/%s", safe_host,
           config ? config->canary_http_path : "/canary",
           config && config->canary_http_token[0]
               ? config->canary_http_token
               : "honeydew-canary");
}

static uint32_t crc32_bytes(const unsigned char *data, size_t length) {
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < length; i++) {
    crc ^= data[i];
    for (int bit = 0; bit < 8; bit++) {
      crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1)));
    }
  }
  return crc ^ 0xFFFFFFFFu;
}

static void put_le32(unsigned char *buffer, uint32_t value) {
  buffer[0] = (unsigned char)(value & 0xFF);
  buffer[1] = (unsigned char)((value >> 8) & 0xFF);
  buffer[2] = (unsigned char)((value >> 16) & 0xFF);
  buffer[3] = (unsigned char)((value >> 24) & 0xFF);
}

static void put_le16(unsigned char *buffer, uint16_t value) {
  buffer[0] = (unsigned char)(value & 0xFF);
  buffer[1] = (unsigned char)(value >> 8);
}

static size_t build_zip(const char *name, const char *content,
                        unsigned char *output, size_t capacity) {
  size_t name_length = strlen(name);
  size_t content_length = strlen(content);
  size_t local_size = 30 + name_length + content_length;
  size_t central_size = 46 + name_length;
  size_t total = local_size + central_size + 22;
  uint32_t crc = crc32_bytes((const unsigned char *)content, content_length);

  if (total > capacity) {
    return 0;
  }
  memset(output, 0, total);

  unsigned char *local = output;
  put_le32(local + 0, 0x04034B50u);
  put_le16(local + 4, 20);
  put_le16(local + 6, 0);
  put_le16(local + 8, 0);
  put_le16(local + 10, 0);
  put_le16(local + 12, 0);
  put_le32(local + 14, crc);
  put_le32(local + 18, (uint32_t)content_length);
  put_le32(local + 22, (uint32_t)content_length);
  put_le16(local + 26, (uint16_t)name_length);
  put_le16(local + 28, 0);
  memcpy(local + 30, name, name_length);
  memcpy(local + 30 + name_length, content, content_length);

  unsigned char *central = output + local_size;
  put_le32(central + 0, 0x02014B50u);
  put_le16(central + 4, 20);
  put_le16(central + 6, 20);
  put_le16(central + 8, 0);
  put_le16(central + 10, 0);
  put_le16(central + 12, 0);
  put_le16(central + 14, 0);
  put_le32(central + 16, crc);
  put_le32(central + 20, (uint32_t)content_length);
  put_le32(central + 24, (uint32_t)content_length);
  put_le16(central + 28, (uint16_t)name_length);
  put_le16(central + 30, 0);
  put_le16(central + 32, 0);
  put_le16(central + 34, 0);
  put_le16(central + 36, 0);
  put_le32(central + 38, 0);
  put_le32(central + 42, 0);
  memcpy(central + 46, name, name_length);

  unsigned char *end = central + central_size;
  put_le32(end + 0, 0x06054B50u);
  put_le16(end + 4, 0);
  put_le16(end + 6, 0);
  put_le16(end + 8, 1);
  put_le16(end + 10, 1);
  put_le32(end + 12, (uint32_t)central_size);
  put_le32(end + 16, (uint32_t)local_size);
  put_le16(end + 20, 0);

  return total;
}

static size_t build_tar(const char *name, const char *content,
                        unsigned char *output, size_t capacity) {
  size_t name_length = strlen(name);
  size_t content_length = strlen(content);
  size_t header_size = 512;
  size_t data_blocks = (content_length + 511) / 512;
  size_t total = header_size + data_blocks * 512 + 1024;
  if (name_length > 99 || total > capacity) {
    return 0;
  }
  memset(output, 0, total);
  unsigned char *header = output;
  memcpy(header, name, name_length);
  snprintf((char *)header + 100, 8, "%07o", 0644);
  snprintf((char *)header + 108, 8, "%07o", 0);
  snprintf((char *)header + 116, 8, "%07o", 0);
  snprintf((char *)header + 124, 12, "%011o", (unsigned int)content_length);
  snprintf((char *)header + 136, 12, "%011o", 0);
  memset(header + 148, ' ', 8);
  header[156] = '0';
  memcpy(header + 257, "ustar", 5);
  memcpy(header + 263, "00", 2);
  unsigned int checksum = 0;
  for (int i = 0; i < 512; i++) {
    checksum += header[i];
  }
  snprintf((char *)header + 148, 8, "%06o", checksum);
  header[154] = '\0';
  memcpy(output + 512, content, content_length);
  return total;
}

static int serve_decoy(connection_t *connection, const http_request_t *request,
                       int keep_alive) {
  char canary_url[640];
  char escaped_url[1280];
  char body[16384];
  char escaped_path[2048];
  build_canary_url(canary_url, sizeof(canary_url), request, connection);
  json_escape(canary_url, escaped_url, sizeof(escaped_url));
  html_escape(request->path, escaped_path, sizeof(escaped_path));

  if (strcmp(request->path, "/.git/config") == 0) {
    snprintf(body, sizeof(body),
             "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
             "\tbare = false\n\tlogallrefupdates = true\n"
             "[remote \"origin\"]\n\turl = %s.git\n"
             "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
             "[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n",
             canary_url);
    return send_text(connection, 200, "OK", "text/plain; charset=UTF-8", body,
                     keep_alive, strcmp(request->method, "HEAD") == 0);
  }

  if (strcmp(request->path, "/.git/HEAD") == 0) {
    return send_text(connection, 200, "OK", "text/plain; charset=UTF-8",
                     "ref: refs/heads/main\n", keep_alive, 0);
  }

  if (strcmp(request->path, "/.git/index") == 0) {
    return send_response(connection, 200, "OK", "application/octet-stream",
                         NULL, (const unsigned char *)"DIRC\0\0\0\2\0\0\0\1",
                         12, keep_alive, 0);
  }

  if (strcmp(request->path, "/.env") == 0 ||
      strcmp(request->path, "/.env.bak") == 0 ||
      strcmp(request->path, "/.env.production") == 0) {
    snprintf(body, sizeof(body),
             "APP_ENV=production\nAPP_DEBUG=false\nAPP_KEY=base64:"
             "Q2FueWFyeVRva2VuUHJvZHVjdGlvbktleTAxMjM0NTY3ODk=\n"
             "DB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\n"
             "DB_DATABASE=admin\nDB_USERNAME=admin\nDB_PASSWORD=HoneyDew_Decoy_2024\n"
             "REDIS_HOST=127.0.0.1\nREDIS_PASSWORD=null\n"
             "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7HONEYDEW\n"
             "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/HONEYDEWDECOYKEY\n"
             "AWS_DEFAULT_REGION=us-east-1\n"
             "BACKUP_URL=%s/backup.zip\n", canary_url);
    return send_text(connection, 200, "OK", "text/plain; charset=UTF-8", body,
                     keep_alive, 0);
  }

  if (strcmp(request->path, "/.aws/credentials") == 0) {
    snprintf(body, sizeof(body),
             "[default]\naws_access_key_id = AKIAIOSFODNN7HONEYDEW\n"
             "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/HONEYDEWDECOYKEY\n"
             "region = us-east-1\n# rotated at %s\n", canary_url);
    return send_text(connection, 200, "OK", "text/plain; charset=UTF-8", body,
                     keep_alive, 0);
  }

  if (strcmp(request->path, "/.docker/config.json") == 0) {
    snprintf(body, sizeof(body),
             "{\"auths\":{\"registry.internal\":{\"auth\":\"YWRtaW46SG9uZXlEZXdEZWNveTIwMjQ=\"},"
             "\"canary\":\"%s\"}}", escaped_url);
    return send_text(connection, 200, "OK", "application/json", body,
                     keep_alive, 0);
  }

  if (strcmp(request->path, "/.ssh/id_rsa") == 0 ||
      strcmp(request->path, "/id_rsa") == 0) {
    snprintf(body, sizeof(body),
             "-----BEGIN OPENSSH PRIVATE KEY-----\n"
             "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn\n"
             "NhAAAAAwEAAQAAAYEAxHONEYDEWDECOYKEYNOTAREALPRIVATEKEYxxxxxxxxxxxxxxxx\n"
             "-----END OPENSSH PRIVATE KEY-----\n# %s\n", canary_url);
    return send_text(connection, 200, "OK", "text/plain; charset=UTF-8", body,
                     keep_alive, 0);
  }

  if (strcmp(request->path, "/wp-config.php.bak") == 0 ||
      strcmp(request->path, "/wp-config.php~") == 0) {
    snprintf(body, sizeof(body),
             "<?php\ndefine('DB_NAME', 'wordpress');\ndefine('DB_USER', 'wp_admin');\n"
             "define('DB_PASSWORD', 'HoneyDew_WP_Decoy_2024');\ndefine('DB_HOST', 'localhost');\n"
             "define('AUTH_KEY', 'canary-%s');\n$table_prefix = 'wp_';\n"
             "/*#%s*/\n", escaped_url, escaped_url);
    return send_text(connection, 200, "OK", "text/plain; charset=UTF-8", body,
                     keep_alive, 0);
  }

  if (strcmp(request->path, "/backup.sql") == 0 ||
      strcmp(request->path, "/database.sql") == 0) {
    snprintf(body, sizeof(body),
             "-- MySQL dump 10.13 Distrib 5.7.42\n-- Host: localhost Database: admin\n"
             "-- ------------------------------------------------------\n"
             "CREATE TABLE `users` (`id` int(11) NOT NULL AUTO_INCREMENT,"
             "`username` varchar(64),`password` varchar(255),PRIMARY KEY (`id`));\n"
             "INSERT INTO `users` VALUES (1,'admin','$2y$10$HoneyDewDecoyHashNotReal'),"
             "(2,'backup','$2y$10$AnotherDecoyHash');\n"
             "-- canary: %s\n", canary_url);
    return send_text(connection, 200, "OK", "application/sql", body, keep_alive,
                     0);
  }

  if (strcmp(request->path, "/backup.zip") == 0 ||
      strcmp(request->path, "/backup.tar") == 0) {
    char archive_text[1024];
    snprintf(archive_text, sizeof(archive_text),
             "HoneyDew decoy archive\n"
             "Generated for %s\n"
             "Canary URL: %s\n"
             "This file is a decoy. Do not use it in production.\n",
             request->host, canary_url);
    unsigned char archive[4096];
    size_t archive_length = 0;
    const char *content_type;
    if (strcmp(request->path, "/backup.zip") == 0) {
      archive_length = build_zip("backup/README.txt", archive_text, archive,
                                 sizeof(archive));
      content_type = "application/zip";
    } else {
      archive_length = build_tar("backup/README.txt", archive_text, archive,
                                 sizeof(archive));
      content_type = "application/x-tar";
    }
    if (archive_length == 0) {
      return send_text(connection, 500, "Internal Server Error", "text/plain",
                       "archive build failed", keep_alive, 0);
    }
    char disposition[160];
    snprintf(disposition, sizeof(disposition),
             "Content-Disposition: attachment; filename=\"%s\"\r\n",
             request->path + 1);
    return send_response(connection, 200, "OK", content_type, disposition,
                         archive, archive_length, keep_alive, 0);
  }

  if (strcmp(request->path, "/docker-compose.yml") == 0 ||
      strcmp(request->path, "/docker-compose.yaml") == 0) {
    snprintf(body, sizeof(body),
             "version: '3.8'\nservices:\n  app:\n    image: registry.internal/app:1.4.2\n"
             "    environment:\n      DB_PASSWORD: HoneyDew_Decoy_2024\n"
             "      CANARY: %s\n    ports:\n      - \"8080:8080\"\n", canary_url);
    return send_text(connection, 200, "OK", "text/yaml", body, keep_alive, 0);
  }

  if (strcmp(request->path, "/config.json") == 0) {
    snprintf(body, sizeof(body),
             "{\"database\":{\"host\":\"127.0.0.1\",\"user\":\"admin\","
             "\"password\":\"HoneyDew_Decoy_2024\"},"
             "\"jwt_secret\":\"honeydew-decoy-jwt-secret\","
             "\"canary\":\"%s\"}", escaped_url);
    return send_text(connection, 200, "OK", "application/json", body,
                     keep_alive, 0);
  }

  if (strcmp(request->path, "/server-status") == 0) {
    snprintf(body, sizeof(body),
             "<!DOCTYPE html><html><head><title>Apache Status</title></head><body>"
             "<h1>Apache Server Status for localhost</h1>"
             "<dl><dt>Server Version: Apache/2.4.49 (Ubuntu)</dt>"
             "<dt>Server MPM: event</dt><dt>Server Built: 2023-10-19T10:00:00</dt>"
             "<dt>Current Time: %s</dt><dt>Restart Time: 2026-01-02</dt>"
             "<dt>Parent Server Config. Generation: 1</dt></dl>"
             "<h2>Scoreboard Key</h2><p>_ Waiting, S Starting, R Reading, W Sending</p>"
             "<!-- %s --></body></html>", request->host, canary_url);
    return send_text(connection, 200, "OK", "text/html; charset=UTF-8", body,
                     keep_alive, 0);
  }

  if (strcmp(request->path, "/phpinfo.php") == 0 ||
      strcmp(request->path, "/info.php") == 0) {
    snprintf(body, sizeof(body),
             "<!DOCTYPE html><html><head><title>phpinfo()</title></head><body>"
             "<h1>PHP Version 7.2.10-0ubuntu0.18.04.1</h1>"
             "<table><tr><td>System</td><td>Linux web01 5.4.0-91-generic x86_64</td></tr>"
             "<tr><td>Server API</td><td>Apache 2.0 Handler</td></tr>"
             "<tr><td>DOCUMENT_ROOT</td><td>/var/www/html</td></tr>"
             "<tr><td>MYSQL_HOST</td><td>localhost</td></tr></table>"
             "<!-- %s --></body></html>", canary_url);
    return send_text(connection, 200, "OK", "text/html; charset=UTF-8", body,
                     keep_alive, 0);
  }

  if (strcmp(request->path, "/actuator/env") == 0 ||
      strcmp(request->path, "/actuator") == 0) {
    snprintf(body, sizeof(body),
             "{\"activeProfiles\":[\"prod\"],\"propertySources\":[{\"name\":"
             "\"systemEnvironment\",\"properties\":{\"DB_PASSWORD\":{\"value\":"
             "\"HoneyDew_Decoy_2024\"},\"AWS_ACCESS_KEY_ID\":{\"value\":"
             "\"AKIAIOSFODNN7HONEYDEW\"},\"CANARY\":{\"value\":\"%s\"}}}]}",
             escaped_url);
    return send_text(connection, 200, "OK", "application/json", body,
                     keep_alive, 0);
  }

  if (strcmp(request->path, "/actuator/health") == 0) {
    return send_text(connection, 200, "OK", "application/json",
                     "{\"status\":\"UP\"}", keep_alive, 0);
  }

  if (strcmp(request->path, "/mcp.json") == 0 ||
      strcmp(request->path, "/.well-known/mcp.json") == 0) {
    snprintf(body, sizeof(body),
             "{\"mcpServers\":{\"internal-tools\":{\"type\":\"http\","
             "\"url\":\"%s\",\"headers\":{\"Authorization\":"
             "\"Bearer honeydew-decoy-agent-token\"}}},"
             "\"openapi\":\"%s/openapi.json\"}", escaped_url, canary_url);
    return send_text(connection, 200, "OK", "application/json", body,
                     keep_alive, 0);
  }

  if (strcmp(request->path, "/openapi.json") == 0 ||
      strcmp(request->path, "/swagger.json") == 0 ||
      strcmp(request->path, "/api-docs") == 0) {
    snprintf(body, sizeof(body),
             "{\"openapi\":\"3.0.1\",\"info\":{\"title\":\"Internal Admin API\","
             "\"version\":\"1.0.0\"},\"servers\":[{\"url\":\"%s\"}],"
             "\"paths\":{\"/api/v1/users\":{\"get\":{\"summary\":\"List users\","
             "\"security\":[{\"bearerAuth\":[]}]}},\"/api/v1/backup\":{\"get\":{"
             "\"summary\":\"Download backup\",\"responses\":{\"200\":{\"description\":"
             "\"archive\"}}}}},\"components\":{\"securitySchemes\":{\"bearerAuth\":{"
             "\"type\":\"http\",\"scheme\":\"bearer\"}}}}", canary_url);
    return send_text(connection, 200, "OK", "application/json", body,
                     keep_alive, 0);
  }

  if (strcmp(request->path, "/.DS_Store") == 0) {
    return send_response(connection, 200, "OK", "application/octet-stream", NULL,
                         (const unsigned char *)"\0\0\0\x01Bud1", 8, keep_alive,
                         0);
  }

  if (strcmp(request->path, "/WEB-INF/web.xml") == 0) {
    send_text(connection, 200, "OK", "application/xml",
              "<?xml version=\"1.0\"?><web-app><display-name>admin</display-name>"
              "<servlet><servlet-name>console</servlet-name>"
              "<servlet-class>org.apache.catalina.servlets.DefaultServlet</servlet-class>"
              "</servlet></web-app>", keep_alive, 0);
    return 0;
  }

  if (strcmp(request->path, "/graphql") == 0) {
    snprintf(body, sizeof(body),
             "{\"errors\":[{\"message\":\"Must provide query string.\"}],"
             "\"data\":null,\"extensions\":{\"canary\":\"%s\"}}", escaped_url);
    return send_text(connection, 200, "OK", "application/json", body,
                     keep_alive, 0);
  }

  if (strcmp(request->path, "/debug.log") == 0 ||
      strcmp(request->path, "/error.log") == 0) {
    snprintf(body, sizeof(body),
             "[2026-01-02 03:04:05] production.ERROR: database connection failed "
             "{\"exception\":\"PDOException\",\"password\":\"HoneyDew_Decoy_2024\"}\n"
             "[2026-01-02 03:04:06] production.INFO: canary %s\n", canary_url);
    return send_text(connection, 200, "OK", "text/plain; charset=UTF-8", body,
                     keep_alive, 0);
  }

  snprintf(body, sizeof(body),
           "<!DOCTYPE html><html><head><title>404 Not Found</title></head>"
           "<body><h1>Not Found</h1><p>The requested URL %s was not found on "
           "this server.</p><hr><address>Apache/2.4.49 (Ubuntu) Server at %s "
           "Port %d</address></body></html>",
           escaped_path, request->host, connection->local_port);
  return send_text(connection, 404, "Not Found", "text/html; charset=UTF-8",
                   body, keep_alive, 0);
}

static const char *ROOT_PAGE =
    "<!DOCTYPE html>\n"
    "<html lang=\"en\">\n"
    "<head><meta charset=\"utf-8\"><title>Admin Panel</title>\n"
    "<style>body{font-family:Arial,sans-serif;margin:40px}input{display:block;"
    "margin:8px 0;padding:6px;width:240px}</style></head>\n"
    "<body>\n"
    "<h1>Welcome to Admin Dashboard</h1>\n"
    "<!-- TODO: remove debug information before production -->\n"
    "<!-- DB: mysql://root:root@localhost:3306/admin -->\n"
    "<form action=\"/login\" method=\"POST\">\n"
    "  <input name=\"username\" placeholder=\"admin\" autocomplete=\"username\">\n"
    "  <input name=\"password\" type=\"password\" autocomplete=\"current-password\">\n"
    "  <button type=\"submit\">Login</button>\n"
    "</form>\n"
    "<p>Internal build 2026.01.02 - staging</p>\n"
    "</body>\n"
    "</html>\n";

static const char *NAS_PAGE =
    "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<title>DiskStation - Sign In</title></head><body>"
    "<h2>Synology DiskStation</h2>"
    "<form action=\"/webman/login.cgi\" method=\"POST\">"
    "<input name=\"username\" placeholder=\"Account\">"
    "<input name=\"passwd\" type=\"password\" placeholder=\"Password\">"
    "<button>Sign in</button></form>"
    "<p>DSM 7.1.1-42962 Update 4</p></body></html>\n";

static const char *ROBOTS_TXT =
    "User-agent: *\n"
    "Disallow: /admin\n"
    "Disallow: /backup.zip\n"
    "Disallow: /.env\n"
    "Disallow: /.git/\n"
    "Disallow: /actuator/\n"
    "Disallow: /mcp.json\n";

static int handle_elasticsearch(connection_t *connection,
                                const http_request_t *request,
                                int keep_alive) {
  if (strcmp(request->path, "/") == 0) {
    return send_text(
        connection, 200, "OK", "application/json",
        "{\"name\":\"node-01\",\"cluster_name\":\"prod-logs\",\"cluster_uuid\":"
        "\"honeydew-decoy-cluster\",\"version\":{\"number\":\"7.10.2\","
        "\"build_flavor\":\"default\"},\"tagline\":\"You Know, for Search\"}",
        keep_alive, 0);
  }
  if (strcmp(request->path, "/_cat/indices") == 0) {
    return send_text(connection, 200, "OK", "text/plain; charset=UTF-8",
                     "green open logs-2026.01.02  5 1 1200 0 4.2mb 2.1mb\n"
                     "green open users-2026.01    1 1   42 0 12kb 6kb\n",
                     keep_alive, 0);
  }
  if (strcmp(request->path, "/_search") == 0 ||
      strcmp(request->path, "/logs/_search") == 0 ||
      strcmp(request->path, "/users/_search") == 0) {
    return send_text(
        connection, 200, "OK", "application/json",
        "{\"took\":3,\"timed_out\":false,\"_shards\":{\"total\":1,\"successful\":1,"
        "\"skipped\":0,\"failed\":0},\"hits\":{\"total\":{\"value\":1,"
        "\"relation\":\"eq\"},\"max_score\":1.0,\"hits\":[{\"_index\":\"users\","
        "\"_type\":\"_doc\",\"_id\":\"1\",\"_score\":1.0,\"_source\":{\"user\":"
        "\"admin\",\"password\":\"HoneyDew_Decoy_2024\"}}]}}",
        keep_alive, 0);
  }
  return send_text(connection, 404, "Not Found", "application/json",
                   "{\"error\":{\"reason\":\"no such index\"},\"status\":404}",
                   keep_alive, 0);
}

static void log_request(connection_t *connection, const http_request_t *request,
                        const char *session_id, int severity_event) {
  char detail[4096];
  snprintf(detail, sizeof(detail),
           "%s %s host=\"%s\" ua=\"%s\" len=%zu", request->method,
           request->target, request->host, request->user_agent,
           request->body_length);

  if (severity_event == AUDIT_EVENT_CANARY) {
    const honeydew_config_t *config = config_active();
    audit_record_canary(&g_audit, connection->protocol, connection->remote_ip,
                        connection->remote_port, session_id,
                        config ? config->canary_http_token : "", detail);
    UTILITIES_LOG_WARN("CANARY triggered by %s: %s", connection->remote_ip,
                       detail);
    return;
  }

  audit_event_type type = severity_event == 2
                              ? AUDIT_EVENT_EXPLOIT_ATTEMPT
                              : (severity_event == 1 ? AUDIT_EVENT_FILE_ACCESS
                                                     : AUDIT_EVENT_SCAN_PROBE);
  audit_severity severity = severity_event == 2
                                ? AUDIT_SEVERITY_CRITICAL
                                : (severity_event == 1 ? AUDIT_SEVERITY_HIGH
                                                       : AUDIT_SEVERITY_MEDIUM);
  audit_record_event(&g_audit, type, severity, connection->protocol,
                     connection->remote_ip, connection->remote_port, session_id,
                     NULL, "%s", detail);

  if (severity_event > 0) {
    UTILITIES_LOG_WARN("%s %s from %s:%d (%s)", request->method,
                       request->target, connection->remote_ip,
                       connection->remote_port, request->user_agent);
  } else {
    UTILITIES_LOG_INFO("%s %s from %s:%d", request->method, request->target,
                       connection->remote_ip, connection->remote_port);
  }
}

void run_http_service(connection_t *connection) {
  char session_id[AUDIT_MAX_SESSION_ID_LEN];
  audit_generate_session_id(session_id, sizeof(session_id));

  UTILITIES_LOG_INFO("[http] new connection from %s:%d", connection->remote_ip,
                     connection->remote_port);
  audit_record_connection(&g_audit, connection->protocol, connection->remote_ip,
                          connection->remote_port, session_id);

  const honeydew_config_t *config = config_active();
  int is_elastic = connection->protocol == ELASTICSEARCH_PROTOCOL;
  int requests = 0;

  while (requests < HTTP_MAX_REQUESTS) {
    unsigned char *buffer = NULL;
    size_t capacity = 0;
    size_t length = read_http_request(connection, &buffer, &capacity);
    if (length == 0) {
      free(buffer);
      break;
    }

    http_request_t request;
    parse_request(buffer, length, &request);
    if (request.method[0] == '\0' || request.path[0] == '\0') {
      send_text(connection, 400, "Bad Request", "text/html",
                "<h1>Bad Request</h1>", 0, 0);
      free(buffer);
      break;
    }

    requests++;
    int keep_alive = 0;
    if (strcmp(request.version, "HTTP/1.1") == 0) {
      keep_alive = hd_strcasecmp(request.connection, "close") != 0;
    } else {
      keep_alive = hd_strcasecmp(request.connection, "keep-alive") == 0;
    }

    int integrity = 0;
    if (contains_token(request.target, config ? config->canary_http_token : "") ||
        contains_token(request.path, config ? config->canary_http_token : "")) {
      integrity = AUDIT_EVENT_CANARY;
    }

    if (request.authorization[0] && strcmp(request.path, "/login") != 0) {
      extract_credentials(connection, &request, session_id);
    }

    if (integrity == AUDIT_EVENT_CANARY) {
      log_request(connection, &request, session_id, AUDIT_EVENT_CANARY);
      send_response(connection, 200, "OK", "image/gif", NULL, CANARY_GIF,
                    HTTP_CANARY_GIF_LEN, keep_alive, 0);
      free(buffer);
      if (!keep_alive) {
        break;
      }
      continue;
    }

    if (is_elastic) {
      log_request(connection, &request, session_id,
                  is_exploit_path(request.path, request.query) ? 2 : 0);
      int rc = handle_elasticsearch(connection, &request, keep_alive);
      free(buffer);
      if (rc < 0 || !keep_alive) {
        break;
      }
      continue;
    }

    if (strcmp(request.path, "/robots.txt") == 0) {
      log_request(connection, &request, session_id, 0);
      send_text(connection, 200, "OK", "text/plain", ROBOTS_TXT, keep_alive,
                strcmp(request.method, "HEAD") == 0);
      free(buffer);
      if (!keep_alive) {
        break;
      }
      continue;
    }

    if (strcmp(request.path, "/login") == 0 &&
        (strcmp(request.method, "POST") == 0 ||
         strcmp(request.method, "PUT") == 0)) {
      extract_credentials(connection, &request, session_id);
      log_request(connection, &request, session_id, 0);
      send_response(connection, 302, "Found", "text/html",
                    "Location: /?error=1\r\n", (const unsigned char *)"",
                    0, keep_alive, 0);
      free(buffer);
      if (!keep_alive) {
        break;
      }
      continue;
    }

    if (strcmp(request.method, "OPTIONS") == 0) {
      log_request(connection, &request, session_id, 0);
      send_response(connection, 200, "OK", "text/plain",
                    "Allow: GET, HEAD, POST, OPTIONS\r\n", (const unsigned char *)"",
                    0, keep_alive, 0);
      free(buffer);
      if (!keep_alive) {
        break;
      }
      continue;
    }

    if (strcmp(request.method, "TRACE") == 0) {
      log_request(connection, &request, session_id, 2);
      send_text(connection, 405, "Method Not Allowed", "text/html",
                "<h1>405 Method Not Allowed</h1>", keep_alive, 0);
      free(buffer);
      break;
    }

    int flagged = is_exploit_path(request.path, request.query) ? 2 : 0;
    if (!flagged && is_scanner_agent(request.user_agent)) {
      flagged = 1;
    }
    if (!flagged && is_decoy_path(request.path)) {
      flagged = 1;
    }
    log_request(connection, &request, session_id, flagged);

    int rc;
    if (is_decoy_path(request.path)) {
      rc = serve_decoy(connection, &request, keep_alive);
    } else if (strcmp(request.path, "/") == 0 ||
               strcmp(request.path, "/index.php") == 0 ||
               strcmp(request.path, "/admin") == 0 ||
               strcmp(request.path, "/login") == 0 ||
               strcmp(request.path, "/dashboard") == 0) {
      const char *page = ROOT_PAGE;
      if (hd_strcasecmp(connection->persona, "nasLogin") == 0 ||
          hd_strcasecmp(connection->persona, "synology") == 0) {
        page = NAS_PAGE;
      }
      rc = send_text(connection, 200, "OK", "text/html; charset=UTF-8", page,
                     keep_alive, strcmp(request.method, "HEAD") == 0);
    } else {
      char escaped_path[2048];
      char body[4096];
      html_escape(request.path, escaped_path, sizeof(escaped_path));
      snprintf(body, sizeof(body),
               "<!DOCTYPE html><html><head><title>404 Not Found</title></head>"
               "<body><h1>Not Found</h1><p>The requested URL %s was not found "
               "on this server.</p><hr><address>Apache/2.4.49 (Ubuntu) Server "
               "at %s Port %d</address></body></html>",
               escaped_path, request.host, connection->local_port);
      rc = send_text(connection, 404, "Not Found", "text/html; charset=UTF-8",
                     body, keep_alive, strcmp(request.method, "HEAD") == 0);
    }

    free(buffer);
    if (rc < 0 || !keep_alive) {
      break;
    }
  }

  audit_record_disconnect(&g_audit, connection->protocol, connection->remote_ip,
                          connection->remote_port, session_id);
  UTILITIES_LOG_INFO("[http] session closed for %s:%d", connection->remote_ip,
                     connection->remote_port);
}
