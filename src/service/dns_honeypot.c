/* SPDX-License-Identifier: MIT */
#include "../include/audit.h"
#include "../include/config.h"
#include "../include/connection.h"
#include "../include/dispatcher.h"
#include "../include/logger.h"
#include "../include/platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DNS_MAX_MESSAGE 4096
#define DNS_HEADER_SIZE 12
#define DNS_TYPE_A 1
#define DNS_TYPE_AAAA 28
#define DNS_TYPE_AXFR 252
#define DNS_CLASS_IN 1

static int read_exact(hd_socket_t socket_fd, unsigned char *buffer,
                      size_t length) {
  size_t offset = 0;
  while (offset < length) {
    hd_ssize_t received = hd_recv(socket_fd, buffer + offset, length - offset);
    if (received <= 0) {
      return -1;
    }
    offset += (size_t)received;
  }
  return 0;
}

static int parse_qname(const unsigned char *message, size_t message_length,
                       size_t offset, char *name, size_t name_size,
                       size_t *name_end) {
  size_t position = offset;
  size_t written = 0;
  int labels = 0;

  while (position < message_length) {
    uint8_t label_length = message[position];
    if (label_length == 0) {
      position++;
      break;
    }
    if ((label_length & 0xC0) == 0xC0) {
      if (position + 1 >= message_length) {
        return -1;
      }
      position += 2;
      break;
    }
    position++;
    if (position + label_length > message_length || labels > 127) {
      return -1;
    }
    if (labels > 0 && written + 1 < name_size) {
      name[written++] = '.';
    }
    for (uint8_t i = 0; i < label_length && written + 1 < name_size; i++) {
      name[written++] = (char)message[position + i];
    }
    position += label_length;
    labels++;
  }

  if (name_size) {
    name[written] = '\0';
  }
  if (name_end) {
    *name_end = position;
  }
  return written > 0 ? 0 : -1;
}

static int build_response(const unsigned char *query, size_t query_length,
                          size_t question_end, uint16_t query_type,
                          unsigned char *response, size_t response_size,
                          int rcode, const char *address_text) {
  size_t answer_size = 0;
  size_t address_length = 0;
  unsigned char address[16];

  if (query_length < DNS_HEADER_SIZE || question_end + 4 > query_length) {
    return -1;
  }

  if (rcode == 0 && address_text) {
    if (query_type == DNS_TYPE_A) {
      unsigned int a, b, c, d;
      if (sscanf(address_text, "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
        address[0] = (unsigned char)a;
        address[1] = (unsigned char)b;
        address[2] = (unsigned char)c;
        address[3] = (unsigned char)d;
        address_length = 4;
      }
    } else if (query_type == DNS_TYPE_AAAA) {
      memset(address, 0, sizeof(address));
      address[15] = 1;
      address_length = 16;
    }
  }

  if (address_length) {
    answer_size = 2 + 2 + 2 + 4 + 2 + address_length;
  }

  if (question_end + 4 + answer_size > response_size) {
    return -1;
  }

  memcpy(response, query, question_end + 4);

  response[2] = 0x81; /* QR=1, RD=1 */
  response[3] = (unsigned char)(0x80 | (rcode & 0x0F)); /* RA=1 */
  response[6] = (unsigned char)((address_length >> 8) & 0xFF);
  response[7] = (unsigned char)(address_length & 0xFF);
  response[8] = 0;
  response[9] = 0;
  response[10] = 0;
  response[11] = 0;

  size_t position = question_end + 4;
  if (address_length) {
    response[position++] = 0xC0;
    response[position++] = 0x0C;
    response[position++] = (unsigned char)(query_type >> 8);
    response[position++] = (unsigned char)(query_type & 0xFF);
    response[position++] = 0;
    response[position++] = DNS_CLASS_IN;
    response[position++] = 0;
    response[position++] = 0;
    response[position++] = 0x01;
    response[position++] = 0x2C; /* TTL 300 */
    response[position++] = (unsigned char)(address_length >> 8);
    response[position++] = (unsigned char)(address_length & 0xFF);
    memcpy(response + position, address, address_length);
    position += address_length;
  }

  return (int)position;
}

static int is_canary_name(const char *name, const char *token,
                          const char *zone) {
  if (!name) {
    return 0;
  }
  if (token && token[0] && strstr(name, token)) {
    return 1;
  }
  if (zone && zone[0]) {
    size_t name_length = strlen(name);
    size_t zone_length = strlen(zone);
    if (name_length >= zone_length &&
        hd_strcasecmp(name + (name_length - zone_length), zone) == 0) {
      return 1;
    }
    if (hd_strcasecmp(name, zone) == 0) {
      return 1;
    }
  }
  return 0;
}

static size_t process_message(connection_t *connection,
                              const unsigned char *message, size_t length,
                              unsigned char *response) {
  char name[512] = "";
  size_t name_end = 0;
  uint16_t query_type = 0;
  const honeydew_config_t *config = config_active();
  const char *canary_token = config ? config->canary_http_token : "";
  const char *canary_zone = config ? config->canary_dns_zone : "";

  if (length < DNS_HEADER_SIZE + 5) {
    return 0;
  }
  if (parse_qname(message, length, DNS_HEADER_SIZE, name, sizeof(name),
                  &name_end) != 0) {
    return 0;
  }
  if (name_end + 4 > length) {
    return 0;
  }
  query_type = ((uint16_t)message[name_end] << 8) | message[name_end + 1];

  UTILITIES_LOG_INFO("[dns] query name=\"%s\" type=%u from %s:%d", name,
                     query_type, connection->remote_ip, connection->remote_port);

  audit_record_event(&g_audit, AUDIT_EVENT_SCAN_PROBE, AUDIT_SEVERITY_MEDIUM,
                     DNS_PROTOCOL, connection->remote_ip,
                     connection->remote_port, "", NULL,
                     "dns query name=\"%s\" type=%u", name, query_type);

  if (is_canary_name(name, canary_token, canary_zone)) {
    audit_record_canary(&g_audit, DNS_PROTOCOL, connection->remote_ip,
                        connection->remote_port, "", canary_token, name);
    UTILITIES_LOG_WARN("[dns] CANARY resolved by %s: %s",
                       connection->remote_ip, name);
  }

  if (query_type == DNS_TYPE_AXFR) {
    audit_record_event(&g_audit, AUDIT_EVENT_EXPLOIT_ATTEMPT,
                       AUDIT_SEVERITY_CRITICAL, DNS_PROTOCOL,
                       connection->remote_ip, connection->remote_port, "",
                       NULL, "AXFR zone transfer attempt: %s", name);
    int built = build_response(message, length, name_end, query_type, response,
                               DNS_MAX_MESSAGE, 5, NULL);
    return built > 0 ? (size_t)built : 0;
  }

  int built = build_response(message, length, name_end, query_type, response,
                             DNS_MAX_MESSAGE, 0, "10.0.2.15");
  if (built > 0) {
    return (size_t)built;
  }
  built = build_response(message, length, name_end, query_type, response,
                         DNS_MAX_MESSAGE, 2, NULL);
  return built > 0 ? (size_t)built : 0;
}

static int send_udp_reply(connection_t *connection, const unsigned char *data,
                          size_t length) {
  return hd_sendto(connection->socket_file_descriptor, data, length,
                   &connection->peer, connection->peer_len) < 0
             ? -1
             : 0;
}

static int send_tcp_reply(connection_t *connection, const unsigned char *data,
                          size_t length) {
  unsigned char framed[DNS_MAX_MESSAGE + 2];
  if (length > DNS_MAX_MESSAGE) {
    return -1;
  }
  framed[0] = (unsigned char)((length >> 8) & 0xFF);
  framed[1] = (unsigned char)(length & 0xFF);
  memcpy(framed + 2, data, length);
  return hd_send_all(connection->socket_file_descriptor, framed, length + 2) < 0
             ? -1
             : 0;
}

void run_dns_service(connection_t *connection) {
  char session_id[AUDIT_MAX_SESSION_ID_LEN];
  audit_generate_session_id(session_id, sizeof(session_id));

  audit_record_connection(&g_audit, DNS_PROTOCOL, connection->remote_ip,
                          connection->remote_port, session_id);

  unsigned char response[DNS_MAX_MESSAGE];

  if (connection->is_udp) {
    hd_mutex_lock(&connection->mutex);
    size_t length = connection->buffer_length;
    unsigned char message[DNS_MAX_MESSAGE];
    if (length > sizeof(message)) {
      length = sizeof(message);
    }
    memcpy(message, connection->tcp_reassembly_buffer, length);
    hd_mutex_unlock(&connection->mutex);

    size_t response_length =
        process_message(connection, message, length, response);
    if (response_length > 0) {
      send_udp_reply(connection, response, response_length);
    }
    audit_record_disconnect(&g_audit, DNS_PROTOCOL, connection->remote_ip,
                            connection->remote_port, session_id);
    return;
  }

  for (int queries = 0; queries < 8; queries++) {
    unsigned char length_bytes[2];
    if (read_exact(connection->socket_file_descriptor, length_bytes, 2) != 0) {
      break;
    }
    size_t length = ((size_t)length_bytes[0] << 8) | length_bytes[1];
    if (length == 0 || length > DNS_MAX_MESSAGE) {
      break;
    }
    unsigned char message[DNS_MAX_MESSAGE];
    if (read_exact(connection->socket_file_descriptor, message, length) != 0) {
      break;
    }
    size_t response_length =
        process_message(connection, message, length, response);
    if (response_length == 0 ||
        send_tcp_reply(connection, response, response_length) != 0) {
      break;
    }
  }

  audit_record_disconnect(&g_audit, DNS_PROTOCOL, connection->remote_ip,
                          connection->remote_port, session_id);
}
