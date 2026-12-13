/* SPDX-License-Identifier: MIT
 *
 * VNC, SOCKS5, MQTT, MSSQL, SMB and memcached listeners.
 *
 * These services exist to capture reconnaissance and credential material.
 * They never proxy traffic, never execute client input and never expose a
 * real filesystem or database.
 */
#include "../include/audit.h"
#include "../include/config.h"
#include "../include/connection.h"
#include "../include/dispatcher.h"
#include "../include/logger.h"
#include "../include/platform.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AUX_BUFFER 8192

static hd_ssize_t recv_exact(connection_t *connection, void *buffer,
                             size_t length) {
  size_t offset = 0;
  while (offset < length) {
    hd_ssize_t received = hd_recv(connection->socket_file_descriptor,
                                  (unsigned char *)buffer + offset,
                                  length - offset);
    if (received <= 0) {
      return -1;
    }
    offset += (size_t)received;
  }
  return (hd_ssize_t)offset;
}

static hd_ssize_t recv_line(connection_t *connection, char *buffer,
                            size_t capacity) {
  size_t used = 0;
  while (used + 1 < capacity) {
    char c;
    hd_ssize_t received =
        hd_recv(connection->socket_file_descriptor, &c, 1);
    if (received <= 0) {
      return -1;
    }
    if (c == '\n') {
      if (used > 0 && buffer[used - 1] == '\r') {
        used--;
      }
      buffer[used] = '\0';
      return (hd_ssize_t)used;
    }
    buffer[used++] = c;
  }
  buffer[used] = '\0';
  return (hd_ssize_t)used;
}

static uint16_t read_be16(const unsigned char *buffer) {
  return (uint16_t)(((uint16_t)buffer[0] << 8) | buffer[1]);
}

static uint16_t read_le16(const unsigned char *buffer) {
  return (uint16_t)(buffer[0] | ((uint16_t)buffer[1] << 8));
}

static uint32_t read_le32(const unsigned char *buffer) {
  return (uint32_t)buffer[0] | ((uint32_t)buffer[1] << 8) |
         ((uint32_t)buffer[2] << 16) | ((uint32_t)buffer[3] << 24);
}

static void write_be16(unsigned char *buffer, uint16_t value) {
  buffer[0] = (unsigned char)(value >> 8);
  buffer[1] = (unsigned char)(value & 0xFF);
}

static void write_be32(unsigned char *buffer, uint32_t value) {
  buffer[0] = (unsigned char)(value >> 24);
  buffer[1] = (unsigned char)((value >> 16) & 0xFF);
  buffer[2] = (unsigned char)((value >> 8) & 0xFF);
  buffer[3] = (unsigned char)(value & 0xFF);
}

static void write_le16(unsigned char *buffer, uint16_t value) {
  buffer[0] = (unsigned char)(value & 0xFF);
  buffer[1] = (unsigned char)(value >> 8);
}

static void write_le32(unsigned char *buffer, uint32_t value) {
  buffer[0] = (unsigned char)(value & 0xFF);
  buffer[1] = (unsigned char)((value >> 8) & 0xFF);
  buffer[2] = (unsigned char)((value >> 16) & 0xFF);
  buffer[3] = (unsigned char)((value >> 24) & 0xFF);
}

static void decode_utf16(const unsigned char *input, size_t byte_length,
                         char *output, size_t output_size) {
  size_t written = 0;
  for (size_t i = 0; i + 1 < byte_length && written + 1 < output_size; i += 2) {
    unsigned char lo = input[i];
    if (lo == 0) {
      break;
    }
    output[written++] = (char)lo;
  }
  if (output_size) {
    output[written] = '\0';
  }
}

static void log_connection_start(connection_t *connection, const char *service,
                                 const char *session_id) {
  audit_record_connection(&g_audit, connection->protocol,
                          connection->remote_ip, connection->remote_port,
                          session_id);
  UTILITIES_LOG_INFO("[%s] new connection from %s:%d", service,
                     connection->remote_ip, connection->remote_port);
}

/* VNC ------------------------------------------------------------------ */

void run_vnc_service(connection_t *connection) {
  char session_id[AUDIT_MAX_SESSION_ID_LEN];
  char client_version[13] = "";
  unsigned char challenge[16];
  unsigned char response[16];
  unsigned char reply[64];
  audit_generate_session_id(session_id, sizeof(session_id));
  log_connection_start(connection, "vnc", session_id);

  const char *banner = "RFB 003.008\n";
  if (hd_send_all(connection->socket_file_descriptor, banner, 12) < 0) {
    return;
  }

  if (recv_exact(connection, client_version, 12) != 12) {
    return;
  }
  client_version[12] = '\0';
  UTILITIES_LOG_WARN("[vnc] client version %s from %s:%d", client_version,
                     connection->remote_ip, connection->remote_port);
  audit_record_event(&g_audit, AUDIT_EVENT_SCAN_PROBE, AUDIT_SEVERITY_MEDIUM,
                     VNC_PROTOCOL, connection->remote_ip,
                     connection->remote_port, session_id, NULL,
                     "vnc client version %s", client_version);

  const char *persona = connection->persona;
  if (hd_strcasecmp(persona, "none") == 0) {
    reply[0] = 1;
    reply[1] = 1; /* security type: None */
    hd_send_all(connection->socket_file_descriptor, reply, 2);
    unsigned char selected = 0;
    if (recv_exact(connection, &selected, 1) != 1) {
      return;
    }
    unsigned char result[4] = {0, 0, 0, 0};
    hd_send_all(connection->socket_file_descriptor, result, 4);
    unsigned char client_init = 0;
    if (recv_exact(connection, &client_init, 1) != 1) {
      return;
    }
    unsigned char server_init[24];
    memset(server_init, 0, sizeof(server_init));
    write_be16(server_init, 1024);
    write_be16(server_init + 2, 768);
    server_init[4] = 32;  /* bits per pixel */
    server_init[5] = 24;  /* depth */
    server_init[6] = 0;   /* big endian */
    server_init[7] = 1;   /* true colour */
    write_be16(server_init + 8, 255);
    write_be16(server_init + 10, 255);
    write_be16(server_init + 12, 255);
    server_init[14] = 16;
    server_init[15] = 8;
    server_init[16] = 0;
    const char *name = "honeydew-desktop";
    write_be32(server_init + 20, (uint32_t)strlen(name));
    hd_send_all(connection->socket_file_descriptor, server_init,
                sizeof(server_init));
    hd_send_all(connection->socket_file_descriptor, name, strlen(name));
    /* Read a couple of client messages without interpreting them. */
    unsigned char discard[256];
    for (int i = 0; i < 4; i++) {
      hd_ssize_t received = hd_recv(connection->socket_file_descriptor,
                                    discard, sizeof(discard));
      if (received <= 0) {
        break;
      }
    }
  } else {
    reply[0] = 1;
    reply[1] = 2; /* VNC authentication */
    hd_send_all(connection->socket_file_descriptor, reply, 2);
    unsigned char selected = 0;
    if (recv_exact(connection, &selected, 1) != 1 || selected != 2) {
      audit_record_disconnect(&g_audit, VNC_PROTOCOL, connection->remote_ip,
                              connection->remote_port, session_id);
      return;
    }
    hd_random_bytes(challenge, sizeof(challenge));
    hd_send_all(connection->socket_file_descriptor, challenge,
                sizeof(challenge));
    if (recv_exact(connection, response, sizeof(response)) == 16) {
      char hex[33];
      hd_hex_encode(response, sizeof(response), hex, sizeof(hex));
      UTILITIES_LOG_WARN("[vnc] authentication response %s from %s:%d", hex,
                         connection->remote_ip, connection->remote_port);
      audit_record_event(&g_audit, AUDIT_EVENT_AUTH_ATTEMPT,
                         AUDIT_SEVERITY_HIGH, VNC_PROTOCOL,
                         connection->remote_ip, connection->remote_port,
                         session_id, NULL, "vnc response=%s", hex);
    }
    /* SecurityResult: failed */
    reply[0] = 0;
    reply[1] = 0;
    reply[2] = 0;
    reply[3] = 1;
    hd_send_all(connection->socket_file_descriptor, reply, 4);
    const char *reason = "Authentication failed";
    uint32_t reason_length = (uint32_t)strlen(reason);
    unsigned char reason_header[4] = {
        (unsigned char)(reason_length >> 24),
        (unsigned char)(reason_length >> 16),
        (unsigned char)(reason_length >> 8), (unsigned char)reason_length};
    hd_send_all(connection->socket_file_descriptor, reason_header, 4);
    hd_send_all(connection->socket_file_descriptor, reason, strlen(reason));
  }

  audit_record_disconnect(&g_audit, VNC_PROTOCOL, connection->remote_ip,
                          connection->remote_port, session_id);
  UTILITIES_LOG_INFO("[vnc] session closed for %s:%d", connection->remote_ip,
                     connection->remote_port);
}

/* SOCKS5 --------------------------------------------------------------- */

void run_socks5_service(connection_t *connection) {
  char session_id[AUDIT_MAX_SESSION_ID_LEN];
  unsigned char greeting[512];
  audit_generate_session_id(session_id, sizeof(session_id));
  log_connection_start(connection, "socks5", session_id);

  hd_ssize_t received =
      hd_recv(connection->socket_file_descriptor, greeting, sizeof(greeting));
  if (received < 2 || greeting[0] != 0x05) {
    audit_record_disconnect(&g_audit, SOCKS5_PROTOCOL, connection->remote_ip,
                            connection->remote_port, session_id);
    return;
  }

  unsigned char methods[255];
  size_t method_count = greeting[1];
  if (method_count > (size_t)received - 2) {
    method_count = (size_t)received - 2;
  }
  memcpy(methods, greeting + 2, method_count);

  int wants_userpass = 0;
  int wants_none = 0;
  for (size_t i = 0; i < method_count; i++) {
    if (methods[i] == 0x02) {
      wants_userpass = 1;
    }
    if (methods[i] == 0x00) {
      wants_none = 1;
    }
  }

  int use_userpass = hd_strcasecmp(connection->persona, "auth") == 0 ||
                     (!wants_none && wants_userpass);
  unsigned char reply[2] = {0x05, (unsigned char)(use_userpass ? 0x02 : 0x00)};
  hd_send_all(connection->socket_file_descriptor, reply, 2);

  if (use_userpass) {
    unsigned char auth[512];
    hd_ssize_t auth_length =
        hd_recv(connection->socket_file_descriptor, auth, sizeof(auth));
    if (auth_length >= 5 && auth[0] == 0x01) {
      size_t user_length = auth[1];
      char username[256] = "";
      char password[256] = "";
      if (2 + user_length < (size_t)auth_length) {
        size_t copy = user_length < sizeof(username) - 1 ? user_length
                                                         : sizeof(username) - 1;
        memcpy(username, auth + 2, copy);
        size_t pass_offset = 2 + user_length;
        if (pass_offset < (size_t)auth_length) {
          size_t pass_length = auth[pass_offset];
          if (pass_offset + 1 + pass_length <= (size_t)auth_length) {
            size_t pass_copy = pass_length < sizeof(password) - 1
                                   ? pass_length
                                   : sizeof(password) - 1;
            memcpy(password, auth + pass_offset + 1, pass_copy);
          }
        }
        audit_record_auth(&g_audit, SOCKS5_PROTOCOL, connection->remote_ip,
                          connection->remote_port, session_id, username,
                          password, 0);
        UTILITIES_LOG_WARN("[socks5] credential captured user=\"%s\" from %s:%d",
                           username, connection->remote_ip,
                           connection->remote_port);
      }
    }
    unsigned char auth_reply[2] = {0x01, 0x00};
    hd_send_all(connection->socket_file_descriptor, auth_reply, 2);
  }

  unsigned char request[512];
  hd_ssize_t request_length =
      hd_recv(connection->socket_file_descriptor, request, sizeof(request));
  if (request_length < 7 || request[0] != 0x05) {
    audit_record_disconnect(&g_audit, SOCKS5_PROTOCOL, connection->remote_ip,
                            connection->remote_port, session_id);
    return;
  }

  char destination[512] = "";
  uint16_t destination_port = 0;
  if (request[3] == 0x01 && request_length >= 10) {
    snprintf(destination, sizeof(destination), "%u.%u.%u.%u", request[4],
             request[5], request[6], request[7]);
    destination_port = read_be16(request + 8);
  } else if (request[3] == 0x03 && request_length >= 7) {
    size_t name_length = request[4];
    if (5 + name_length + 2 <= (size_t)request_length) {
      memcpy(destination, request + 5, name_length);
      destination_port = read_be16(request + 5 + name_length);
    }
  } else if (request[3] == 0x04 && request_length >= 22) {
    char text[64];
    snprintf(text, sizeof(text), "IPv6");
    snprintf(destination, sizeof(destination), "%s", text);
    destination_port = read_be16(request + 20);
  }

  UTILITIES_LOG_WARN("[socks5] connect request %s:%u from %s:%d", destination,
                     destination_port, connection->remote_ip,
                     connection->remote_port);
  audit_record_event(&g_audit, AUDIT_EVENT_SCAN_PROBE, AUDIT_SEVERITY_HIGH,
                     SOCKS5_PROTOCOL, connection->remote_ip,
                     connection->remote_port, session_id, NULL,
                     "socks5 connect %s:%u", destination, destination_port);

  unsigned char status[10] = {0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
  hd_send_all(connection->socket_file_descriptor, status, sizeof(status));

  audit_record_disconnect(&g_audit, SOCKS5_PROTOCOL, connection->remote_ip,
                          connection->remote_port, session_id);
}

/* MQTT ----------------------------------------------------------------- */

static int mqtt_remaining_length(hd_socket_t socket_fd, size_t *length) {
  size_t multiplier = 1;
  size_t value = 0;
  unsigned char byte = 0;
  for (int i = 0; i < 4; i++) {
    hd_ssize_t received = hd_recv(socket_fd, &byte, 1);
    if (received != 1) {
      return -1;
    }
    value += (size_t)(byte & 0x7F) * multiplier;
    if ((byte & 0x80) == 0) {
      *length = value;
      return 0;
    }
    multiplier *= 128;
  }
  return -1;
}

void run_mqtt_service(connection_t *connection) {
  char session_id[AUDIT_MAX_SESSION_ID_LEN];
  audit_generate_session_id(session_id, sizeof(session_id));
  log_connection_start(connection, "mqtt", session_id);

  unsigned char header;
  size_t remaining = 0;
  if (hd_recv(connection->socket_file_descriptor, &header, 1) != 1 ||
      (header >> 4) != 1 || mqtt_remaining_length(connection->socket_file_descriptor,
                                                  &remaining) != 0 ||
      remaining == 0 || remaining > AUX_BUFFER) {
    return;
  }

  unsigned char payload[AUX_BUFFER];
  if (recv_exact(connection, payload, remaining) != (hd_ssize_t)remaining) {
    return;
  }

  size_t offset = 0;
  if (remaining < 10) {
    return;
  }
  uint16_t protocol_length = read_be16(payload);
  offset = 2 + protocol_length;
  if (offset + 4 > remaining) {
    return;
  }
  char protocol[32] = "";
  if (protocol_length < sizeof(protocol)) {
    memcpy(protocol, payload + 2, protocol_length);
  }
  unsigned char level = payload[offset++];
  unsigned char flags = payload[offset++];
  uint16_t keepalive = read_be16(payload + offset);
  offset += 2;

  char client_id[256] = "";
  char username[256] = "";
  char password[256] = "";

  if (offset + 2 <= remaining) {
    uint16_t client_length = read_be16(payload + offset);
    offset += 2;
    if (offset + client_length <= remaining) {
      size_t copy = client_length < sizeof(client_id) - 1 ? client_length
                                                          : sizeof(client_id) - 1;
      memcpy(client_id, payload + offset, copy);
      offset += client_length;
    }
  }

  if (flags & 0x04) { /* will */
    if (offset + 2 <= remaining) {
      uint16_t will_topic = read_be16(payload + offset);
      offset += 2 + will_topic;
      if (offset + 2 <= remaining) {
        uint16_t will_payload = read_be16(payload + offset);
        offset += 2 + will_payload;
      }
    }
  }
  if (flags & 0x80) { /* username */
    if (offset + 2 <= remaining) {
      uint16_t length = read_be16(payload + offset);
      offset += 2;
      if (offset + length <= remaining) {
        size_t copy = length < sizeof(username) - 1 ? length
                                                    : sizeof(username) - 1;
        memcpy(username, payload + offset, copy);
        offset += length;
      }
    }
  }
  if (flags & 0x40) { /* password */
    if (offset + 2 <= remaining) {
      uint16_t length = read_be16(payload + offset);
      offset += 2;
      if (offset + length <= remaining) {
        size_t copy = length < sizeof(password) - 1 ? length
                                                    : sizeof(password) - 1;
        memcpy(password, payload + offset, copy);
      }
    }
  }

  UTILITIES_LOG_WARN(
      "[mqtt] connect client=\"%s\" user=\"%s\" pass=\"%s\" protocol=%s level=%u "
      "keepalive=%u from %s:%d",
      client_id, username, password, protocol, level, keepalive,
      connection->remote_ip, connection->remote_port);
  audit_record_event(&g_audit, AUDIT_EVENT_AUTH_ATTEMPT, AUDIT_SEVERITY_MEDIUM,
                     MQTT_PROTOCOL, connection->remote_ip,
                     connection->remote_port, session_id, username,
                     "mqtt client=\"%s\" password=\"%s\" protocol=%s", client_id,
                     password, protocol);

  unsigned char connack[4] = {0x20, 0x02, 0x00, 0x00};
  if (hd_strcasecmp(connection->persona, "deny") == 0) {
    connack[3] = 0x05;
  }
  hd_send_all(connection->socket_file_descriptor, connack, 4);

  for (int packets = 0; packets < 16; packets++) {
    unsigned char fixed;
    size_t length = 0;
    if (hd_recv(connection->socket_file_descriptor, &fixed, 1) != 1) {
      break;
    }
    if (mqtt_remaining_length(connection->socket_file_descriptor, &length) != 0 ||
        length > AUX_BUFFER) {
      break;
    }
    unsigned char data[AUX_BUFFER];
    if (length && recv_exact(connection, data, length) != (hd_ssize_t)length) {
      break;
    }
    unsigned char type = fixed >> 4;
    if (type == 3 && length >= 2) { /* PUBLISH */
      uint16_t topic_length = read_be16(data);
      char topic[512] = "";
      if ((size_t)topic_length < sizeof(topic) - 1 &&
          (size_t)2 + topic_length <= length) {
        memcpy(topic, data + 2, topic_length);
        size_t payload_offset = 2 + topic_length;
        if (fixed & 0x06) {
          payload_offset += 2; /* packet id */
        }
        char snippet[256] = "";
        if (payload_offset < length) {
          size_t copy = length - payload_offset;
          if (copy >= sizeof(snippet)) {
            copy = sizeof(snippet) - 1;
          }
          memcpy(snippet, data + payload_offset, copy);
        }
        UTILITIES_LOG_WARN("[mqtt] publish topic=\"%s\" payload=\"%s\" from %s:%d",
                           topic, snippet, connection->remote_ip,
                           connection->remote_port);
        audit_record_event(&g_audit, AUDIT_EVENT_COMMAND,
                           AUDIT_SEVERITY_MEDIUM, MQTT_PROTOCOL,
                           connection->remote_ip, connection->remote_port,
                           session_id, NULL, "mqtt publish topic=\"%s\"", topic);
        if ((fixed & 0x06) == 0x02) {
          unsigned char puback[4] = {0x40, 0x02, data[2 + topic_length],
                                     data[3 + topic_length]};
          hd_send_all(connection->socket_file_descriptor, puback, 4);
        }
      }
    } else if (type == 12) { /* PINGREQ */
      unsigned char pingresp[2] = {0xD0, 0x00};
      hd_send_all(connection->socket_file_descriptor, pingresp, 2);
    } else if (type == 14) { /* DISCONNECT */
      break;
    } else if (type == 8) { /* SUBSCRIBE */
      if (length >= 4) {
        unsigned char suback[5] = {0x90, 0x03, data[0], data[1], 0x00};
        hd_send_all(connection->socket_file_descriptor, suback, 5);
      }
    }
  }

  audit_record_disconnect(&g_audit, MQTT_PROTOCOL, connection->remote_ip,
                          connection->remote_port, session_id);
}

/* MSSQL ---------------------------------------------------------------- */

static void mssql_decode_password(const unsigned char *input, size_t length,
                                  char *output, size_t output_size) {
  size_t written = 0;
  for (size_t i = 0; i + 1 < length && written + 1 < output_size; i += 2) {
    unsigned char value = (unsigned char)(input[i] ^ 0xA5);
    value = (unsigned char)(((value << 4) & 0xF0) | ((value >> 4) & 0x0F));
    if (value == 0) {
      break;
    }
    output[written++] = (char)value;
  }
  if (output_size) {
    output[written] = '\0';
  }
}

static int mssql_send_payload(connection_t *connection, unsigned char type,
                              const unsigned char *payload, size_t length) {
  unsigned char packet[AUX_BUFFER + 8];
  size_t total = length + 8;
  if (total > sizeof(packet)) {
    return -1;
  }
  packet[0] = type;
  packet[1] = 0x01;
  write_be16(packet + 2, (uint16_t)total);
  packet[4] = 0;
  packet[5] = 0;
  packet[6] = 0x01;
  packet[7] = 0;
  memcpy(packet + 8, payload, length);
  return hd_send_all(connection->socket_file_descriptor, packet, total) < 0 ? -1
                                                                            : 0;
}

static int mssql_prelogin(connection_t *connection) {
  unsigned char payload[64];
  memset(payload, 0, sizeof(payload));
  size_t offset = 0;

  payload[offset++] = 0x00; /* VERSION */
  write_be16(payload + offset, 27);
  offset += 2;
  write_be16(payload + offset, 6);
  offset += 2;

  payload[offset++] = 0x01; /* ENCRYPTION */
  write_be16(payload + offset, 33);
  offset += 2;
  write_be16(payload + offset, 1);
  offset += 2;

  payload[offset++] = 0x02; /* INSTOPT */
  write_be16(payload + offset, 34);
  offset += 2;
  write_be16(payload + offset, 1);
  offset += 2;

  payload[offset++] = 0x03; /* THREADID */
  write_be16(payload + offset, 35);
  offset += 2;
  write_be16(payload + offset, 4);
  offset += 2;

  payload[offset++] = 0x04; /* MARS */
  write_be16(payload + offset, 39);
  offset += 2;
  write_be16(payload + offset, 1);
  offset += 2;

  payload[offset++] = 0xFF;
  while (offset < 27) {
    payload[offset++] = 0;
  }
  payload[27] = 15;
  payload[28] = 0;
  payload[29] = 0x07;
  payload[30] = 0xD0;
  payload[31] = 0;
  payload[32] = 0;
  payload[33] = 0; /* encryption off */
  payload[34] = 0;
  payload[35] = 0;
  payload[36] = 0;
  payload[37] = 0;
  payload[38] = 0;
  payload[39] = 0;
  return mssql_send_payload(connection, 0x04, payload, 40);
}

static int mssql_login_failure(connection_t *connection) {
  const char *message = "Login failed for user 'sa'.";
  size_t message_length = strlen(message);
  unsigned char payload[512];
  size_t offset = 0;

  payload[offset++] = 0xAA; /* ERROR token */
  size_t length_offset = offset;
  offset += 2;
  write_le32(payload + offset, 18456);
  offset += 4;
  payload[offset++] = 1;  /* state */
  payload[offset++] = 14; /* class */
  write_le16(payload + offset, (uint16_t)message_length);
  offset += 2;
  for (size_t i = 0; i < message_length; i++) {
    payload[offset++] = (unsigned char)message[i];
    payload[offset++] = 0;
  }
  payload[offset++] = 9; /* server name length in characters */
  const char *server = "HONEYDEW";
  for (size_t i = 0; i < 8; i++) {
    payload[offset++] = (unsigned char)server[i];
    payload[offset++] = 0;
  }
  payload[offset++] = 0; /* procedure name */
  write_le16(payload + offset, 1);
  offset += 2;

  size_t token_length = offset - length_offset - 2;
  write_le16(payload + length_offset, (uint16_t)token_length);

  return mssql_send_payload(connection, 0x04, payload, offset);
}

void run_mssql_service(connection_t *connection) {
  char session_id[AUDIT_MAX_SESSION_ID_LEN];
  unsigned char header[8];
  audit_generate_session_id(session_id, sizeof(session_id));
  log_connection_start(connection, "mssql", session_id);

  if (recv_exact(connection, header, 8) != 8) {
    return;
  }
  size_t length = read_be16(header + 2);
  if (header[0] != 0x12 || length < 8 || length > AUX_BUFFER) {
    return;
  }
  unsigned char payload[AUX_BUFFER];
  size_t payload_length = length - 8;
  if (payload_length > 0 &&
      recv_exact(connection, payload, payload_length) !=
          (hd_ssize_t)payload_length) {
    return;
  }

  UTILITIES_LOG_INFO("[mssql] prelogin from %s:%d (%zu bytes)",
                     connection->remote_ip, connection->remote_port,
                     payload_length);
  mssql_prelogin(connection);

  if (recv_exact(connection, header, 8) != 8) {
    return;
  }
  length = read_be16(header + 2);
  if (header[0] != 0x10 || length < 8 || length > AUX_BUFFER) {
    audit_record_disconnect(&g_audit, MSSQL_PROTOCOL, connection->remote_ip,
                            connection->remote_port, session_id);
    return;
  }
  payload_length = length - 8;
  if (payload_length > sizeof(payload) ||
      recv_exact(connection, payload, payload_length) !=
          (hd_ssize_t)payload_length) {
    return;
  }

  char username[256] = "";
  char password[256] = "";
  if (payload_length > 44) {
    uint16_t user_offset = read_le16(payload + 40);
    uint16_t user_length = read_le16(payload + 42);
    uint16_t pass_offset = read_le16(payload + 44);
    uint16_t pass_length = read_le16(payload + 46);
    if (user_offset + user_length <= payload_length && user_length < 512) {
      decode_utf16(payload + user_offset, user_length, username,
                   sizeof(username));
    }
    if (pass_offset + pass_length <= payload_length && pass_length < 512) {
      mssql_decode_password(payload + pass_offset, pass_length, password,
                            sizeof(password));
    }
  }

  UTILITIES_LOG_WARN("[mssql] login user=\"%s\" pass=\"%s\" from %s:%d",
                     username, password, connection->remote_ip,
                     connection->remote_port);
  audit_record_auth(&g_audit, MSSQL_PROTOCOL, connection->remote_ip,
                    connection->remote_port, session_id, username, password, 0);
  mssql_login_failure(connection);
  audit_record_disconnect(&g_audit, MSSQL_PROTOCOL, connection->remote_ip,
                          connection->remote_port, session_id);
}

/* SMB ------------------------------------------------------------------ */

static const unsigned char *find_bytes(const unsigned char *haystack,
                                       size_t haystack_length,
                                       const unsigned char *needle,
                                       size_t needle_length) {
  if (needle_length == 0 || needle_length > haystack_length) {
    return NULL;
  }
  for (size_t i = 0; i + needle_length <= haystack_length; i++) {
    if (memcmp(haystack + i, needle, needle_length) == 0) {
      return haystack + i;
    }
  }
  return NULL;
}

static void smb_log_ntlm(const unsigned char *message, size_t length,
                         connection_t *connection, const char *session_id) {
  static const unsigned char signature[] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
  const unsigned char *ntlm = find_bytes(message, length, signature, 8);
  if (!ntlm) {
    return;
  }
  size_t ntlm_base = (size_t)(ntlm - message);
  if (ntlm_base + 32 > length) {
    return;
  }

  uint32_t type = read_le32(ntlm + 8);
  char domain[256] = "";
  char username[256] = "";
  char workstation[256] = "";

  if (type == 1) {
    uint16_t domain_length = read_le16(ntlm + 16);
    uint16_t domain_offset = read_le32(ntlm + 20);
    uint16_t workstation_length = read_le16(ntlm + 24);
    uint16_t workstation_offset = read_le32(ntlm + 28);
    if (domain_length &&
        ntlm_base + domain_offset + domain_length <= length) {
      decode_utf16(ntlm + domain_offset, domain_length, domain, sizeof(domain));
    }
    if (workstation_length &&
        ntlm_base + workstation_offset + workstation_length <= length) {
      decode_utf16(ntlm + workstation_offset, workstation_length, workstation,
                   sizeof(workstation));
    }
    UTILITIES_LOG_WARN("[smb] NTLM type 1 domain=\"%s\" workstation=\"%s\" from %s:%d",
                       domain, workstation, connection->remote_ip,
                       connection->remote_port);
    return;
  }

  if (type != 3 || ntlm_base + 52 > length) {
    return;
  }

  uint16_t nt_length = read_le16(ntlm + 20);
  uint32_t nt_offset = read_le32(ntlm + 24);
  uint16_t domain_length = read_le16(ntlm + 28);
  uint32_t domain_offset = read_le32(ntlm + 32);
  uint16_t user_length = read_le16(ntlm + 36);
  uint32_t user_offset = read_le32(ntlm + 40);
  uint16_t workstation_length = read_le16(ntlm + 44);
  uint32_t workstation_offset = read_le32(ntlm + 48);
  char nt_hash[129] = "";

  if (domain_length && ntlm_base + domain_offset + domain_length <= length) {
    decode_utf16(ntlm + domain_offset, domain_length, domain, sizeof(domain));
  }
  if (user_length && ntlm_base + user_offset + user_length <= length) {
    decode_utf16(ntlm + user_offset, user_length, username, sizeof(username));
  }
  if (workstation_length &&
      ntlm_base + workstation_offset + workstation_length <= length) {
    decode_utf16(ntlm + workstation_offset, workstation_length, workstation,
                 sizeof(workstation));
  }

  if (nt_length > 0 && nt_length <= 64 &&
      ntlm_base + nt_offset + nt_length <= length) {
    hd_hex_encode(ntlm + nt_offset, nt_length, nt_hash, sizeof(nt_hash));
  }

  UTILITIES_LOG_WARN(
      "[smb] NTLM type 3 domain=\"%s\" user=\"%s\" workstation=\"%s\" "
      "nt_hash=\"%s\" from %s:%d",
      domain, username, workstation, nt_hash, connection->remote_ip,
      connection->remote_port);
  audit_record_event(&g_audit, AUDIT_EVENT_AUTH_ATTEMPT,
                     AUDIT_SEVERITY_HIGH, SMB_PROTOCOL, connection->remote_ip,
                     connection->remote_port, session_id, username,
                     "smb ntlm domain=\"%s\" workstation=\"%s\" nt_hash=\"%s\"",
                     domain, workstation, nt_hash);
}

static void smb_send_smb1(connection_t *connection, unsigned char command,
                          uint32_t status, unsigned char word_count,
                          const unsigned char *words, size_t words_length,
                          const unsigned char *data, size_t data_length) {
  unsigned char packet[4096];
  size_t offset = 0;
  size_t total = 32 + 1 + words_length + 2 + data_length;
  packet[0] = 0x00;
  packet[1] = (unsigned char)((total >> 16) & 0xFF);
  packet[2] = (unsigned char)((total >> 8) & 0xFF);
  packet[3] = (unsigned char)(total & 0xFF);
  offset = 4;
  packet[offset++] = 0xFF;
  packet[offset++] = 'S';
  packet[offset++] = 'M';
  packet[offset++] = 'B';
  packet[offset++] = command;
  write_le32(packet + offset, status);
  offset += 4;
  packet[offset++] = 0x98; /* flags */
  write_le16(packet + offset, 0x0001);
  offset += 2;
  write_le16(packet + offset, 0);
  offset += 2;
  memset(packet + offset, 0, 8);
  offset += 8;
  write_le16(packet + offset, 0);
  offset += 2;
  write_le16(packet + offset, 0);
  offset += 2;
  write_le16(packet + offset, 0xFEED);
  offset += 2;
  write_le16(packet + offset, 1);
  offset += 2;
  write_le16(packet + offset, 1);
  offset += 2;
  packet[offset++] = word_count;
  if (words_length) {
    memcpy(packet + offset, words, words_length);
    offset += words_length;
  }
  write_le16(packet + offset, (uint16_t)data_length);
  offset += 2;
  if (data_length) {
    memcpy(packet + offset, data, data_length);
    offset += data_length;
  }
  hd_send_all(connection->socket_file_descriptor, packet, offset);
}

static void smb1_negotiate(connection_t *connection) {
  unsigned char words[32];
  memset(words, 0, sizeof(words));
  write_le16(words, 5);  /* dialect index: NT LM 0.12 */
  write_le16(words + 2, 3);  /* security mode */
  write_le16(words + 4, 50); /* max mpx */
  write_le16(words + 6, 1);
  write_le16(words + 8, 4356);
  write_le16(words + 10, 65535);
  write_le32(words + 12, 0);      /* session key */
  write_le32(words + 16, 0x80);   /* capabilities */
  write_le32(words + 20, 0);      /* system time low */
  write_le32(words + 24, 0);      /* system time high */
  write_le16(words + 28, 0);      /* time zone */
  write_le16(words + 30, 0);      /* challenge length */
  smb_send_smb1(connection, 0x72, 0, 15, words, 30, NULL, 0);
}

static void smb1_type2(connection_t *connection) {
  unsigned char blob[100];
  memset(blob, 0, sizeof(blob));
  memcpy(blob, "NTLMSSP", 7);
  write_le32(blob + 8, 2);
  const char *target = "WORKGROUP";
  size_t target_bytes = 18;
  write_le16(blob + 12, (uint16_t)target_bytes);
  write_le16(blob + 14, (uint16_t)target_bytes);
  write_le32(blob + 16, 56);
  write_le32(blob + 20, 0x00008205);
  for (size_t i = 0; i < 8; i++) {
    blob[24 + i] = (unsigned char)(0x11 * (i + 1));
  }
  write_le16(blob + 40, 22);
  write_le16(blob + 42, 22);
  write_le32(blob + 44, 74);
  for (size_t i = 0; i < 9; i++) {
    blob[56 + i * 2] = (unsigned char)target[i];
  }
  write_le16(blob + 74, 2);  /* domain AV pair */
  write_le16(blob + 76, (uint16_t)target_bytes);
  for (size_t i = 0; i < 9; i++) {
    blob[78 + i * 2] = (unsigned char)target[i];
  }
  write_le16(blob + 96, 0); /* end of target info */

  unsigned char words[8];
  memset(words, 0, sizeof(words));
  words[0] = 0xFF; /* no ANDX */
  write_le16(words + 4, (uint16_t)sizeof(blob));
  smb_send_smb1(connection, 0x73, 0, 4, words, sizeof(words), blob,
                sizeof(blob));
}

static void smb2_send(connection_t *connection, const unsigned char *request,
                      size_t request_length, uint16_t command, uint32_t status,
                      const unsigned char *body, size_t body_length) {
  unsigned char packet[1024];
  if (64 + body_length > sizeof(packet) || request_length < 64) {
    return;
  }
  memcpy(packet, request, 64);
  memcpy(packet, "\xFE" "SMB", 4);
  write_le16(packet + 4, 64);
  write_le16(packet + 6, 1);
  write_le32(packet + 8, status);
  write_le16(packet + 12, command);
  write_le16(packet + 14, 1);
  write_le32(packet + 16, 1); /* flags: response */
  write_le32(packet + 20, 0);
  /* message id, process id, tree id, session id copied from request */
  memset(packet + 48, 0, 16);
  size_t total = 64 + body_length;
  if (body_length) {
    memcpy(packet + 64, body, body_length);
  }
  unsigned char framed[1024 + 4];
  framed[0] = 0;
  framed[1] = (unsigned char)((total >> 16) & 0xFF);
  framed[2] = (unsigned char)((total >> 8) & 0xFF);
  framed[3] = (unsigned char)(total & 0xFF);
  memcpy(framed + 4, packet, total);
  hd_send_all(connection->socket_file_descriptor, framed, total + 4);
}

static void write_le64(unsigned char *buffer, uint64_t value) {
  for (int i = 0; i < 8; i++) {
    buffer[i] = (unsigned char)((value >> (8 * i)) & 0xFF);
  }
}

static void smb2_negotiate(connection_t *connection, const unsigned char *request,
                           size_t length) {
  unsigned char body[65];
  uint64_t now = (uint64_t)hd_now_ms() * 10000ULL +
                 116444736000000000ULL;
  (void)length;
  memset(body, 0, sizeof(body));
  write_le16(body, 65);
  write_le16(body + 2, 1);      /* security mode */
  write_le16(body + 4, 0x0210); /* SMB 2.1 */
  for (size_t i = 0; i < 16; i++) {
    body[6 + i] = (unsigned char)(0xA0 + i);
  }
  write_le32(body + 22, 0);
  write_le32(body + 26, 1048576);
  write_le32(body + 30, 1048576);
  write_le32(body + 34, 1048576);
  write_le64(body + 38, now);
  write_le64(body + 46, now);
  write_le16(body + 54, 0); /* security buffer offset */
  write_le16(body + 56, 0); /* security buffer length */
  write_le32(body + 58, 0);
  write_le16(body + 62, 0);
  body[64] = 0;
  smb2_send(connection, request, length, 0x0000, 0, body, sizeof(body));
}

void run_smb_service(connection_t *connection) {
  char session_id[AUDIT_MAX_SESSION_ID_LEN];
  audit_generate_session_id(session_id, sizeof(session_id));
  log_connection_start(connection, "smb", session_id);

  int responded_negotiate = 0;
  for (int i = 0; i < 8; i++) {
    unsigned char netbios[4];
    if (recv_exact(connection, netbios, 4) != 4) {
      break;
    }
    size_t length = ((size_t)netbios[1] << 16) | ((size_t)netbios[2] << 8) |
                    netbios[3];
    if (length < 32 || length > AUX_BUFFER) {
      break;
    }
    unsigned char message[AUX_BUFFER];
    if (recv_exact(connection, message, length) != (hd_ssize_t)length) {
      break;
    }

    if (length >= 4 && memcmp(message, "\xFFSMB", 4) == 0) {
      unsigned char command = message[4];
      UTILITIES_LOG_INFO("[smb] SMB1 command 0x%02x from %s:%d", command,
                         connection->remote_ip, connection->remote_port);
      if (command == 0x72) {
        smb1_negotiate(connection);
        responded_negotiate = 1;
      } else if (command == 0x73) {
        smb_log_ntlm(message, length, connection, session_id);
        if (!responded_negotiate) {
          smb1_type2(connection);
          responded_negotiate = 1;
        } else if (find_bytes(message, length,
                              (const unsigned char *)"NTLMSSP", 7)) {
          unsigned char words[2] = {0, 0};
          smb_send_smb1(connection, 0x73, 0xC000006D, 0, words, 0, NULL, 0);
          break;
        } else {
          smb1_type2(connection);
        }
      } else {
        unsigned char words[2] = {0, 0};
        smb_send_smb1(connection, command, 0xC00000BB, 0, words, 0, NULL, 0);
      }
    } else if (length >= 64 && memcmp(message, "\xFE" "SMB", 4) == 0) {
      uint16_t command = read_le16(message + 12);
      UTILITIES_LOG_INFO("[smb] SMB2 command 0x%04x from %s:%d", command,
                         connection->remote_ip, connection->remote_port);
      smb_log_ntlm(message, length, connection, session_id);
      if (command == 0x0000) {
        smb2_negotiate(connection, message, length);
        responded_negotiate = 1;
      } else if (command == 0x0001) {
        unsigned char body[8];
        memset(body, 0, sizeof(body));
        write_le16(body, 9);
        smb2_send(connection, message, length, command, 0xC000006D, body,
                  sizeof(body));
        break;
      } else {
        unsigned char body[8];
        memset(body, 0, sizeof(body));
        write_le16(body, 9);
        smb2_send(connection, message, length, command, 0xC00000BB, body,
                  sizeof(body));
      }
    } else {
      break;
    }
  }

  audit_record_disconnect(&g_audit, SMB_PROTOCOL, connection->remote_ip,
                          connection->remote_port, session_id);
}

/* memcached ------------------------------------------------------------ */

void run_memcached_service(connection_t *connection) {
  char session_id[AUDIT_MAX_SESSION_ID_LEN];
  audit_generate_session_id(session_id, sizeof(session_id));
  log_connection_start(connection, "memcached", session_id);

  char line[2048];
  for (int commands = 0; commands < 64; commands++) {
    if (recv_line(connection, line, sizeof(line)) <= 0) {
      break;
    }
    if (!line[0]) {
      continue;
    }
    UTILITIES_LOG_DEBUG("[memcached] command \"%s\" from %s:%d", line,
                        connection->remote_ip, connection->remote_port);

    if (hd_strncasecmp(line, "quit", 4) == 0) {
      break;
    }
    if (hd_strncasecmp(line, "version", 7) == 0) {
      const char *response = "VERSION 1.6.17\r\n";
      hd_send_all(connection->socket_file_descriptor, response,
                  strlen(response));
      continue;
    }
    if (hd_strncasecmp(line, "stats", 5) == 0) {
      const char *response =
          "STAT pid 1024\r\nSTAT uptime 18432\r\nSTAT version 1.6.17\r\n"
          "STAT curr_connections 12\r\nSTAT cmd_get 4821\r\n"
          "STAT cmd_set 271\r\nSTAT bytes 1048576\r\nSTAT evictions 0\r\nEND\r\n";
      hd_send_all(connection->socket_file_descriptor, response,
                  strlen(response));
      continue;
    }
    if (hd_strncasecmp(line, "get ", 4) == 0) {
      char key[512];
      snprintf(key, sizeof(key), "%.511s", line + 4);
      char *space = strchr(key, ' ');
      if (space) {
        *space = '\0';
      }
      UTILITIES_LOG_WARN("[memcached] get key=\"%s\" from %s:%d", key,
                         connection->remote_ip, connection->remote_port);
      audit_record_event(&g_audit, AUDIT_EVENT_SCAN_PROBE,
                         AUDIT_SEVERITY_MEDIUM, MEMCACHED_PROTOCOL,
                         connection->remote_ip, connection->remote_port,
                         session_id, NULL, "memcached get key=\"%s\"", key);
      if (strstr(key, "session") || strstr(key, "auth") ||
          strstr(key, "token")) {
        char payload[512];
        int payload_length = snprintf(
            payload, sizeof(payload),
            "{\"user\":\"admin\",\"token\":\"honeydew-decoy-session-token\","
            "\"expires\":1893456000}");
        char value[768];
        int value_length = snprintf(
            value, sizeof(value), "VALUE %s 0 %d\r\n%s\r\nEND\r\n", key,
            payload_length, payload);
        hd_send_all(connection->socket_file_descriptor, value,
                    (size_t)value_length);
      } else {
        const char *miss = "END\r\n";
        hd_send_all(connection->socket_file_descriptor, miss, strlen(miss));
      }
      continue;
    }
    if (hd_strncasecmp(line, "set ", 4) == 0 ||
        hd_strncasecmp(line, "add ", 4) == 0) {
      char key[512] = "";
      int flags = 0;
      int expires = 0;
      int bytes = 0;
      sscanf(line + 4, "%511s %d %d %d", key, &flags, &expires, &bytes);
      if (bytes > 0 && bytes < 4096) {
        char *value = malloc((size_t)bytes + 1);
        if (value &&
            recv_exact(connection, value, (size_t)bytes) == (hd_ssize_t)bytes) {
          value[bytes] = '\0';
          UTILITIES_LOG_WARN("[memcached] set key=\"%s\" bytes=%d from %s:%d",
                             key, bytes, connection->remote_ip,
                             connection->remote_port);
          audit_record_event(&g_audit, AUDIT_EVENT_FILE_MODIFY,
                             AUDIT_SEVERITY_MEDIUM, MEMCACHED_PROTOCOL,
                             connection->remote_ip, connection->remote_port,
                             session_id, NULL,
                             "memcached set key=\"%s\" bytes=%d", key, bytes);
        }
        free(value);
        unsigned char trailer[2];
        recv_exact(connection, trailer, 2);
      }
      const char *stored = "STORED\r\n";
      hd_send_all(connection->socket_file_descriptor, stored, strlen(stored));
      continue;
    }
    if (hd_strncasecmp(line, "delete ", 7) == 0) {
      const char *deleted = "DELETED\r\n";
      hd_send_all(connection->socket_file_descriptor, deleted, strlen(deleted));
      continue;
    }
    if (hd_strncasecmp(line, "flush_all", 9) == 0) {
      const char *ok = "OK\r\n";
      hd_send_all(connection->socket_file_descriptor, ok, strlen(ok));
      continue;
    }
    const char *error = "ERROR\r\n";
    hd_send_all(connection->socket_file_descriptor, error, strlen(error));
  }

  audit_record_disconnect(&g_audit, MEMCACHED_PROTOCOL, connection->remote_ip,
                          connection->remote_port, session_id);
}
