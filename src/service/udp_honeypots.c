/* SPDX-License-Identifier: MIT
 *
 * UDP listeners: SIP, SNMP, NTP and TFTP.
 *
 * The handlers answer just enough of the protocol to keep scanners and
 * reconnaissance tools talking. They never relay SIP calls, never write
 * SNMP variables and never transfer files.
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

#define UDP_BUFFER 4096

static void log_datagram(connection_t *connection, const char *service,
                         const char *detail) {
  audit_record_event(&g_audit, AUDIT_EVENT_SCAN_PROBE, AUDIT_SEVERITY_MEDIUM,
                     connection->protocol, connection->remote_ip,
                     connection->remote_port, NULL, NULL, "%s", detail);
  UTILITIES_LOG_INFO("[%s] %s from %s:%d", service, detail,
                     connection->remote_ip, connection->remote_port);
}

static int send_datagram(connection_t *connection, const void *data,
                         size_t length) {
  return hd_sendto(connection->socket_file_descriptor, data, length,
                   &connection->peer, connection->peer_len) < 0
             ? -1
             : 0;
}

/* SIP ------------------------------------------------------------------ */

static const char *sip_header(const char *message, const char *name,
                              char *buffer, size_t buffer_size) {
  size_t name_length = strlen(name);
  const char *line = message;
  buffer[0] = '\0';
  while (line && *line) {
    const char *end = strstr(line, "\r\n");
    size_t line_length = end ? (size_t)(end - line) : strlen(line);
    if (line_length > name_length &&
        hd_strncasecmp(line, name, name_length) == 0 &&
        line[name_length] == ':') {
      const char *value = line + name_length + 1;
      while (*value == ' ') {
        value++;
      }
      size_t length = (size_t)(line + line_length - value);
      if (length >= buffer_size) {
        length = buffer_size - 1;
      }
      memcpy(buffer, value, length);
      buffer[length] = '\0';
      return buffer;
    }
    line = end ? end + 2 : NULL;
  }
  return buffer;
}

void run_sip_service(connection_t *connection) {
  hd_mutex_lock(&connection->mutex);
  size_t length = connection->buffer_length;
  char message[UDP_BUFFER];
  if (length > sizeof(message) - 1) {
    length = sizeof(message) - 1;
  }
  memcpy(message, connection->tcp_reassembly_buffer, length);
  hd_mutex_unlock(&connection->mutex);
  message[length] = '\0';

  char request_line[512] = "";
  char *line_end = strstr(message, "\r\n");
  if (line_end) {
    size_t line_length = (size_t)(line_end - message);
    if (line_length >= sizeof(request_line)) {
      line_length = sizeof(request_line) - 1;
    }
    memcpy(request_line, message, line_length);
    request_line[line_length] = '\0';
  }

  char method[32] = "";
  char uri[256] = "";
  sscanf(request_line, "%31s %255s", method, uri);

  char user_agent[256];
  char from_header[512];
  char to_header[512];
  char via_header[512];
  char call_id[256];
  char cseq[128];
  char authorization[768];
  sip_header(message, "User-Agent", user_agent, sizeof(user_agent));
  sip_header(message, "From", from_header, sizeof(from_header));
  sip_header(message, "To", to_header, sizeof(to_header));
  sip_header(message, "Via", via_header, sizeof(via_header));
  sip_header(message, "Call-ID", call_id, sizeof(call_id));
  sip_header(message, "CSeq", cseq, sizeof(cseq));
  sip_header(message, "Authorization", authorization, sizeof(authorization));
  if (!user_agent[0]) {
    sip_header(message, "Server", user_agent, sizeof(user_agent));
  }

  char detail[4096];
  snprintf(detail, sizeof(detail),
           "sip method=%s uri=%s ua=\"%s\" from=\"%s\" auth=\"%s\"", method,
           uri, user_agent, from_header, authorization);
  log_datagram(connection, "sip", detail);

  if (authorization[0]) {
    audit_record_event(&g_audit, AUDIT_EVENT_AUTH_ATTEMPT,
                       AUDIT_SEVERITY_HIGH, SIP_PROTOCOL,
                       connection->remote_ip, connection->remote_port, NULL,
                       NULL, "sip digest authorization: %s", authorization);
  }

  const char *default_via = "SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-honeydew";
  const char *default_from = "<sip:scanner@localhost>;tag=honeydew";
  const char *default_to = "<sip:100@127.0.0.1>";
  const char *default_call_id = "honeydew-sip";
  const char *default_cseq = "1 OPTIONS";

  int is_options = hd_strcasecmp(method, "OPTIONS") == 0;
  char response[4096];
  snprintf(response, sizeof(response),
           "SIP/2.0 %s\r\n"
           "Via: %s\r\n"
           "From: %s\r\n"
           "To: %s%s\r\n"
           "Call-ID: %s\r\n"
           "CSeq: %s\r\n"
           "%s"
           "Server: Asterisk PBX 18.9.0\r\n"
           "Content-Length: 0\r\n\r\n",
           is_options ? "200 OK" : "401 Unauthorized",
           via_header[0] ? via_header : default_via,
           from_header[0] ? from_header : default_from,
           to_header[0] ? to_header : default_to,
           strstr(to_header, "tag=") ? "" : ";tag=honeydew-to",
           call_id[0] ? call_id : default_call_id,
           cseq[0] ? cseq : default_cseq,
           is_options
               ? "Allow: INVITE, ACK, CANCEL, OPTIONS, BYE, REGISTER, "
                 "SUBSCRIBE, NOTIFY\r\n"
               : "WWW-Authenticate: Digest realm=\"asterisk\", "
                 "nonce=\"honeydewdecoynonce\", algorithm=MD5, qop=\"auth\"\r\n");

  send_datagram(connection, response, strlen(response));
}

/* SNMP ----------------------------------------------------------------- */

static size_t ber_length(unsigned char *buffer, size_t length, size_t *offset) {
  if (*offset >= length) {
    return 0;
  }
  unsigned char first = buffer[(*offset)++];
  if ((first & 0x80) == 0) {
    return first;
  }
  int bytes = first & 0x7F;
  if (bytes < 1 || bytes > 4 || *offset + (size_t)bytes > length) {
    return 0;
  }
  size_t value = 0;
  for (int i = 0; i < bytes; i++) {
    value = (value << 8) | buffer[(*offset)++];
  }
  return value;
}

static size_t ber_write_length(unsigned char *buffer, size_t length) {
  if (length < 0x80) {
    buffer[0] = (unsigned char)length;
    return 1;
  }
  if (length < 0x100) {
    buffer[0] = 0x81;
    buffer[1] = (unsigned char)length;
    return 2;
  }
  buffer[0] = 0x82;
  buffer[1] = (unsigned char)(length >> 8);
  buffer[2] = (unsigned char)(length & 0xFF);
  return 3;
}

void run_snmp_service(connection_t *connection) {
  hd_mutex_lock(&connection->mutex);
  size_t length = connection->buffer_length;
  unsigned char message[UDP_BUFFER];
  if (length > sizeof(message)) {
    length = sizeof(message);
  }
  memcpy(message, connection->tcp_reassembly_buffer, length);
  hd_mutex_unlock(&connection->mutex);

  size_t offset = 0;
  if (length < 16 || message[offset++] != 0x30) {
    return;
  }
  size_t sequence_length = ber_length(message, length, &offset);
  size_t sequence_end = offset + sequence_length;
  if (sequence_end > length || offset >= sequence_end ||
      message[offset++] != 0x02) {
    return;
  }
  size_t version_length = ber_length(message, length, &offset);
  if (offset + version_length > length || version_length != 1) {
    return;
  }
  unsigned char version = message[offset++];
  if (offset >= length || message[offset++] != 0x04) {
    return;
  }
  size_t community_length = ber_length(message, length, &offset);
  if (offset + community_length > length || community_length >= 128) {
    return;
  }
  char community[128];
  memcpy(community, message + offset, community_length);
  community[community_length] = '\0';
  offset += community_length;

  if (offset >= length) {
    return;
  }
  unsigned char pdu_tag = message[offset++];
  size_t pdu_length = ber_length(message, length, &offset);
  size_t pdu_end = offset + pdu_length;
  if (pdu_end > length || offset >= pdu_end || message[offset++] != 0x02) {
    return;
  }
  size_t request_id_length = ber_length(message, length, &offset);
  if (offset + request_id_length > length) {
    return;
  }
  size_t request_id_start = offset - 2;
  size_t request_id_total = request_id_length + 2;
  if (request_id_start + request_id_total > length) {
    return;
  }

  char detail[256];
  snprintf(detail, sizeof(detail),
           "snmp version=%u community=\"%s\" pdu=0x%02x", version, community,
           pdu_tag);
  log_datagram(connection, "snmp", detail);

  if (pdu_tag == 0xA3) {
    audit_record_event(&g_audit, AUDIT_EVENT_EXPLOIT_ATTEMPT,
                       AUDIT_SEVERITY_HIGH, SNMP_PROTOCOL,
                       connection->remote_ip, connection->remote_port, NULL,
                       NULL, "snmp SET community=\"%s\"", community);
  } else {
    audit_record_event(&g_audit, AUDIT_EVENT_AUTH_ATTEMPT,
                       AUDIT_SEVERITY_MEDIUM, SNMP_PROTOCOL,
                       connection->remote_ip, connection->remote_port, NULL,
                       NULL, "snmp community=\"%s\"", community);
  }

  unsigned char pdu[512];
  size_t pdu_offset = 0;
  memcpy(pdu + pdu_offset, message + request_id_start, request_id_total);
  pdu_offset += request_id_total;
  pdu[pdu_offset++] = 0x02;
  pdu[pdu_offset++] = 0x01;
  pdu[pdu_offset++] = 0x02; /* noSuchName for v1; v2c sees an empty varbind */
  pdu[pdu_offset++] = 0x02;
  pdu[pdu_offset++] = 0x01;
  pdu[pdu_offset++] = 0x00;
  pdu[pdu_offset++] = 0x30;
  pdu[pdu_offset++] = 0x00;

  unsigned char body[1024];
  size_t body_offset = 0;
  body[body_offset++] = 0x02;
  body[body_offset++] = 0x01;
  body[body_offset++] = version;
  body[body_offset++] = 0x04;
  body[body_offset++] = (unsigned char)community_length;
  memcpy(body + body_offset, community, community_length);
  body_offset += community_length;

  size_t pdu_header = 1 + 3;
  unsigned char pdu_length_bytes[3];
  size_t pdu_length_size = ber_write_length(pdu_length_bytes, pdu_offset);
  pdu_header = 1 + pdu_length_size;
  memmove(pdu + pdu_header, pdu, pdu_offset);
  pdu[0] = 0xA2; /* GetResponse */
  memcpy(pdu + 1, pdu_length_bytes, pdu_length_size);
  size_t pdu_total = pdu_header + pdu_offset;

  memcpy(body + body_offset, pdu, pdu_total);
  body_offset += pdu_total;

  unsigned char response[1400];
  size_t response_offset = 0;
  response[response_offset++] = 0x30;
  unsigned char sequence_bytes[3];
  size_t sequence_size = ber_write_length(sequence_bytes, body_offset);
  memcpy(response + response_offset, sequence_bytes, sequence_size);
  response_offset += sequence_size;
  memcpy(response + response_offset, body, body_offset);
  response_offset += body_offset;

  send_datagram(connection, response, response_offset);
}

/* NTP ------------------------------------------------------------------ */

void run_ntp_service(connection_t *connection) {
  hd_mutex_lock(&connection->mutex);
  size_t length = connection->buffer_length;
  unsigned char request[UDP_BUFFER];
  if (length > sizeof(request)) {
    length = sizeof(request);
  }
  memcpy(request, connection->tcp_reassembly_buffer, length);
  hd_mutex_unlock(&connection->mutex);

  if (length < 48) {
    return;
  }

  char detail[128];
  snprintf(detail, sizeof(detail), "ntp request version=%u mode=%u",
           (request[0] >> 3) & 0x07, request[0] & 0x07);
  log_datagram(connection, "ntp", detail);

  unsigned char response[48];
  memset(response, 0, sizeof(response));
  response[0] = (0 << 6) | (4 << 3) | 4; /* LI=0 VN=4 mode=server */
  response[1] = 2;  /* stratum */
  response[2] = 6;  /* poll */
  response[3] = 0xEC; /* precision -20 */
  response[12] = 'L';
  response[13] = 'O';
  response[14] = 'C';
  response[15] = 'L';

  uint64_t now_ms = (uint64_t)hd_now_ms();
  uint64_t ntp_seconds = now_ms / 1000 + 2208988800ULL;
  uint32_t fraction = (uint32_t)(((now_ms % 1000) * 0x100000000ULL) / 1000);
  for (int i = 0; i < 4; i++) {
    response[16 + i] = (unsigned char)((ntp_seconds >> (24 - i * 8)) & 0xFF);
    response[20 + i] = (unsigned char)((fraction >> (24 - i * 8)) & 0xFF);
  }
  memcpy(response + 24, request + 40, 8); /* originate = client transmit */
  for (int i = 0; i < 4; i++) {
    response[32 + i] = (unsigned char)((ntp_seconds >> (24 - i * 8)) & 0xFF);
    response[36 + i] = (unsigned char)((fraction >> (24 - i * 8)) & 0xFF);
    response[40 + i] = (unsigned char)((ntp_seconds >> (24 - i * 8)) & 0xFF);
    response[44 + i] = (unsigned char)((fraction >> (24 - i * 8)) & 0xFF);
  }

  send_datagram(connection, response, sizeof(response));
}

/* TFTP ----------------------------------------------------------------- */

void run_tftp_service(connection_t *connection) {
  hd_mutex_lock(&connection->mutex);
  size_t length = connection->buffer_length;
  unsigned char request[UDP_BUFFER];
  if (length > sizeof(request)) {
    length = sizeof(request);
  }
  memcpy(request, connection->tcp_reassembly_buffer, length);
  hd_mutex_unlock(&connection->mutex);

  if (length < 4) {
    return;
  }

  uint16_t opcode = (uint16_t)(((uint16_t)request[0] << 8) | request[1]);
  char filename[512] = "";
  size_t offset = 2;
  size_t written = 0;
  while (offset < length && request[offset] != 0 &&
         written + 1 < sizeof(filename)) {
    filename[written++] = (char)request[offset++];
  }
  filename[written] = '\0';

  char detail[700];
  snprintf(detail, sizeof(detail), "tftp opcode=%u filename=\"%s\"", opcode,
           filename);
  log_datagram(connection, "tftp", detail);

  if (opcode == 1) {
    audit_record_event(&g_audit, AUDIT_EVENT_FILE_ACCESS, AUDIT_SEVERITY_HIGH,
                       TFTP_PROTOCOL, connection->remote_ip,
                       connection->remote_port, NULL, NULL,
                       "tftp read request %s", filename);
  } else if (opcode == 2) {
    audit_record_event(&g_audit, AUDIT_EVENT_FILE_MODIFY, AUDIT_SEVERITY_HIGH,
                       TFTP_PROTOCOL, connection->remote_ip,
                       connection->remote_port, NULL, NULL,
                       "tftp write request %s", filename);
  }

  unsigned char error_packet[64];
  error_packet[0] = 0;
  error_packet[1] = 5; /* ERROR */
  error_packet[2] = 0;
  error_packet[3] = 2; /* access violation */
  const char *text = "Access violation";
  memcpy(error_packet + 4, text, strlen(text));
  error_packet[4 + strlen(text)] = 0;
  send_datagram(connection, error_packet, 5 + strlen(text));
}
