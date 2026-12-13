/* SPDX-License-Identifier: MIT
 *
 * POP3 listener.
 */
#include "../../include/audit.h"
#include "../../include/config.h"
#include "../../include/connection.h"
#include "../../include/logger.h"
#include "../../include/platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define POP3_RECV_BUFFER_SIZE 4096

static void pop3_generate_session_id(char *buf, size_t len, hd_socket_t fd) {
  char identifier[AUDIT_MAX_SESSION_ID_LEN];
  (void)fd;
  audit_generate_session_id(identifier, sizeof(identifier));
  snprintf(buf, len, "pop3-%s", identifier);
}

void run_pop3_service(connection_t *conn) {
  char session_id[128];
  pop3_generate_session_id(session_id, sizeof(session_id),
                           conn->socket_file_descriptor);

  UTILITIES_LOG_INFO("[pop3] new connection: %s:%d (socket=%d)",
                     conn->remote_ip, conn->remote_port,
                     conn->socket_file_descriptor);

  audit_record_connection(&g_audit, POP3_PROTOCOL, conn->remote_ip,
                          conn->remote_port, session_id);

  const char *banner = "+OK Dovecot ready.\r\n";
  hd_send(conn->socket_file_descriptor, banner, strlen(banner));

  char buf[POP3_RECV_BUFFER_SIZE];
  char username[256] = {0};
  int running = 1;

  while (running &&
         hd_recv_line(conn->socket_file_descriptor, buf, sizeof(buf)) >= 0) {
    UTILITIES_LOG_INFO("[pop3] command: \"%s\" from %s:%d", buf,
                       conn->remote_ip, conn->remote_port);

    audit_record_command(&g_audit, POP3_PROTOCOL, conn->remote_ip,
                         conn->remote_port, session_id, buf);

    if (hd_strncasecmp(buf, "USER ", 5) == 0) {
      strncpy(username, buf + 5, sizeof(username) - 1);
      username[sizeof(username) - 1] = '\0';

      UTILITIES_LOG_INFO("[pop3] username: \"%s\" from %s:%d", username,
                         conn->remote_ip, conn->remote_port);

      const char *resp = "+OK\r\n";
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));

    } else if (hd_strncasecmp(buf, "PASS ", 5) == 0) {
      const char *password = buf + 5;

      UTILITIES_LOG_WARN(
          "[pop3] credential captured: user=\"%s\" pass=\"%s\" from %s:%d", username,
          password, conn->remote_ip, conn->remote_port);

      audit_record_auth(&g_audit, POP3_PROTOCOL, conn->remote_ip,
                        conn->remote_port, session_id, username, password, 0);

      const char *resp = "-ERR Authentication failed.\r\n";
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));
      memset(username, 0, sizeof(username));

    } else if (hd_strncasecmp(buf, "CAPA", 4) == 0) {
      const char *resp = "+OK Capability list follows\r\n"
                         "USER\r\n"
                         "UIDL\r\n"
                         "TOP\r\n"
                         "RESP-CODES\r\n"
                         "AUTH-RESP-CODE\r\n"
                         "PIPELINING\r\n"
                         "STLS\r\n"
                         ".\r\n";
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));

    } else if (hd_strncasecmp(buf, "QUIT", 4) == 0) {
      const char *resp = "+OK Bye.\r\n";
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));
      running = 0;

    } else if (hd_strncasecmp(buf, "NOOP", 4) == 0) {
      const char *resp = "+OK\r\n";
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));

    } else if (hd_strncasecmp(buf, "STAT", 4) == 0) {
      const char *resp = "-ERR Not authenticated\r\n";
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));

    } else if (hd_strncasecmp(buf, "LIST", 4) == 0) {
      const char *resp = "-ERR Not authenticated\r\n";
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));

    } else if (hd_strncasecmp(buf, "RETR", 4) == 0) {
      const char *resp = "-ERR Not authenticated\r\n";
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));

    } else if (hd_strncasecmp(buf, "STLS", 4) == 0) {
      const char *resp = "-ERR TLS not available\r\n";
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));

    } else if (hd_strncasecmp(buf, "AUTH", 4) == 0) {
      const char *resp = "-ERR Unknown authentication mechanism\r\n";
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));

    } else {
      const char *resp = "-ERR Unknown command\r\n";
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));
    }
  }

  UTILITIES_LOG_INFO("[pop3] session closed: %s:%d", conn->remote_ip,
                     conn->remote_port);

  audit_record_disconnect(&g_audit, POP3_PROTOCOL, conn->remote_ip,
                          conn->remote_port, session_id);
}
