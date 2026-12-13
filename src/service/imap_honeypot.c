/* SPDX-License-Identifier: MIT
 *
 * IMAP listener.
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

#define IMAP_RECV_BUFFER_SIZE 4096

static void imap_generate_session_id(char *buf, size_t len, hd_socket_t fd) {
  char identifier[AUDIT_MAX_SESSION_ID_LEN];
  (void)fd;
  audit_generate_session_id(identifier, sizeof(identifier));
  snprintf(buf, len, "imap-%s", identifier);
}

static void imap_parse_login_args(const char *args, char *username,
                                  size_t usize, char *password, size_t psize) {
  const char *p = args;
  char *pw_start = NULL;

  if (*p == '"') {
    const char *end = strchr(p + 1, '"');
    if (end) {
      size_t ulen = (size_t)(end - p - 1);
      if (ulen >= usize)
        ulen = usize - 1;
      memcpy(username, p + 1, ulen);
      username[ulen] = '\0';
      pw_start = (char *)(end + 1);
      while (*pw_start == ' ')
        pw_start++;
    }
  } else {
    const char *sp = strchr(p, ' ');
    if (sp) {
      size_t ulen = (size_t)(sp - p);
      if (ulen >= usize)
        ulen = usize - 1;
      memcpy(username, p, ulen);
      username[ulen] = '\0';
      pw_start = (char *)(sp + 1);
    }
  }

  if (!pw_start)
    return;

  if (*pw_start == '"') {
    const char *end = strchr(pw_start + 1, '"');
    if (end) {
      size_t plen = (size_t)(end - pw_start - 1);
      if (plen >= psize)
        plen = psize - 1;
      memcpy(password, pw_start + 1, plen);
      password[plen] = '\0';
    }
  } else {
    strncpy(password, pw_start, psize - 1);
    password[psize - 1] = '\0';
  }
}

void run_imap_service(connection_t *conn) {
  char session_id[128];
  imap_generate_session_id(session_id, sizeof(session_id),
                           conn->socket_file_descriptor);

  UTILITIES_LOG_INFO("[imap] new connection: %s:%d (socket=%d)",
                     conn->remote_ip, conn->remote_port,
                     conn->socket_file_descriptor);

  audit_record_connection(&g_audit, IMAP_PROTOCOL, conn->remote_ip,
                          conn->remote_port, session_id);

  const char *banner =
      "* OK [CAPABILITY IMAP4rev1 LITERAL+ SASL-IR LOGIN-REFERRALS "
      "AUTH=PLAIN] Dovecot ready.\r\n";
  hd_send(conn->socket_file_descriptor, banner, strlen(banner));

  char buf[IMAP_RECV_BUFFER_SIZE];
  int running = 1;

  while (running &&
         hd_recv_line(conn->socket_file_descriptor, buf, sizeof(buf)) >= 0) {

    UTILITIES_LOG_INFO("[imap] command: \"%s\" from %s:%d", buf,
                       conn->remote_ip, conn->remote_port);

    audit_record_command(&g_audit, IMAP_PROTOCOL, conn->remote_ip,
                         conn->remote_port, session_id, buf);

    char tag[64] = {0};
    char *space = strchr(buf, ' ');
    if (space) {
      size_t tag_len = (size_t)(space - buf);
      if (tag_len >= sizeof(tag))
        tag_len = sizeof(tag) - 1;
      memcpy(tag, buf, tag_len);
      tag[tag_len] = '\0';
    } else {
      strncpy(tag, "*", sizeof(tag) - 1);
    }

    char *cmd = space ? space + 1 : buf;

    if (hd_strncasecmp(cmd, "LOGIN ", 6) == 0) {
      char username[256] = {0};
      char password[256] = {0};

      imap_parse_login_args(cmd + 6, username, sizeof(username), password,
                            sizeof(password));

      UTILITIES_LOG_WARN(
          "[imap] credential captured: user=\"%s\" pass=\"%s\" from %s:%d", username,
          password, conn->remote_ip, conn->remote_port);

      audit_record_auth(&g_audit, IMAP_PROTOCOL, conn->remote_ip,
                        conn->remote_port, session_id, username, password, 0);

      char resp[512];
      snprintf(resp, sizeof(resp),
               "%s NO [AUTHENTICATIONFAILED] Authentication failed.\r\n", tag);
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));

    } else if (hd_strncasecmp(cmd, "CAPABILITY", 10) == 0) {
      char resp[512];
      snprintf(resp, sizeof(resp),
               "* CAPABILITY IMAP4rev1 LITERAL+ SASL-IR LOGIN-REFERRALS "
               "ID ENABLE IDLE AUTH=PLAIN AUTH=LOGIN STARTTLS\r\n"
               "%s OK CAPABILITY completed\r\n",
               tag);
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));

    } else if (hd_strncasecmp(cmd, "LOGOUT", 6) == 0) {
      char resp[256];
      snprintf(resp, sizeof(resp),
               "* BYE Dovecot closing connection\r\n"
               "%s OK LOGOUT completed\r\n",
               tag);
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));
      running = 0;

    } else if (hd_strncasecmp(cmd, "NOOP", 4) == 0) {
      char resp[128];
      snprintf(resp, sizeof(resp), "%s OK NOOP completed\r\n", tag);
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));

    } else if (hd_strncasecmp(cmd, "STARTTLS", 8) == 0) {
      char resp[256];
      snprintf(resp, sizeof(resp), "%s BAD TLS not available\r\n", tag);
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));

    } else if (hd_strncasecmp(cmd, "AUTHENTICATE", 12) == 0) {
      UTILITIES_LOG_WARN("[imap] AUTHENTICATE attempt: \"%s\" from %s:%d", cmd,
                         conn->remote_ip, conn->remote_port);
      char resp[256];
      snprintf(resp, sizeof(resp),
               "%s NO [AUTHENTICATIONFAILED] Authentication failed.\r\n", tag);
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));

    } else if (hd_strncasecmp(cmd, "SELECT", 6) == 0 ||
               hd_strncasecmp(cmd, "EXAMINE", 7) == 0 ||
               hd_strncasecmp(cmd, "LIST", 4) == 0 ||
               hd_strncasecmp(cmd, "FETCH", 5) == 0 ||
               hd_strncasecmp(cmd, "STORE", 5) == 0 ||
               hd_strncasecmp(cmd, "SEARCH", 6) == 0) {
      char resp[256];
      snprintf(resp, sizeof(resp), "%s BAD Not authenticated\r\n", tag);
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));

    } else {
      char resp[256];
      snprintf(resp, sizeof(resp), "%s BAD Command not recognized\r\n", tag);
      hd_send(conn->socket_file_descriptor, resp, strlen(resp));
    }
  }

  UTILITIES_LOG_INFO("[imap] session closed: %s:%d", conn->remote_ip,
                     conn->remote_port);

  audit_record_disconnect(&g_audit, IMAP_PROTOCOL, conn->remote_ip,
                          conn->remote_port, session_id);
}
