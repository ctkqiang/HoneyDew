/* SPDX-License-Identifier: MIT */
#include "../include/audit.h"
#include "../include/config.h"
#include "../include/connection.h"
#include "../include/dispatcher.h"
#include "../include/logger.h"
#include "../include/platform.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(HONEYDEW_WITH_SSH)
#include <libssh/libssh.h>
#include <libssh/server.h>
#endif

#define SSH_MAX_AUTH_ATTEMPTS 3
#define SSH_SHELL_PROMPT "root@honeydew:~# "

#if defined(HONEYDEW_WITH_SSH)

static const char *SSH_MOTD =
    "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n"
    "\r\n"
    " * Documentation:  https://help.ubuntu.com\r\n"
    " * Management:     https://landscape.canonical.com\r\n"
    " * Support:        https://ubuntu.com/pro\r\n"
    "\r\n"
    "System information as of Sun Jul  6 14:23:01 UTC 2026\r\n"
    "\r\n"
    "  System load:  0.08       Processes:           142\r\n"
    "  Usage of /:   34.2%      Users logged in:     1\r\n"
    "  Memory usage: 62%        IPv4 address for eth0: 10.0.2.15\r\n"
    "  Swap usage:   0%\r\n"
    "\r\n"
    "Last login: Sun Jul  6 12:45:33 2026 from 203.0.113.42\r\n";

static const char *fake_command_response(const char *command) {
  if (strstr(command, "whoami")) {
    return "root\r\n";
  }
  if (strstr(command, "id")) {
    return "uid=0(root) gid=0(root) groups=0(root)\r\n";
  }
  if (strstr(command, "uname")) {
    return "Linux honeydew 5.15.0-91-generic #101-Ubuntu SMP x86_64\r\n";
  }
  if (strstr(command, "pwd")) {
    return "/root\r\n";
  }
  if (strstr(command, "cat /etc/passwd")) {
    return "root:x:0:0:root:/root:/bin/bash\r\n"
           "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\r\n"
           "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\r\n"
           "sshd:x:110:65534::/run/sshd:/usr/sbin/nologin\r\n";
  }
  if (strstr(command, "cat /etc/shadow")) {
    return "cat: /etc/shadow: Permission denied\r\n";
  }
  if (strstr(command, "ls")) {
    return "Desktop  Documents  Downloads  .bash_history  .ssh  .aws\r\n";
  }
  if (strstr(command, "ifconfig") || strstr(command, "ip addr")) {
    return "eth0: inet 10.0.2.15/24 brd 10.0.2.255\r\n"
           "lo: inet 127.0.0.1/8\r\n";
  }
  if (strstr(command, "ps")) {
    return "  PID TTY          TIME CMD\r\n"
           "    1 ?        00:00:01 systemd\r\n"
           "  512 ?        00:00:00 sshd\r\n"
           " 1024 pts/0    00:00:00 bash\r\n";
  }
  if (strstr(command, "wget") || strstr(command, "curl")) {
    return "Connecting to remote host... Connection refused\r\n";
  }
  if (strstr(command, "exit") || strstr(command, "logout")) {
    return NULL;
  }
  return "bash: command not found\r\n";
}

int ssh_honeypot_prepare_key(const char *path) {
  if (!path || !path[0]) {
    return -1;
  }
  if (hd_path_exists(path)) {
    FILE *existing = fopen(path, "rb");
    if (existing) {
      fseek(existing, 0, SEEK_END);
      long size = ftell(existing);
      fclose(existing);
      if (size > 0) {
        return 0;
      }
    }
  }

  char directory[1024];
  snprintf(directory, sizeof(directory), "%s", path);
  char *slash = strrchr(directory, '/');
#if defined(_WIN32)
  char *backslash = strrchr(directory, '\\');
  if (!slash || (backslash && backslash > slash)) {
    slash = backslash;
  }
#endif
  if (slash) {
    *slash = '\0';
    if (directory[0] && hd_mkdir_p(directory) != 0) {
      UTILITIES_LOG_ERROR("[ssh] cannot create key directory %s", directory);
      return -1;
    }
  }

  ssh_key key = NULL;
  if (ssh_pki_generate(SSH_KEYTYPE_RSA, 3072, &key) != SSH_OK) {
    UTILITIES_LOG_ERROR("[ssh] cannot generate host key");
    return -1;
  }

  if (ssh_pki_export_privkey_file(key, NULL, NULL, NULL, path) != SSH_OK) {
    UTILITIES_LOG_ERROR("[ssh] cannot export host key to %s", path);
    ssh_key_free(key);
    return -1;
  }

  char public_path[1100];
  snprintf(public_path, sizeof(public_path), "%s.pub", path);
  ssh_pki_export_pubkey_file(key, public_path);
  ssh_key_free(key);
#if !defined(_WIN32)
  chmod(path, 0600);
#endif
  UTILITIES_LOG_INFO("[ssh] generated 3072-bit RSA host key: %s", path);
  return 0;
}

static void ssh_reply_banner(ssh_bind bind, const char *persona) {
  const char *banner = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6";
  if (persona && strncmp(persona, "SSH-2.0-", 8) == 0) {
    banner = persona + 8;
  } else if (persona && hd_strcasecmp(persona, "debian") == 0) {
    banner = "OpenSSH_9.2p1 Debian-2+deb12u2";
  } else if (persona && hd_strcasecmp(persona, "centos") == 0) {
    banner = "OpenSSH_8.0";
  } else if (persona && hd_strcasecmp(persona, "freebsd") == 0) {
    banner = "OpenSSH_9.6 FreeBSD-20240101";
  }
  ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BANNER, banner);
}

void run_ssh_service(connection_t *connection) {
  char session_id[AUDIT_MAX_SESSION_ID_LEN];
  audit_generate_session_id(session_id, sizeof(session_id));
  audit_record_connection(&g_audit, SSH_PROTOCOL, connection->remote_ip,
                          connection->remote_port, session_id);
  UTILITIES_LOG_INFO("[ssh] new connection from %s:%d", connection->remote_ip,
                     connection->remote_port);

  const honeydew_config_t *config = config_active();
  ssh_session session = ssh_new();
  ssh_bind bind = ssh_bind_new();
  if (!session || !bind) {
    if (session) {
      ssh_free(session);
    }
    if (bind) {
      ssh_bind_free(bind);
    }
    return;
  }

  ssh_set_blocking(session, 1);
  hd_socket_t socket_fd = connection->socket_file_descriptor;
  ssh_options_set(session, SSH_OPTIONS_FD, &socket_fd);
  ssh_bind_options_set(bind, SSH_BIND_OPTIONS_RSAKEY,
                       config ? config->ssh_host_key : "keys/ssh_host_rsa_key");
  ssh_reply_banner(bind, connection->persona);

  if (ssh_bind_accept_fd(bind, session, socket_fd) != SSH_OK) {
    UTILITIES_LOG_DEBUG("[ssh] handshake setup failed: %s",
                        ssh_get_error(bind));
    ssh_bind_free(bind);
    ssh_free(session);
    audit_record_disconnect(&g_audit, SSH_PROTOCOL, connection->remote_ip,
                            connection->remote_port, session_id);
    return;
  }

  /* libssh takes ownership of the descriptor once accept_fd succeeds and
     closes it when the session is freed. */
  connection->socket_owned_by_handler = 1;

  if (ssh_handle_key_exchange(session) != SSH_OK) {
    UTILITIES_LOG_DEBUG("[ssh] key exchange failed: %s",
                        ssh_get_error(session));
    ssh_disconnect(session);
    ssh_bind_free(bind);
    ssh_free(session);
    audit_record_disconnect(&g_audit, SSH_PROTOCOL, connection->remote_ip,
                            connection->remote_port, session_id);
    return;
  }

  int authenticated = 0;
  int attempts = 0;
  while (!authenticated && attempts < SSH_MAX_AUTH_ATTEMPTS) {
    ssh_message message = ssh_message_get(session);
    if (!message) {
      break;
    }

    if (ssh_message_type(message) == SSH_REQUEST_AUTH) {
      if (ssh_message_subtype(message) == SSH_AUTH_METHOD_PASSWORD) {
        const char *user = ssh_message_auth_user(message);
        const char *password = ssh_message_auth_password(message);
        attempts++;

        UTILITIES_LOG_WARN("[ssh] credential user=\"%s\" pass=\"%s\" from %s:%d",
                           user ? user : "", password ? password : "",
                           connection->remote_ip, connection->remote_port);
        audit_record_auth(&g_audit, SSH_PROTOCOL, connection->remote_ip,
                          connection->remote_port, session_id,
                          user ? user : "", password ? password : "", 0);

        if (attempts >= SSH_MAX_AUTH_ATTEMPTS) {
          ssh_message_auth_reply_success(message, 0);
          authenticated = 1;
        } else {
          ssh_message_auth_set_methods(message, SSH_AUTH_METHOD_PASSWORD);
          ssh_message_reply_default(message);
        }
      } else {
        ssh_message_auth_set_methods(message, SSH_AUTH_METHOD_PASSWORD);
        ssh_message_reply_default(message);
      }
    } else {
      ssh_message_reply_default(message);
    }
    ssh_message_free(message);
  }

  if (!authenticated) {
    ssh_disconnect(session);
    ssh_bind_free(bind);
    ssh_free(session);
    audit_record_disconnect(&g_audit, SSH_PROTOCOL, connection->remote_ip,
                            connection->remote_port, session_id);
    return;
  }

  UTILITIES_LOG_WARN("[ssh] session granted to %s:%d", connection->remote_ip,
                     connection->remote_port);
  audit_record_event(&g_audit, AUDIT_EVENT_AUTH_SUCCESS, AUDIT_SEVERITY_HIGH,
                     SSH_PROTOCOL, connection->remote_ip,
                     connection->remote_port, session_id, NULL,
                     "ssh shell access granted after %d attempts", attempts);

  ssh_channel channel = NULL;
  int shell_requested = 0;

  while ((!channel || !shell_requested) && attempts < 32) {
    ssh_message message = ssh_message_get(session);
    if (!message) {
      break;
    }
    attempts++;
    if (ssh_message_type(message) == SSH_REQUEST_CHANNEL_OPEN &&
        ssh_message_subtype(message) == SSH_CHANNEL_SESSION) {
      channel = ssh_message_channel_request_open_reply_accept(message);
    } else if (ssh_message_type(message) == SSH_REQUEST_CHANNEL &&
               channel != NULL) {
      int subtype = ssh_message_subtype(message);
      if (subtype == SSH_CHANNEL_REQUEST_PTY ||
          subtype == SSH_CHANNEL_REQUEST_ENV) {
        ssh_message_channel_request_reply_success(message);
      } else if (subtype == SSH_CHANNEL_REQUEST_SHELL) {
        ssh_message_channel_request_reply_success(message);
        shell_requested = 1;
      } else {
        ssh_message_reply_default(message);
      }
    } else {
      ssh_message_reply_default(message);
    }
    ssh_message_free(message);
  }

  if (!channel || !shell_requested) {
    if (channel) {
      ssh_channel_free(channel);
    }
    ssh_disconnect(session);
    ssh_bind_free(bind);
    ssh_free(session);
    audit_record_disconnect(&g_audit, SSH_PROTOCOL, connection->remote_ip,
                            connection->remote_port, session_id);
    return;
  }

  ssh_channel_write(channel, SSH_MOTD, (uint32_t)strlen(SSH_MOTD));
  ssh_channel_write(channel, SSH_SHELL_PROMPT,
                    (uint32_t)strlen(SSH_SHELL_PROMPT));

  char command[1024];
  size_t command_length = 0;

  while (ssh_channel_is_open(channel) && !ssh_channel_is_eof(channel)) {
    char buffer[256];
    int received = ssh_channel_read(channel, buffer, sizeof(buffer) - 1, 0);
    if (received <= 0) {
      break;
    }
    for (int i = 0; i < received; i++) {
      char c = buffer[i];
      if (c == '\r' || c == '\n') {
        ssh_channel_write(channel, "\r\n", 2);
        command[command_length] = '\0';
        if (command_length > 0) {
          UTILITIES_LOG_WARN("[ssh] command \"%s\" from %s:%d", command,
                             connection->remote_ip, connection->remote_port);
          audit_record_command(&g_audit, SSH_PROTOCOL, connection->remote_ip,
                               connection->remote_port, session_id, command);
          const char *response = fake_command_response(command);
          if (!response) {
            goto ssh_done;
          }
          ssh_channel_write(channel, response, (uint32_t)strlen(response));
        }
        ssh_channel_write(channel, SSH_SHELL_PROMPT,
                          (uint32_t)strlen(SSH_SHELL_PROMPT));
        command_length = 0;
      } else if (c == 127 || c == '\b') {
        if (command_length > 0) {
          command_length--;
          ssh_channel_write(channel, "\b \b", 3);
        }
      } else if (c == 3) {
        ssh_channel_write(channel, "^C\r\n", 4);
        ssh_channel_write(channel, SSH_SHELL_PROMPT,
                          (uint32_t)strlen(SSH_SHELL_PROMPT));
        command_length = 0;
      } else if (command_length < sizeof(command) - 1) {
        command[command_length++] = c;
        ssh_channel_write(channel, &c, 1);
      }
    }
  }

ssh_done:
  ssh_channel_send_eof(channel);
  ssh_channel_close(channel);
  ssh_channel_free(channel);
  ssh_disconnect(session);
  ssh_bind_free(bind);
  ssh_free(session);

  audit_record_disconnect(&g_audit, SSH_PROTOCOL, connection->remote_ip,
                          connection->remote_port, session_id);
  UTILITIES_LOG_INFO("[ssh] session closed for %s:%d", connection->remote_ip,
                     connection->remote_port);
}

#else /* HONEYDEW_WITH_SSH */

int ssh_honeypot_prepare_key(const char *path) {
  (void)path;
  return 0;
}

void run_ssh_service(connection_t *connection) {
  char session_id[AUDIT_MAX_SESSION_ID_LEN];
  audit_generate_session_id(session_id, sizeof(session_id));
  audit_record_connection(&g_audit, SSH_PROTOCOL, connection->remote_ip,
                          connection->remote_port, session_id);

  const char *banner = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n";
  hd_send_all(connection->socket_file_descriptor, banner, strlen(banner));

  char client_banner[256] = "";
  hd_ssize_t received = hd_recv(connection->socket_file_descriptor,
                                client_banner, sizeof(client_banner) - 1);
  if (received > 0) {
    client_banner[received] = '\0';
    char *newline = strchr(client_banner, '\r');
    if (newline) {
      *newline = '\0';
    }
    UTILITIES_LOG_WARN("[ssh] banner-only mode, client=%s from %s:%d",
                       client_banner, connection->remote_ip,
                       connection->remote_port);
    audit_record_event(&g_audit, AUDIT_EVENT_SCAN_PROBE,
                       AUDIT_SEVERITY_MEDIUM, SSH_PROTOCOL,
                       connection->remote_ip, connection->remote_port,
                       session_id, NULL, "ssh client=%s", client_banner);
  }

  audit_record_disconnect(&g_audit, SSH_PROTOCOL, connection->remote_ip,
                          connection->remote_port, session_id);
}

#endif /* HONEYDEW_WITH_SSH */
