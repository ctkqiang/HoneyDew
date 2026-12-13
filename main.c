/* SPDX-License-Identifier: MIT */
#include "include/alerts.h"
#include "include/audit.h"
#include "include/config.h"
#include "include/connection.h"
#include "include/dispatcher.h"
#include "include/guard.h"
#include "include/logger.h"
#include "include/platform.h"
#include "include/session.h"

#include <signal.h>
#include <stdlib.h>
#include <string.h>

#define HD_MAX_LISTENERS HD_MAX_SERVICES

static volatile sig_atomic_t g_running = 1;
static hd_mutex_t g_connection_lock;
static hd_cond_t g_connection_cond;
static int g_connection_lock_ready = 0;
static int g_active_connections = 0;

typedef struct {
  int count;
  int maximum;
  hd_mutex_t mutex;
  hd_cond_t cond;
} connection_semaphore_t;

typedef struct {
  hd_socket_t socket_fd;
  const service_definition_t *definition;
  hd_service_config_t service;
  session_table_t *sessions;
  connection_semaphore_t *semaphore;
} listener_context_t;

typedef struct {
  hd_socket_t socket_fd;
  session_table_t *sessions;
  connection_semaphore_t *semaphore;
} client_arguments_t;

static void stop_signal(int signal_number) {
  (void)signal_number;
  g_running = 0;
}

static void semaphore_init(connection_semaphore_t *semaphore, int maximum) {
  semaphore->count = 0;
  semaphore->maximum = maximum;
  hd_mutex_init(&semaphore->mutex);
  hd_cond_init(&semaphore->cond);
}

static int semaphore_try_acquire(connection_semaphore_t *semaphore) {
  hd_mutex_lock(&semaphore->mutex);
  if (semaphore->count >= semaphore->maximum) {
    hd_mutex_unlock(&semaphore->mutex);
    return 0;
  }
  semaphore->count++;
  hd_mutex_unlock(&semaphore->mutex);
  return 1;
}

static void semaphore_release(connection_semaphore_t *semaphore) {
  hd_mutex_lock(&semaphore->mutex);
  if (semaphore->count > 0) {
    semaphore->count--;
  }
  hd_cond_signal(&semaphore->cond);
  hd_mutex_unlock(&semaphore->mutex);
}

static void semaphore_destroy(connection_semaphore_t *semaphore) {
  hd_cond_destroy(&semaphore->cond);
  hd_mutex_destroy(&semaphore->mutex);
}

static void active_connection_begin(void) {
  if (!g_connection_lock_ready) {
    return;
  }
  hd_mutex_lock(&g_connection_lock);
  g_active_connections++;
  hd_mutex_unlock(&g_connection_lock);
}

static void active_connection_end(void) {
  if (!g_connection_lock_ready) {
    return;
  }
  hd_mutex_lock(&g_connection_lock);
  if (g_active_connections > 0) {
    g_active_connections--;
  }
  hd_cond_broadcast(&g_connection_cond);
  hd_mutex_unlock(&g_connection_lock);
}

static int wait_for_connections(int timeout_ms) {
  int remaining = 0;
  if (!g_connection_lock_ready) {
    return 0;
  }
  hd_mutex_lock(&g_connection_lock);
  while (g_active_connections > 0 && timeout_ms > 0) {
    hd_cond_wait(&g_connection_cond, &g_connection_lock, 100);
    timeout_ms -= 100;
  }
  remaining = g_active_connections;
  hd_mutex_unlock(&g_connection_lock);
  return remaining;
}

static void *client_thread(void *argument) {
  client_arguments_t *client = (client_arguments_t *)argument;
  connection_t *connection = session_table_get(client->sessions,
                                               client->socket_fd);
  char remote_ip[INET6_ADDRSTRLEN] = "";
  if (connection) {
    snprintf(remote_ip, sizeof(remote_ip), "%s", connection->remote_ip);
    const service_definition_t *definition =
        service_definition_find(connection->service_name);
    if (definition) {
      definition->handler(connection);
    }
  }

  int handler_owns_socket =
      connection != NULL && connection->socket_owned_by_handler;
  if (!handler_owns_socket) {
    hd_socket_close(client->socket_fd);
  }
  session_table_remove(client->sessions, client->socket_fd);
  active_connection_end();
  semaphore_release(client->semaphore);
  guard_release(remote_ip);
  free(client);
  return NULL;
}

static int connection_allowed(const char *ip) {
  if (guard_is_ignored(ip)) {
    return 0;
  }
  return 1;
}

static void handle_tcp_accept(listener_context_t *listener) {
  struct sockaddr_storage peer;
  socklen_t peer_length = sizeof(peer);
  hd_socket_t client_fd = hd_accept(listener->socket_fd, &peer, &peer_length);
  if (!hd_socket_valid(client_fd)) {
    return;
  }

  char ip[INET6_ADDRSTRLEN] = "";
  hd_peer_ip(&peer, ip, sizeof(ip));
  if (!connection_allowed(ip)) {
    hd_socket_close(client_fd);
    return;
  }

  const honeydew_config_t *config = config_active();
  int limit = config ? config->max_connections_per_ip : 32;
  if (!guard_acquire(ip, limit)) {
    UTILITIES_LOG_DEBUG("per-source limit reached for %s", ip);
    hd_socket_close(client_fd);
    return;
  }

  if (!semaphore_try_acquire(listener->semaphore)) {
    UTILITIES_LOG_WARN("connection limit reached, dropping %s", ip);
    guard_release(ip);
    hd_socket_close(client_fd);
    return;
  }

  if (config && config->idle_timeout_ms > 0) {
    hd_set_timeouts(client_fd, config->idle_timeout_ms, config->idle_timeout_ms);
  }
  hd_set_nodelay(client_fd);

  connection_t *connection = connection_create(
      client_fd, ip, (uint16_t)hd_peer_port(&peer), listener->service.port,
      listener->definition->protocol, listener->service.name,
      listener->service.persona, 0);
  if (!connection) {
    semaphore_release(listener->semaphore);
    guard_release(ip);
    hd_socket_close(client_fd);
    return;
  }

  connection->peer = peer;
  connection->peer_len = peer_length;
  session_table_add(listener->sessions, connection);
  active_connection_begin();

  client_arguments_t *arguments = calloc(1, sizeof(*arguments));
  if (!arguments) {
    session_table_remove(listener->sessions, client_fd);
    semaphore_release(listener->semaphore);
    guard_release(ip);
    hd_socket_close(client_fd);
    active_connection_end();
    return;
  }
  arguments->socket_fd = client_fd;
  arguments->sessions = listener->sessions;
  arguments->semaphore = listener->semaphore;

  hd_thread_t thread;
  if (hd_thread_create(&thread, client_thread, arguments) != 0) {
    UTILITIES_LOG_ERROR("cannot create connection thread");
    free(arguments);
    session_table_remove(listener->sessions, client_fd);
    semaphore_release(listener->semaphore);
    guard_release(ip);
    hd_socket_close(client_fd);
    active_connection_end();
    return;
  }
  hd_thread_detach(thread);
}

static void handle_udp_datagram(listener_context_t *listener) {
  unsigned char datagram[65536];
  struct sockaddr_storage peer;
  socklen_t peer_length = sizeof(peer);

  hd_ssize_t received =
      recvfrom(listener->socket_fd, (char *)datagram, sizeof(datagram), 0,
               (struct sockaddr *)&peer, &peer_length);
  if (received <= 0) {
    return;
  }

  char ip[INET6_ADDRSTRLEN] = "";
  hd_peer_ip(&peer, ip, sizeof(ip));
  if (!connection_allowed(ip)) {
    return;
  }

  const honeydew_config_t *config = config_active();
  int limit = config ? config->max_connections_per_ip : 32;
  if (!guard_acquire(ip, limit)) {
    return;
  }

  connection_t *connection = connection_create(
      listener->socket_fd, ip, (uint16_t)hd_peer_port(&peer),
      listener->service.port, listener->definition->protocol,
      listener->service.name, listener->service.persona, 1);
  if (!connection) {
    guard_release(ip);
    return;
  }

  connection->peer = peer;
  connection->peer_len = peer_length;
  connection_append_data(connection, datagram, (size_t)received);
  listener->definition->handler(connection);
  connection_destroy(connection);
  guard_release(ip);
}

static void *listener_thread(void *argument) {
  listener_context_t *listener = (listener_context_t *)argument;
  int is_udp = listener->definition->transport == TRANSPORT_UDP;

  while (g_running) {
    fd_set read_set;
    struct timeval timeout;
    FD_ZERO(&read_set);
    FD_SET(listener->socket_fd, &read_set);
    timeout.tv_sec = 1;
    timeout.tv_usec = 0;
    int selected = select((int)listener->socket_fd + 1, &read_set, NULL, NULL,
                          &timeout);
    if (selected <= 0) {
      continue;
    }
    if (is_udp) {
      handle_udp_datagram(listener);
    } else {
      handle_tcp_accept(listener);
    }
  }

  hd_socket_close(listener->socket_fd);
  return NULL;
}

static void print_usage(FILE *stream) {
  fprintf(stream,
          "HoneyDew %s - multi-protocol honeypot\n\n"
          "Usage: honeydew [options]\n\n"
          "  -c, --config <path>       configuration file (JSON)\n"
          "  -p, --profile <name>      dev (default), production, opencanary\n"
          "  -d, --daemon              detach and run in the background\n"
          "  -f, --foreground          stay in the foreground (default)\n"
          "      --check-config        validate configuration and exit\n"
          "      --print-config        print the effective configuration\n"
          "      --list-services       list configured listeners\n"
          "      --log-level <level>   trace, debug, info, warn, error\n"
          "      --log-json            write structured JSON logs to stdout\n"
          "      --no-color            disable ANSI colour output\n"
          "      --pid-file <path>     write the process id to a file\n"
          "  -v, --version             print version and build features\n"
          "  -h, --help                show this help\n\n"
          "Configuration search order: $HONEYDEW_CONFIG, platform paths,\n"
          "then ./honeydew.json. Without a file the dev profile is used.\n",
          UTILITIES_VERSION);
}

static void print_version(void) {
  printf("HoneyDew %s\n", UTILITIES_VERSION);
  printf("platform: ");
#if defined(_WIN32)
  printf("windows");
#elif defined(__APPLE__)
  printf("macos");
#elif defined(__ANDROID__) || defined(__TERMUX__)
  printf("termux");
#elif defined(__linux__)
  printf("linux");
#else
  printf("posix");
#endif
#if defined(HONEYDEW_WITH_SSH)
  printf(" ssh=libssh");
#else
  printf(" ssh=banner-only");
#endif
  printf("\n");
}

static void list_services(const honeydew_config_t *config) {
  printf("%-14s %-5s %-6s %-12s %s\n", "SERVICE", "PORT", "PROTO", "PERSONA",
         "STATUS");
  for (int i = 0; i < config->service_count; i++) {
    const hd_service_config_t *service = &config->services[i];
    printf("%-14s %-5d %-6s %-12s %s\n", service->name, service->port,
           service->transport == TRANSPORT_UDP ? "udp" : "tcp",
           service->persona, service->enabled ? "enabled" : "disabled");
  }
}

int main(int argc, char **argv) {
  honeydew_config_t config;
  const char *config_path_argument = NULL;
  const char *forced_profile = NULL;
  const char *pid_file_override = NULL;
  int log_json_override = -1;
  int no_color = 0;
  int force_daemon = -1;
  const char *log_level_override = NULL;
  int command_check = 0;
  int command_print = 0;
  int command_list = 0;

  config_defaults(&config);

  for (int i = 1; i < argc; i++) {
    const char *argument = argv[i];
    if (strcmp(argument, "-h") == 0 || strcmp(argument, "--help") == 0) {
      print_usage(stdout);
      return 0;
    }
    if (strcmp(argument, "-v") == 0 || strcmp(argument, "--version") == 0) {
      print_version();
      return 0;
    }
    if (strcmp(argument, "-c") == 0 || strcmp(argument, "--config") == 0) {
      if (++i >= argc) {
        fprintf(stderr, "error: --config requires a path\n");
        return 2;
      }
      config_path_argument = argv[i];
      continue;
    }
    if (strcmp(argument, "-p") == 0 || strcmp(argument, "--profile") == 0) {
      if (++i >= argc) {
        fprintf(stderr, "error: --profile requires a name\n");
        return 2;
      }
      forced_profile = argv[i];
      continue;
    }
    if (strcmp(argument, "-d") == 0 || strcmp(argument, "--daemon") == 0) {
      force_daemon = 1;
      continue;
    }
    if (strcmp(argument, "-f") == 0 || strcmp(argument, "--foreground") == 0) {
      force_daemon = 0;
      continue;
    }
    if (strcmp(argument, "--check-config") == 0) {
      command_check = 1;
      continue;
    }
    if (strcmp(argument, "--print-config") == 0) {
      command_print = 1;
      continue;
    }
    if (strcmp(argument, "--list-services") == 0) {
      command_list = 1;
      continue;
    }
    if (strcmp(argument, "--log-level") == 0) {
      if (++i >= argc) {
        fprintf(stderr, "error: --log-level requires a value\n");
        return 2;
      }
      log_level_override = argv[i];
      continue;
    }
    if (strcmp(argument, "--log-json") == 0) {
      log_json_override = 1;
      continue;
    }
    if (strcmp(argument, "--no-color") == 0) {
      no_color = 1;
      continue;
    }
    if (strcmp(argument, "--pid-file") == 0) {
      if (++i >= argc) {
        fprintf(stderr, "error: --pid-file requires a path\n");
        return 2;
      }
      pid_file_override = argv[i];
      continue;
    }
    fprintf(stderr, "error: unknown option %s\n", argument);
    print_usage(stderr);
    return 2;
  }

  char resolved_path[HD_MAX_PATH] = "";
  if (config_path_argument) {
    snprintf(resolved_path, sizeof(resolved_path), "%s", config_path_argument);
    if (!hd_path_exists(resolved_path)) {
      fprintf(stderr, "error: configuration file not found: %s\n",
              resolved_path);
      return 2;
    }
  } else {
    config_resolve_path(resolved_path, sizeof(resolved_path));
  }

  char error[512] = "";
  if (resolved_path[0]) {
    if (config_load(&config, resolved_path, forced_profile, error,
                    sizeof(error)) != 0) {
      fprintf(stderr, "error: %s\n", error);
      return 2;
    }
  } else if (forced_profile) {
    config_apply_profile(&config, forced_profile);
  }

  if (log_level_override) {
    config.log_level = (hd_log_level)hd_log_level_parse(log_level_override,
                                                        config.log_level);
  }
  if (log_json_override >= 0) {
    config.log_json = log_json_override;
  }
  if (no_color) {
    config.log_color = 0;
  }
  if (pid_file_override) {
    snprintf(config.pid_file, sizeof(config.pid_file), "%s", pid_file_override);
  }
  if (force_daemon >= 0) {
    config.daemonize = force_daemon;
  }

  if (config_validate(&config, error, sizeof(error)) != 0) {
    fprintf(stderr, "error: %s\n", error);
    return 2;
  }

  if (command_check) {
    if (config_validate(&config, error, sizeof(error)) == 0) {
      int enabled = 0;
      for (int i = 0; i < config.service_count; i++) {
        if (config.services[i].enabled) {
          enabled++;
        }
      }
      printf("configuration ok: %d listener(s) enabled\n", enabled);
      return 0;
    }
    fprintf(stderr, "configuration error: %s\n", error);
    return 2;
  }

  if (command_print) {
    config_print(&config, stdout);
    return 0;
  }

  if (command_list) {
    list_services(&config);
    return 0;
  }

  config_ensure_canary_token(&config);

  if (config.daemonize) {
#if defined(_WIN32)
    fprintf(stderr,
            "warning: --daemon is not supported on Windows; use "
            "deploy/windows/install.ps1 to register a scheduled task\n");
    config.daemonize = 0;
#else
    if (hd_daemonize() != 0) {
      fprintf(stderr, "error: failed to daemonize\n");
      return 1;
    }
    config.log_console = 0;
#endif
  }

  if (config.log_color < 0) {
    config.log_color = hd_is_tty(stderr) && !config.log_json;
  }
  hd_enable_ansi_console();

  if (logger_init(config.log_level, config.log_json, config.log_console,
                  config.log_color, config.log_file[0] ? config.log_file : NULL,
                  config.device_name) != 0) {
    fprintf(stderr, "error: cannot initialise logging\n");
    return 1;
  }

  config_set_active(&config);
  UTILITIES_LOG_INFO("starting %s %s on %s", UTILITIES_APP_NAME,
                     UTILITIES_VERSION,
                     config.config_path[0] ? config.config_path : "built-in dev");

  if (hd_socket_init() != 0) {
    UTILITIES_LOG_ERROR("socket subsystem initialisation failed");
    return 1;
  }

  if (config.audit_enabled && hd_mkdir_p(config.audit_dir) != 0) {
    UTILITIES_LOG_ERROR("cannot create audit directory: %s", config.audit_dir);
    return 1;
  }

  if (hd_install_signal_handlers(stop_signal) != 0) {
    UTILITIES_LOG_ERROR("cannot install signal handlers");
    return 1;
  }

  if (hd_mutex_init(&g_connection_lock) != 0) {
    UTILITIES_LOG_ERROR("cannot initialise connection accounting");
    return 1;
  }
  if (hd_cond_init(&g_connection_cond) != 0) {
    hd_mutex_destroy(&g_connection_lock);
    UTILITIES_LOG_ERROR("cannot initialise connection accounting");
    return 1;
  }
  g_connection_lock_ready = 1;

  if (guard_init(&config) != 0) {
    UTILITIES_LOG_ERROR("cannot initialise source guard");
    return 1;
  }
  if (alerts_init(&config) != 0) {
    UTILITIES_LOG_ERROR("cannot initialise alerting");
    return 1;
  }
  if (audit_init(&g_audit, config.audit_dir, config.audit_enabled,
                 config.audit_capture_credentials, config.device_name) != 0) {
    UTILITIES_LOG_ERROR("cannot initialise audit trail");
    return 1;
  }

  if (config.pid_file[0]) {
    if (hd_write_pid_file(config.pid_file) != 0) {
      UTILITIES_LOG_WARN("cannot write pid file: %s", config.pid_file);
    }
  }

  listener_context_t *listeners =
      calloc(HD_MAX_LISTENERS, sizeof(listener_context_t));
  hd_thread_t *threads = calloc(HD_MAX_LISTENERS, sizeof(hd_thread_t));
  int *thread_started = calloc(HD_MAX_LISTENERS, sizeof(int));
  if (!listeners || !threads || !thread_started) {
    UTILITIES_LOG_ERROR("out of memory");
    return 1;
  }

  connection_semaphore_t semaphore;
  semaphore_init(&semaphore, config.max_connections);

  int listener_count = 0;
  int bind_failures = 0;
  for (int i = 0; i < config.service_count && listener_count < HD_MAX_LISTENERS;
       i++) {
    hd_service_config_t *service = &config.services[i];
    if (!service->enabled) {
      continue;
    }
    const service_definition_t *definition =
        service_definition_find(service->name);
    if (!definition) {
      UTILITIES_LOG_WARN("unknown service %s ignored", service->name);
      continue;
    }

    const char *bind_address =
        service->bind_address[0] ? service->bind_address : config.bind_address;
    hd_socket_t socket_fd =
        definition->transport == TRANSPORT_UDP
            ? hd_udp_bind(bind_address, service->port)
            : hd_tcp_listen(bind_address, service->port, config.backlog);
    if (!hd_socket_valid(socket_fd)) {
      UTILITIES_LOG_ERROR("cannot bind %s on %s:%d (%s)", service->name,
                          bind_address, service->port, hd_socket_error());
      bind_failures++;
      continue;
    }

    listener_context_t *listener = &listeners[listener_count];
    listener->socket_fd = socket_fd;
    listener->definition = definition;
    listener->service = *service;
    listener->sessions = session_table_create();
    if (!listener->sessions) {
      UTILITIES_LOG_ERROR("cannot allocate session table for %s",
                          service->name);
      hd_socket_close(socket_fd);
      bind_failures++;
      continue;
    }
    listener->semaphore = &semaphore;
    listener_count++;

    UTILITIES_LOG_INFO("listening on %s:%d/%s (%s, persona %s)", bind_address,
                       service->port,
                       definition->transport == TRANSPORT_UDP ? "udp" : "tcp",
                       service->name, service->persona);
  }

  if (listener_count == 0) {
    UTILITIES_LOG_ERROR("no listener could be bound");
    audit_shutdown(&g_audit);
    alerts_shutdown();
    guard_shutdown();
    return 1;
  }
  if (bind_failures > 0) {
    UTILITIES_LOG_WARN("%d listener(s) could not bind; continuation may expose "
                       "an incomplete service set",
                       bind_failures);
  }

  if (config.run_user[0] || config.run_group[0]) {
    if (hd_drop_privileges(config.run_user[0] ? config.run_user : NULL,
                           config.run_group[0] ? config.run_group : NULL) != 0) {
      UTILITIES_LOG_ERROR("privilege drop failed; refusing to continue");
      return 1;
    }
    UTILITIES_LOG_INFO("dropped privileges to user=%s group=%s",
                       config.run_user[0] ? config.run_user : "-",
                       config.run_group[0] ? config.run_group : "-");
  }

  int ssh_enabled = 0;
  for (int i = 0; i < config.service_count; i++) {
    if (config.services[i].enabled &&
        hd_strcasecmp(config.services[i].name, "ssh") == 0) {
      ssh_enabled = 1;
      break;
    }
  }
  if (ssh_enabled) {
    if (ssh_honeypot_prepare_key(config.ssh_host_key) != 0) {
      UTILITIES_LOG_ERROR("SSH host key preparation failed; ssh listener will "
                          "only capture banners");
    }
  }

  for (int i = 0; i < listener_count; i++) {
    if (hd_thread_create(&threads[i], listener_thread, &listeners[i]) != 0) {
      UTILITIES_LOG_ERROR("cannot start listener thread for %s",
                          listeners[i].service.name);
      hd_socket_close(listeners[i].socket_fd);
      session_table_destroy(listeners[i].sessions);
      listeners[i].sessions = NULL;
      listeners[i].socket_fd = HD_INVALID_SOCKET;
    } else {
      thread_started[i] = 1;
    }
  }

  while (g_running) {
    hd_sleep_ms(200);
  }

  UTILITIES_LOG_INFO("shutdown requested, closing listeners");
  for (int i = 0; i < listener_count; i++) {
    session_table_shutdown_all(listeners[i].sessions);
  }
  int remaining_connections = wait_for_connections(10000);

  for (int i = 0; i < listener_count; i++) {
    if (thread_started[i]) {
      hd_thread_join(threads[i]);
    }
    if (remaining_connections == 0 && listeners[i].sessions) {
      session_table_destroy(listeners[i].sessions);
    }
  }
  if (remaining_connections > 0) {
    UTILITIES_LOG_WARN("%d connection handler(s) still active at shutdown; "
                       "skipping session cleanup",
                       remaining_connections);
  }

  if (remaining_connections == 0) {
    semaphore_destroy(&semaphore);
  }
  free(listeners);
  free(threads);
  free(thread_started);

  audit_shutdown(&g_audit);
  alerts_shutdown();
  guard_shutdown();

  g_connection_lock_ready = 0;
  hd_cond_destroy(&g_connection_cond);
  hd_mutex_destroy(&g_connection_lock);

  if (config.pid_file[0]) {
    hd_remove_pid_file(config.pid_file);
  }

  UTILITIES_LOG_INFO("%s %s stopped", UTILITIES_APP_NAME, UTILITIES_VERSION);
  logger_shutdown();
  hd_socket_cleanup();
  return 0;
}
