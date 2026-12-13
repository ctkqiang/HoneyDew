/* SPDX-License-Identifier: MIT */
#ifndef HONEYDEW_CONFIG_H
#define HONEYDEW_CONFIG_H

#include <stddef.h>
#include <stdio.h>

#define HD_MAX_SERVICES 32
#define HD_MAX_PATH 512
#define HD_MAX_ADDRESS 96

typedef enum {
  HD_LOG_TRACE = 0,
  HD_LOG_DEBUG,
  HD_LOG_INFO,
  HD_LOG_WARN,
  HD_LOG_ERROR
} hd_log_level;

typedef enum {
  HD_SEVERITY_LOW = 0,
  HD_SEVERITY_MEDIUM,
  HD_SEVERITY_HIGH,
  HD_SEVERITY_CRITICAL
} hd_severity;

typedef struct {
  char name[32];
  int enabled;
  int port;
  int transport; /* transport_type */
  char bind_address[HD_MAX_ADDRESS];
  char persona[64];
} hd_service_config_t;

typedef struct {
  char config_path[HD_MAX_PATH];
  char device_name[64];
  char profile[24];

  char bind_address[HD_MAX_ADDRESS];
  int max_connections;
  int max_connections_per_ip;
  int idle_timeout_ms;
  int backlog;

  hd_log_level log_level;
  int log_json;
  int log_console;
  int log_color;
  char log_file[HD_MAX_PATH];

  int audit_enabled;
  char audit_dir[HD_MAX_PATH];
  int audit_capture_credentials;

  char webhook_url[HD_MAX_PATH];
  char webhook_token[256];
  hd_severity webhook_min_severity;

  char syslog_host[HD_MAX_ADDRESS];
  int syslog_port;
  hd_severity syslog_min_severity;

  char canary_http_token[128];
  char canary_http_path[128];
  char canary_dns_zone[128];

  char allowlist[16][64];
  int allowlist_count;

  char ssh_host_key[HD_MAX_PATH];
  char pid_file[HD_MAX_PATH];
  char run_user[64];
  char run_group[64];

  int daemonize;
  int opencanary_mode;

  hd_service_config_t services[HD_MAX_SERVICES];
  int service_count;
} honeydew_config_t;

void config_defaults(honeydew_config_t *config);
void config_apply_profile(honeydew_config_t *config, const char *profile);

/* Load a HoneyDew or OpenCanary JSON document and merge it into config. */
int config_load(honeydew_config_t *config, const char *path,
                const char *forced_profile, char *error, size_t error_len);

int config_validate(const honeydew_config_t *config, char *error,
                    size_t error_len);

hd_service_config_t *config_service(honeydew_config_t *config,
                                    const char *name);
const hd_service_config_t *config_service_const(const honeydew_config_t *config,
                                                const char *name);

/* Resolve the first existing config path, honouring HONEYDEW_CONFIG. */
const char *config_resolve_path(char *buffer, size_t buffer_len);

void config_print(const honeydew_config_t *config, FILE *stream);

/* Process-wide configuration used by protocol handlers. */
void config_ensure_canary_token(honeydew_config_t *config);

void config_set_active(const honeydew_config_t *config);
const honeydew_config_t *config_active(void);

const char *hd_log_level_name(hd_log_level level);
int hd_log_level_parse(const char *text, hd_log_level fallback);
const char *hd_severity_name(hd_severity severity);
hd_severity hd_severity_parse(const char *text, hd_severity fallback);

#endif
