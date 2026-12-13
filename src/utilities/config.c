/* SPDX-License-Identifier: MIT */
#include "../include/config.h"
#include "../include/dispatcher.h"
#include "../include/json.h"
#include "../include/platform.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define HD_DEVELOPMENT_PROFILE "dev"
#define HD_PRODUCTION_PROFILE "production"
#define HD_OPENCANARY_PROFILE "opencanary"

static void copy_string(char *destination, size_t capacity, const char *source) {
  if (!destination || capacity == 0) {
    return;
  }
  if (!source) {
    destination[0] = '\0';
    return;
  }
  snprintf(destination, capacity, "%s", source);
}

const char *hd_log_level_name(hd_log_level level) {
  switch (level) {
  case HD_LOG_TRACE:
    return "trace";
  case HD_LOG_DEBUG:
    return "debug";
  case HD_LOG_INFO:
    return "info";
  case HD_LOG_WARN:
    return "warn";
  case HD_LOG_ERROR:
    return "error";
  default:
    return "info";
  }
}

int hd_log_level_parse(const char *text, hd_log_level fallback) {
  if (!text) {
    return fallback;
  }
  if (hd_strcasecmp(text, "trace") == 0 || hd_strcasecmp(text, "verbose") == 0) {
    return HD_LOG_TRACE;
  }
  if (hd_strcasecmp(text, "debug") == 0) {
    return HD_LOG_DEBUG;
  }
  if (hd_strcasecmp(text, "info") == 0) {
    return HD_LOG_INFO;
  }
  if (hd_strcasecmp(text, "warn") == 0 || hd_strcasecmp(text, "warning") == 0) {
    return HD_LOG_WARN;
  }
  if (hd_strcasecmp(text, "error") == 0) {
    return HD_LOG_ERROR;
  }
  return fallback;
}

const char *hd_severity_name(hd_severity severity) {
  switch (severity) {
  case HD_SEVERITY_LOW:
    return "low";
  case HD_SEVERITY_MEDIUM:
    return "medium";
  case HD_SEVERITY_HIGH:
    return "high";
  case HD_SEVERITY_CRITICAL:
    return "critical";
  default:
    return "low";
  }
}

hd_severity hd_severity_parse(const char *text, hd_severity fallback) {
  if (!text) {
    return fallback;
  }
  if (hd_strcasecmp(text, "low") == 0) {
    return HD_SEVERITY_LOW;
  }
  if (hd_strcasecmp(text, "medium") == 0 || hd_strcasecmp(text, "info") == 0) {
    return HD_SEVERITY_MEDIUM;
  }
  if (hd_strcasecmp(text, "high") == 0) {
    return HD_SEVERITY_HIGH;
  }
  if (hd_strcasecmp(text, "critical") == 0) {
    return HD_SEVERITY_CRITICAL;
  }
  return fallback;
}

static hd_service_config_t *ensure_service(honeydew_config_t *config,
                                           const service_definition_t *definition) {
  hd_service_config_t *existing = config_service(config, definition->name);
  if (existing) {
    return existing;
  }
  if (config->service_count >= HD_MAX_SERVICES) {
    return NULL;
  }
  hd_service_config_t *service = &config->services[config->service_count++];
  memset(service, 0, sizeof(*service));
  copy_string(service->name, sizeof(service->name), definition->name);
  service->port = definition->default_port;
  service->transport = definition->transport;
  copy_string(service->persona, sizeof(service->persona),
              definition->default_persona);
  return service;
}

void config_apply_profile(honeydew_config_t *config, const char *profile) {
  int development = 1;
  int opencanary = 0;

  if (!profile || profile[0] == '\0') {
    profile = HD_DEVELOPMENT_PROFILE;
  }
  if (hd_strcasecmp(profile, HD_PRODUCTION_PROFILE) == 0 ||
      hd_strcasecmp(profile, "prod") == 0) {
    development = 0;
    copy_string(config->profile, sizeof(config->profile),
                HD_PRODUCTION_PROFILE);
  } else if (hd_strcasecmp(profile, HD_OPENCANARY_PROFILE) == 0) {
    development = 0;
    opencanary = 1;
    copy_string(config->profile, sizeof(config->profile), HD_OPENCANARY_PROFILE);
  } else {
    copy_string(config->profile, sizeof(config->profile), HD_DEVELOPMENT_PROFILE);
  }

  config->service_count = 0;
  for (size_t i = 0; i < hd_service_definition_count; i++) {
    const service_definition_t *definition = &hd_service_definitions[i];
    hd_service_config_t *service = ensure_service(config, definition);
    if (!service) {
      break;
    }
    service->enabled = opencanary ? 0 : 1;
    service->port = development ? definition->default_port
                                : definition->production_port;
    service->transport = definition->transport;
    copy_string(service->bind_address, sizeof(service->bind_address), "");
    copy_string(service->persona, sizeof(service->persona),
                definition->default_persona);
  }
}

void config_defaults(honeydew_config_t *config) {
  memset(config, 0, sizeof(*config));
  copy_string(config->device_name, sizeof(config->device_name), "honeydew");
  copy_string(config->bind_address, sizeof(config->bind_address), "0.0.0.0");
  config->max_connections = 512;
  config->max_connections_per_ip = 32;
  config->idle_timeout_ms = 60000;
  config->backlog = 128;

  config->log_level = HD_LOG_INFO;
  config->log_json = 0;
  config->log_console = 1;
  config->log_color = -1; /* auto */

  config->audit_enabled = 1;
  copy_string(config->audit_dir, sizeof(config->audit_dir), "logs/audit");
  config->audit_capture_credentials = 1;

  copy_string(config->webhook_url, sizeof(config->webhook_url), "");
  config->webhook_min_severity = HD_SEVERITY_HIGH;
  copy_string(config->syslog_host, sizeof(config->syslog_host), "");
  config->syslog_port = 514;
  config->syslog_min_severity = HD_SEVERITY_HIGH;

  copy_string(config->ssh_host_key, sizeof(config->ssh_host_key),
              "keys/ssh_host_rsa_key");
  copy_string(config->canary_http_path, sizeof(config->canary_http_path),
              "/canary");
  copy_string(config->canary_dns_zone, sizeof(config->canary_dns_zone), "");

  config->daemonize = 0;
  config->opencanary_mode = 0;

  config_apply_profile(config, HD_DEVELOPMENT_PROFILE);
}

hd_service_config_t *config_service(honeydew_config_t *config,
                                    const char *name) {  if (!config || !name) {
    return NULL;
  }
  for (int i = 0; i < config->service_count; i++) {
    if (hd_strcasecmp(config->services[i].name, name) == 0) {
      return &config->services[i];
    }
  }
  return NULL;
}

const hd_service_config_t *config_service_const(const honeydew_config_t *config,
                                                const char *name) {
  if (!config || !name) {
    return NULL;
  }
  for (int i = 0; i < config->service_count; i++) {
    if (hd_strcasecmp(config->services[i].name, name) == 0) {
      return &config->services[i];
    }
  }
  return NULL;
}

static void apply_service_document(honeydew_config_t *config,
                                   const json_value *document) {
  for (int i = 0; i < config->service_count; i++) {
    hd_service_config_t *service = &config->services[i];
    const json_value *entry = json_object_get(document, service->name);
    if (!entry || entry->type != JSON_OBJECT) {
      continue;
    }
    service->enabled =
        json_object_boolean(entry, "enabled", service->enabled);
    service->port = json_object_integer(entry, "port", service->port);
    const char *bind_address = json_object_string(entry, "bind", NULL);
    if (bind_address) {
      copy_string(service->bind_address, sizeof(service->bind_address),
                  bind_address);
    }
    const char *persona = json_object_string(entry, "persona", NULL);
    if (!persona) {
      persona = json_object_string(entry, "skin", NULL);
    }
    if (!persona) {
      persona = json_object_string(entry, "version", NULL);
    }
    if (persona) {
      copy_string(service->persona, sizeof(service->persona), persona);
    }
  }
}

static int is_known_service_key(const char *key) {
  return service_definition_find(key) != NULL;
}

static void apply_common_sections(honeydew_config_t *config,
                                  const json_value *root) {
  const json_value *device = json_object_get(root, "device");
  if (device && device->type == JSON_OBJECT) {
    const char *name = json_object_string(device, "name", NULL);
    if (name) {
      copy_string(config->device_name, sizeof(config->device_name), name);
    }
  }
  const char *device_name = json_object_string(root, "device_name", NULL);
  if (device_name) {
    copy_string(config->device_name, sizeof(config->device_name), device_name);
  }

  const char *bind_address = json_object_string(root, "bind", NULL);
  if (!bind_address) {
    bind_address = json_object_string(root, "bind_address", NULL);
  }
  if (bind_address) {
    copy_string(config->bind_address, sizeof(config->bind_address),
                bind_address);
  }

  config->max_connections =
      json_object_integer(root, "max_connections", config->max_connections);
  config->max_connections_per_ip = json_object_integer(
      root, "max_connections_per_ip", config->max_connections_per_ip);
  int timeout_seconds =
      json_object_integer(root, "idle_timeout", config->idle_timeout_ms / 1000);
  if (timeout_seconds > 0) {
    config->idle_timeout_ms = timeout_seconds * 1000;
  }
  config->backlog = json_object_integer(root, "backlog", config->backlog);

  const json_value *log = json_object_get(root, "log");
  if (log && log->type == JSON_OBJECT) {
    config->log_level =
        hd_log_level_parse(json_object_string(log, "level", NULL),
                           config->log_level);
    config->log_json = json_object_boolean(log, "json", config->log_json);
    config->log_console =
        json_object_boolean(log, "console", config->log_console);
    const json_value *color = json_object_get(log, "color");
    if (color) {
      if (color->type == JSON_BOOL) {
        config->log_color = color->value.boolean ? 1 : 0;
      } else if (color->type == JSON_STRING) {
        config->log_color = hd_strcasecmp(json_string(color, "auto"), "auto") == 0
                                ? -1
                                : hd_strcasecmp(json_string(color, "off"), "on") !=
                                          0;
      }
    }
    const char *file = json_object_string(log, "file", NULL);
    if (file) {
      copy_string(config->log_file, sizeof(config->log_file), file);
    }
  }

  const char *log_level = json_object_string(root, "log_level", NULL);
  if (log_level) {
    config->log_level = hd_log_level_parse(log_level, config->log_level);
  }

  const json_value *audit = json_object_get(root, "audit");
  if (audit && audit->type == JSON_OBJECT) {
    config->audit_enabled =
        json_object_boolean(audit, "enabled", config->audit_enabled);
    const char *dir = json_object_string(audit, "dir", NULL);
    if (dir) {
      copy_string(config->audit_dir, sizeof(config->audit_dir), dir);
    }
    config->audit_capture_credentials = json_object_boolean(
        audit, "capture_credentials", config->audit_capture_credentials);
  }

  const json_value *alerts = json_object_get(root, "alerts");
  if (alerts && alerts->type == JSON_OBJECT) {
    const json_value *webhook = json_object_get(alerts, "webhook");
    if (webhook && webhook->type == JSON_OBJECT) {
      const char *url = json_object_string(webhook, "url", NULL);
      if (url) {
        copy_string(config->webhook_url, sizeof(config->webhook_url), url);
      }
      const char *token = json_object_string(webhook, "token", NULL);
      if (token) {
        copy_string(config->webhook_token, sizeof(config->webhook_token), token);
      }
      config->webhook_min_severity = hd_severity_parse(
          json_object_string(webhook, "min_severity", NULL),
          config->webhook_min_severity);
    }
    const json_value *syslog = json_object_get(alerts, "syslog");
    if (syslog && syslog->type == JSON_OBJECT) {
      const char *host = json_object_string(syslog, "host", NULL);
      if (host) {
        copy_string(config->syslog_host, sizeof(config->syslog_host), host);
      }
      config->syslog_port =
          json_object_integer(syslog, "port", config->syslog_port);
      config->syslog_min_severity = hd_severity_parse(
          json_object_string(syslog, "min_severity", NULL),
          config->syslog_min_severity);
    }
  }

  const json_value *canary = json_object_get(root, "canary");
  if (canary && canary->type == JSON_OBJECT) {
    const char *token = json_object_string(canary, "http_token", NULL);
    if (token) {
      copy_string(config->canary_http_token,
                  sizeof(config->canary_http_token), token);
    }
    const char *path = json_object_string(canary, "http_path", NULL);
    if (path) {
      copy_string(config->canary_http_path, sizeof(config->canary_http_path),
                  path);
    }
    const char *zone = json_object_string(canary, "dns_zone", NULL);
    if (zone) {
      copy_string(config->canary_dns_zone, sizeof(config->canary_dns_zone),
                  zone);
    }
  }

  const char *ssh_host_key = json_object_string(root, "ssh_host_key", NULL);
  if (ssh_host_key) {
    copy_string(config->ssh_host_key, sizeof(config->ssh_host_key),
                ssh_host_key);
  }
  const char *pid_file = json_object_string(root, "pid_file", NULL);
  if (pid_file) {
    copy_string(config->pid_file, sizeof(config->pid_file), pid_file);
  }
  const char *user = json_object_string(root, "user", NULL);
  if (user) {
    copy_string(config->run_user, sizeof(config->run_user), user);
  }
  const char *group = json_object_string(root, "group", NULL);
  if (group) {
    copy_string(config->run_group, sizeof(config->run_group), group);
  }

  const json_value *allowlist = json_object_get(root, "allowlist");
  if (!allowlist) {
    allowlist = json_object_get(root, "ignore");
  }
  if (allowlist && allowlist->type == JSON_ARRAY) {
    config->allowlist_count = 0;
    for (size_t i = 0; i < json_array_length(allowlist) &&
                       config->allowlist_count < 16;
         i++) {
      const char *entry = json_string(json_array_get(allowlist, i), NULL);
      if (entry && entry[0]) {
        copy_string(config->allowlist[config->allowlist_count], 64, entry);
        config->allowlist_count++;
      }
    }
  }
}

static void warn_unsupported_opencanary(const json_value *root) {
  static const char *unsupported[] = {"https",  "rdp",   "mongodb",
                                      "git",    "tcpbanner", "portscan",
                                      "llm",    NULL};
  if (!root || root->type != JSON_OBJECT) {
    return;
  }
  for (int i = 0; unsupported[i]; i++) {
    const json_value *entry = json_object_get(root, unsupported[i]);
    if (entry && entry->type == JSON_OBJECT &&
        json_object_boolean(entry, "enabled", 0)) {
      fprintf(stderr,
              "warning: OpenCanary service '%s' has no HoneyDew listener and "
              "was ignored\n",
              unsupported[i]);
    }
  }
}

int config_load(honeydew_config_t *config, const char *path,
                const char *forced_profile, char *error, size_t error_len) {
  char parse_error[256] = {0};
  json_value *root;

  if (!path) {
    return 0;
  }
  if (!hd_path_exists(path)) {
    if (error) {
      snprintf(error, error_len, "configuration file not found: %s", path);
    }
    return -1;
  }

  root = json_parse_file(path, parse_error, sizeof(parse_error));
  if (!root) {
    if (error) {
      snprintf(error, error_len, "%s: %s", path, parse_error);
    }
    return -1;
  }
  if (root->type != JSON_OBJECT) {
    if (error) {
      snprintf(error, error_len, "%s: root element must be an object", path);
    }
    json_free(root);
    return -1;
  }

  copy_string(config->config_path, sizeof(config->config_path), path);

  const json_value *profile = json_object_get(root, "profile");
  if (forced_profile && forced_profile[0]) {
    config_apply_profile(config, forced_profile);
  } else if (profile && profile->type == JSON_STRING) {
    config_apply_profile(config, profile->value.string);
  }

  const json_value *services = json_object_get(root, "services");
  int opencanary = 0;
  if (services && services->type == JSON_OBJECT) {
    apply_common_sections(config, root);
    for (size_t i = 0; i < services->value.object.length; i++) {
      const char *name = services->value.object.keys[i];
      const json_value *entry = services->value.object.values[i];
      if (!is_known_service_key(name)) {
        fprintf(stderr, "warning: unknown service '%s' ignored\n", name);
        continue;
      }
      const service_definition_t *definition = service_definition_find(name);
      hd_service_config_t *service = ensure_service(config, definition);
      if (!service || entry->type != JSON_OBJECT) {
        continue;
      }
      service->enabled = json_object_boolean(entry, "enabled", 1);
      service->port = json_object_integer(entry, "port", service->port);
      const char *bind_address = json_object_string(entry, "bind", NULL);
      if (bind_address) {
        copy_string(service->bind_address, sizeof(service->bind_address),
                    bind_address);
      }
      const char *persona = json_object_string(entry, "persona", NULL);
      if (!persona) {
        persona = json_object_string(entry, "skin", NULL);
      }
      if (persona) {
        copy_string(service->persona, sizeof(service->persona), persona);
      }
    }
  } else {
    /* Detect the OpenCanary flat layout: device + service objects at root. */
    int service_keys = 0;
    for (size_t i = 0; i < root->value.object.length; i++) {
      if (is_known_service_key(root->value.object.keys[i]) &&
          root->value.object.values[i]->type == JSON_OBJECT) {
        service_keys++;
      }
    }
    if (json_object_get(root, "device") != NULL && service_keys > 0) {
      opencanary = 1;
      config->opencanary_mode = 1;
      config_apply_profile(config, HD_OPENCANARY_PROFILE);
      warn_unsupported_opencanary(root);
    }
    apply_common_sections(config, root);
    apply_service_document(config, root);

    if (!opencanary) {
      const char *profile_name = json_object_string(root, "profile", NULL);
      if (profile_name) {
        config_apply_profile(config, profile_name);
        apply_common_sections(config, root);
        apply_service_document(config, root);
      }
    }
  }

  json_free(root);
  return 0;
}

int config_validate(const honeydew_config_t *config, char *error,
                    size_t error_len) {
  int enabled = 0;
  if (!config) {
    return -1;
  }
  for (int i = 0; i < config->service_count; i++) {
    const hd_service_config_t *service = &config->services[i];
    if (!service->enabled) {
      continue;
    }
    enabled++;
    if (service->port < 1 || service->port > 65535) {
      if (error) {
        snprintf(error, error_len, "service %s has invalid port %d",
                 service->name, service->port);
      }
      return -1;
    }
    for (int j = i + 1; j < config->service_count; j++) {
      const hd_service_config_t *other = &config->services[j];
      if (other->enabled && other->port == service->port &&
          other->transport == service->transport) {
        if (error) {
          snprintf(error, error_len,
                   "services %s and %s both use port %d/%s", service->name,
                   other->name, service->port,
                   service->transport == TRANSPORT_UDP ? "udp" : "tcp");
        }
        return -1;
      }
    }
  }
  if (enabled == 0) {
    if (error) {
      snprintf(error, error_len, "no services enabled");
    }
    return -1;
  }
  if (config->max_connections < 1) {
    if (error) {
      snprintf(error, error_len, "max_connections must be positive");
    }
    return -1;
  }
  if (config->max_connections_per_ip < 1) {
    if (error) {
      snprintf(error, error_len, "max_connections_per_ip must be positive");
    }
    return -1;
  }
  if (config->webhook_url[0] && strncmp(config->webhook_url, "http://", 7) != 0) {
    if (error) {
      snprintf(error, error_len,
               "webhook url must start with http:// (TLS is terminated by a "
               "reverse proxy)");
    }
    return -1;
  }
  if (config->canary_http_path[0] != '/') {
    if (error) {
      snprintf(error, error_len, "canary.http_path must start with '/'");
    }
    return -1;
  }
  return 0;
}

static int file_exists(const char *path) { return hd_path_exists(path); }

const char *config_resolve_path(char *buffer, size_t buffer_len) {
  const char *environment = getenv("HONEYDEW_CONFIG");
  if (environment && environment[0]) {
    copy_string(buffer, buffer_len, environment);
    return buffer;
  }

#if defined(_WIN32)
  const char *program_data = getenv("ProgramData");
  if (program_data && program_data[0]) {
    snprintf(buffer, buffer_len, "%s\\HoneyDew\\honeydew.json", program_data);
    if (file_exists(buffer)) {
      return buffer;
    }
  }
  copy_string(buffer, buffer_len, "honeydew.json");
  if (file_exists(buffer)) {
    return buffer;
  }
#else
  const char *prefix = getenv("PREFIX"); /* Termux */
  if (prefix && prefix[0]) {
    snprintf(buffer, buffer_len, "%s/etc/honeydew/honeydew.json", prefix);
    if (file_exists(buffer)) {
      return buffer;
    }
  }
  const char *home = getenv("HOME");
  if (home && home[0]) {
    snprintf(buffer, buffer_len, "%s/.config/honeydew/honeydew.json", home);
    if (file_exists(buffer)) {
      return buffer;
    }
  }
  if (file_exists("/etc/honeydew/honeydew.json")) {
    copy_string(buffer, buffer_len, "/etc/honeydew/honeydew.json");
    return buffer;
  }
  if (file_exists("/usr/local/etc/honeydew/honeydew.json")) {
    copy_string(buffer, buffer_len, "/usr/local/etc/honeydew/honeydew.json");
    return buffer;
  }
  copy_string(buffer, buffer_len, "honeydew.json");
  if (file_exists(buffer)) {
    return buffer;
  }
#endif

  copy_string(buffer, buffer_len, "config/honeydew.json");
  if (file_exists(buffer)) {
    return buffer;
  }

  buffer[0] = '\0';
  return buffer;
}

void config_print(const honeydew_config_t *config, FILE *stream) {
  char escaped[256];
  if (!config || !stream) {
    return;
  }
  json_escape(config->device_name, escaped, sizeof(escaped));
  fprintf(stream, "{\n  \"device\": {\"name\": \"%s\"},\n", escaped);
  fprintf(stream, "  \"profile\": \"%s\",\n", config->profile);
  fprintf(stream, "  \"bind\": \"%s\",\n", config->bind_address);
  fprintf(stream, "  \"max_connections\": %d,\n", config->max_connections);
  fprintf(stream, "  \"max_connections_per_ip\": %d,\n",
          config->max_connections_per_ip);
  fprintf(stream, "  \"idle_timeout\": %d,\n", config->idle_timeout_ms / 1000);
  fprintf(stream, "  \"log\": {\"level\": \"%s\", \"json\": %s},\n",
          hd_log_level_name(config->log_level),
          config->log_json ? "true" : "false");
  fprintf(stream, "  \"audit\": {\"enabled\": %s, \"dir\": \"%s\"},\n",
          config->audit_enabled ? "true" : "false", config->audit_dir);
  if (config->syslog_host[0]) {
    fprintf(stream,
            "  \"alerts\": {\"webhook\": \"%s\", \"syslog\": \"%s:%d\"},\n",
            config->webhook_url, config->syslog_host, config->syslog_port);
  } else {
    fprintf(stream, "  \"alerts\": {\"webhook\": \"%s\", \"syslog\": null},\n",
            config->webhook_url);
  }
  fprintf(stream, "  \"services\": {\n");
  int written = 0;
  for (int i = 0; i < config->service_count; i++) {
    const hd_service_config_t *service = &config->services[i];
    if (!service->enabled) {
      continue;
    }
    fprintf(stream,
            "%s    \"%s\": {\"port\": %d, \"transport\": \"%s\", \"persona\": "
            "\"%s\"}",
            written ? ",\n" : "", service->name, service->port,
            service->transport == TRANSPORT_UDP ? "udp" : "tcp",
            service->persona);
    written++;
  }
  fprintf(stream, "\n  }\n}\n");
}

void config_ensure_canary_token(honeydew_config_t *config) {
  if (!config) {
    return;
  }
  if (config->canary_http_token[0]) {
    return;
  }

  char path[HD_MAX_PATH + 32];
  snprintf(path, sizeof(path), "%s/canary.token", config->audit_dir);
  FILE *file = fopen(path, "r");
  if (file) {
    char token[128] = "";
    if (fgets(token, sizeof(token), file)) {
      size_t length = strcspn(token, "\r\n");
      token[length] = '\0';
      if (length >= 16) {
        snprintf(config->canary_http_token,
                 sizeof(config->canary_http_token), "%s", token);
        fclose(file);
        return;
      }
    }
    fclose(file);
  }

  unsigned char random_bytes[16];
  if (hd_random_bytes(random_bytes, sizeof(random_bytes)) != 0) {
    return;
  }
  hd_hex_encode(random_bytes, sizeof(random_bytes), config->canary_http_token,
                sizeof(config->canary_http_token));

  if (hd_mkdir_p(config->audit_dir) == 0) {
    file = fopen(path, "w");
    if (file) {
      fprintf(file, "%s\n", config->canary_http_token);
      fclose(file);
#if !defined(_WIN32)
      chmod(path, 0600);
#endif
    }
  }
}

static const honeydew_config_t *g_active_config = NULL;

void config_set_active(const honeydew_config_t *config) {
  g_active_config = config;
}

const honeydew_config_t *config_active(void) { return g_active_config; }
