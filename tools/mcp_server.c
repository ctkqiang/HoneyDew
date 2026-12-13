/* SPDX-License-Identifier: MIT
 *
 * HoneyDew MCP server.
 *
 * Read-only Model Context Protocol server over stdio. It exposes the audit
 * trail to an LLM with tools for event search, summaries, MITRE ATT&CK
 * mapping, source triage, IOC export and quarantine recommendations.
 *
 * It never executes commands, never modifies firewall rules, and never writes
 * to the audit trail. stdout is reserved for JSON-RPC; diagnostics go to
 * stderr.
 */
#include "../include/json.h"
#include "../include/platform.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <dirent.h>
#endif

#define HONEYDEW_MCP_VERSION "2.0.0"
#define MCP_PROTOCOL_VERSION "2025-06-18"
#define MAX_EVENTS 50000
#define MAX_TECHNIQUES 64
#define MAX_LINE 16384

typedef struct {
  char timestamp[64];
  char event[32];
  char severity[16];
  char protocol[32];
  char source_ip[64];
  int source_port;
  char session[64];
  char user[128];
  char detail[1024];
} audit_event_t;

typedef struct {
  audit_event_t *items;
  size_t count;
  size_t capacity;
  char audit_dir[512];
  char config_path[512];
  char device[64];
  size_t files_scanned;
} event_store_t;

typedef struct {
  char *data;
  size_t length;
  size_t capacity;
} string_buffer_t;

typedef struct {
  const char *id;
  const char *name;
  const char *tactic;
  int count;
  char example[192];
} technique_hit_t;

typedef struct {
  const char *ip;
  const char *protocol;
  const char *severity;
  const char *event;
  const char *query;
  const char *since;
  int hours;
  int limit;
} event_filter_t;

static event_store_t g_store;
static int g_verbose = 0;

/* ---------------------------------------------------------------------- */
/* Small utilities                                                        */
/* ---------------------------------------------------------------------- */

static void sb_init(string_buffer_t *buffer) {
  buffer->capacity = 4096;
  buffer->data = malloc(buffer->capacity);
  if (buffer->data) {
    buffer->data[0] = '\0';
  }
  buffer->length = 0;
}

static void sb_reserve(string_buffer_t *buffer, size_t extra) {
  if (!buffer->data) {
    return;
  }
  if (buffer->length + extra + 1 <= buffer->capacity) {
    return;
  }
  while (buffer->capacity < buffer->length + extra + 1) {
    buffer->capacity *= 2;
  }
  char *resized = realloc(buffer->data, buffer->capacity);
  if (resized) {
    buffer->data = resized;
  }
}

static void sb_append(string_buffer_t *buffer, const char *text) {
  if (!buffer->data || !text) {
    return;
  }
  size_t length = strlen(text);
  sb_reserve(buffer, length);
  memcpy(buffer->data + buffer->length, text, length + 1);
  buffer->length += length;
}

static void sb_appendf(string_buffer_t *buffer, const char *format, ...) {
  char temporary[4096];
  va_list arguments;
  va_start(arguments, format);
  int length = vsnprintf(temporary, sizeof(temporary), format, arguments);
  va_end(arguments);
  if (length <= 0) {
    return;
  }
  if ((size_t)length >= sizeof(temporary)) {
    length = (int)sizeof(temporary) - 1;
  }
  sb_reserve(buffer, (size_t)length);
  memcpy(buffer->data + buffer->length, temporary, (size_t)length);
  buffer->length += (size_t)length;
  buffer->data[buffer->length] = '\0';
}

static void sb_json_string(string_buffer_t *buffer, const char *text) {
  char escaped[8192];
  json_escape(text ? text : "", escaped, sizeof(escaped));
  sb_append(buffer, "\"");
  sb_append(buffer, escaped);
  sb_append(buffer, "\"");
}

static char *sb_detach(string_buffer_t *buffer) {
  char *data = buffer->data;
  buffer->data = NULL;
  buffer->length = 0;
  buffer->capacity = 0;
  return data;
}

static void sb_free(string_buffer_t *buffer) {
  free(buffer->data);
  buffer->data = NULL;
  buffer->length = 0;
  buffer->capacity = 0;
}

#if !defined(_WIN32)
static int is_audit_file(const char *name) {
  size_t length = strlen(name);
  return length > 6 && strcmp(name + length - 6, ".jsonl") == 0;
}
#endif

static int compare_strings(const void *left, const void *right) {
  const char *const *a = left;
  const char *const *b = right;
  return strcmp(*a, *b);
}

/* ---------------------------------------------------------------------- */
/* Configuration and audit loading                                        */
/* ---------------------------------------------------------------------- */

static void resolve_config_path(char *buffer, size_t buffer_len) {
  const char *environment = getenv("HONEYDEW_CONFIG");
  if (environment && environment[0]) {
    snprintf(buffer, buffer_len, "%s", environment);
    return;
  }
#if defined(_WIN32)
  const char *program_data = getenv("ProgramData");
  if (program_data && program_data[0]) {
    snprintf(buffer, buffer_len, "%s\\HoneyDew\\honeydew.json", program_data);
    if (hd_path_exists(buffer)) {
      return;
    }
  }
#else
  const char *prefix = getenv("PREFIX");
  if (prefix && prefix[0]) {
    snprintf(buffer, buffer_len, "%s/etc/honeydew/honeydew.json", prefix);
    if (hd_path_exists(buffer)) {
      return;
    }
  }
  if (hd_path_exists("/etc/honeydew/honeydew.json")) {
    snprintf(buffer, buffer_len, "/etc/honeydew/honeydew.json");
    return;
  }
  if (hd_path_exists("/usr/local/etc/honeydew/honeydew.json")) {
    snprintf(buffer, buffer_len, "/usr/local/etc/honeydew/honeydew.json");
    return;
  }
#endif
  if (hd_path_exists("config/honeydew.json")) {
    snprintf(buffer, buffer_len, "config/honeydew.json");
    return;
  }
  snprintf(buffer, buffer_len, "honeydew.json");
}

static int load_configuration(const char *path, event_store_t *store) {
  char error[256];
  if (!path || !path[0]) {
    return 0;
  }
  snprintf(store->config_path, sizeof(store->config_path), "%s", path);
  json_value *root = json_parse_file(path, error, sizeof(error));
  if (!root) {
    if (g_verbose) {
      fprintf(stderr, "honeydew-mcp: config: %s\n", error);
    }
    return -1;
  }
  if (root->type == JSON_OBJECT) {
    const json_value *device = json_object_get(root, "device");
    if (device && device->type == JSON_OBJECT) {
      const char *name = json_object_string(device, "name", NULL);
      if (name) {
        snprintf(store->device, sizeof(store->device), "%s", name);
      }
    }
    const json_value *audit = json_object_get(root, "audit");
    if (audit && audit->type == JSON_OBJECT) {
      const char *dir = json_object_string(audit, "dir", NULL);
      if (dir && dir[0]) {
        snprintf(store->audit_dir, sizeof(store->audit_dir), "%s", dir);
      }
    }
  }
  json_free(root);
  return 0;
}

static int collect_audit_files(const char *directory, char ***files,
                               size_t *count) {
  *files = NULL;
  *count = 0;
  size_t capacity = 0;

#if defined(_WIN32)
  char pattern[640];
  snprintf(pattern, sizeof(pattern), "%s\\*.jsonl", directory);
  WIN32_FIND_DATAA data;
  HANDLE handle = FindFirstFileA(pattern, &data);
  if (handle == INVALID_HANDLE_VALUE) {
    return -1;
  }
  do {
    if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
      continue;
    }
    if (*count == capacity) {
      capacity = capacity ? capacity * 2 : 8;
      char **resized = realloc(*files, capacity * sizeof(char *));
      if (!resized) {
        break;
      }
      *files = resized;
    }
    size_t length = strlen(directory) + strlen(data.cFileName) + 2;
    char *path = malloc(length);
    if (!path) {
      break;
    }
    snprintf(path, length, "%s\\%s", directory, data.cFileName);
    (*files)[(*count)++] = path;
  } while (FindNextFileA(handle, &data));
  FindClose(handle);
#else
  DIR *dir = opendir(directory);
  if (!dir) {
    return -1;
  }
  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (entry->d_name[0] == '.' || !is_audit_file(entry->d_name)) {
      continue;
    }
    if (*count == capacity) {
      capacity = capacity ? capacity * 2 : 8;
      char **resized = realloc(*files, capacity * sizeof(char *));
      if (!resized) {
        break;
      }
      *files = resized;
    }
    size_t length = strlen(directory) + strlen(entry->d_name) + 2;
    char *path = malloc(length);
    if (!path) {
      break;
    }
    snprintf(path, length, "%s/%s", directory, entry->d_name);
    (*files)[(*count)++] = path;
  }
  closedir(dir);
#endif

  if (*count > 1) {
    qsort(*files, *count, sizeof(char *), compare_strings);
  }
  return 0;
}

static void store_append(event_store_t *store, const audit_event_t *event) {
  if (store->count >= MAX_EVENTS) {
    return;
  }
  if (store->count == store->capacity) {
    size_t next = store->capacity ? store->capacity * 2 : 256;
    audit_event_t *resized =
        realloc(store->items, next * sizeof(audit_event_t));
    if (!resized) {
      return;
    }
    store->items = resized;
    store->capacity = next;
  }
  store->items[store->count++] = *event;
}

static void parse_audit_line(const char *line, event_store_t *store) {
  char error[128];
  json_value *root = json_parse(line, error, sizeof(error));
  if (!root || root->type != JSON_OBJECT) {
    json_free(root);
    return;
  }
  audit_event_t event;
  memset(&event, 0, sizeof(event));
  snprintf(event.timestamp, sizeof(event.timestamp), "%s",
           json_object_string(root, "ts", ""));
  snprintf(event.event, sizeof(event.event), "%s",
           json_object_string(root, "event", ""));
  snprintf(event.severity, sizeof(event.severity), "%s",
           json_object_string(root, "severity", ""));
  snprintf(event.protocol, sizeof(event.protocol), "%s",
           json_object_string(root, "protocol", ""));
  snprintf(event.source_ip, sizeof(event.source_ip), "%s",
           json_object_string(root, "src_ip", ""));
  event.source_port = json_object_integer(root, "src_port", 0);
  snprintf(event.session, sizeof(event.session), "%s",
           json_object_string(root, "session", ""));
  snprintf(event.user, sizeof(event.user), "%s",
           json_object_string(root, "user", ""));
  snprintf(event.detail, sizeof(event.detail), "%s",
           json_object_string(root, "detail", ""));
  json_free(root);
  if (event.event[0]) {
    store_append(store, &event);
  }
}

static int load_events(event_store_t *store) {
  char **files = NULL;
  size_t count = 0;
  store->count = 0;
  store->files_scanned = 0;

  if (collect_audit_files(store->audit_dir, &files, &count) != 0) {
    return -1;
  }
  store->files_scanned = count;

  for (size_t i = 0; i < count; i++) {
    FILE *file = fopen(files[i], "rb");
    if (!file) {
      free(files[i]);
      continue;
    }
    char line[MAX_LINE];
    while (fgets(line, sizeof(line), file)) {
      size_t length = strlen(line);
      while (length > 0 &&
             (line[length - 1] == '\n' || line[length - 1] == '\r')) {
        line[--length] = '\0';
      }
      if (length > 2) {
        parse_audit_line(line, store);
      }
      if (store->count >= MAX_EVENTS) {
        break;
      }
    }
    fclose(file);
    free(files[i]);
  }
  free(files);
  return 0;
}

/* ---------------------------------------------------------------------- */
/* Filtering                                                              */
/* ---------------------------------------------------------------------- */

static void make_cutoff(const event_filter_t *filter, char *buffer,
                        size_t buffer_len) {
  buffer[0] = '\0';
  if (filter->since && filter->since[0]) {
    snprintf(buffer, buffer_len, "%s", filter->since);
    return;
  }
  if (!filter->hours || filter->hours <= 0) {
    return;
  }
  time_t now = time(NULL);
  now -= (time_t)filter->hours * 3600;
  struct tm tm_value;
  if (hd_gmtime_r(&now, &tm_value)) {
    strftime(buffer, buffer_len, "%Y-%m-%dT%H:%M:%S", &tm_value);
  }
}

static int event_matches(const audit_event_t *event,
                         const event_filter_t *filter, const char *cutoff) {
  if (cutoff && cutoff[0] && strcmp(event->timestamp, cutoff) < 0) {
    return 0;
  }
  if (filter->ip && filter->ip[0] &&
      strcmp(event->source_ip, filter->ip) != 0) {
    return 0;
  }
  if (filter->protocol && filter->protocol[0] &&
      hd_strcasecmp(event->protocol, filter->protocol) != 0) {
    return 0;
  }
  if (filter->severity && filter->severity[0] &&
      hd_strcasecmp(event->severity, filter->severity) != 0) {
    return 0;
  }
  if (filter->event && filter->event[0] &&
      hd_strcasecmp(event->event, filter->event) != 0) {
    return 0;
  }
  if (filter->query && filter->query[0]) {
    char haystack[2048];
    snprintf(haystack, sizeof(haystack), "%s %s %s %s", event->detail,
             event->user, event->source_ip, event->event);
    if (strstr(haystack, filter->query) == NULL) {
      return 0;
    }
  }
  return 1;
}

/* ---------------------------------------------------------------------- */
/* MITRE ATT&CK mapping                                                  */
/* ---------------------------------------------------------------------- */

static void technique_add(technique_hit_t *hits, int *count, const char *id,
                          const char *name, const char *tactic,
                          const char *example) {
  for (int i = 0; i < *count; i++) {
    if (strcmp(hits[i].id, id) == 0) {
      hits[i].count++;
      if (example && example[0] && !hits[i].example[0]) {
        snprintf(hits[i].example, sizeof(hits[i].example), "%s", example);
      }
      return;
    }
  }
  if (*count >= MAX_TECHNIQUES) {
    return;
  }
  technique_hit_t *hit = &hits[(*count)++];
  hit->id = id;
  hit->name = name;
  hit->tactic = tactic;
  hit->count = 1;
  snprintf(hit->example, sizeof(hit->example), "%s", example ? example : "");
}

static int contains_ci(const char *haystack, const char *needle) {
  if (!haystack || !needle || !needle[0]) {
    return 0;
  }
  size_t needle_length = strlen(needle);
  for (const char *cursor = haystack; *cursor; cursor++) {
    if (hd_strncasecmp(cursor, needle, needle_length) == 0) {
      return 1;
    }
  }
  return 0;
}

static void map_event_techniques(const audit_event_t *event,
                                 technique_hit_t *hits, int *count,
                                 const char *evidence) {
  const char *detail = event->detail;
  const char *example = evidence ? evidence : detail;

  if (strcmp(event->event, "auth_failure") == 0 ||
      strcmp(event->event, "auth_attempt") == 0) {
    technique_add(hits, count, "T1110", "Brute Force", "Credential Access",
                  example);
  }
  if (strcmp(event->event, "auth_success") == 0) {
    technique_add(hits, count, "T1078", "Valid Accounts", "Initial Access",
                  example);
  }
  if (strcmp(event->event, "scan_probe") == 0) {
    technique_add(hits, count, "T1595", "Active Scanning", "Reconnaissance",
                  example);
    technique_add(hits, count, "T1046", "Network Service Discovery",
                  "Discovery", example);
  }
  if (strcmp(event->event, "exploit_attempt") == 0) {
    technique_add(hits, count, "T1190", "Exploit Public-Facing Application",
                  "Initial Access", example);
  }
  if (strcmp(event->event, "canary") == 0) {
    technique_add(hits, count, "T1552", "Unsecured Credentials",
                  "Credential Access", example);
  }
  if (strcmp(event->event, "file_access") == 0) {
    technique_add(hits, count, "T1005", "Data from Local System", "Collection",
                  example);
    if (contains_ci(detail, ".env") || contains_ci(detail, "aws") ||
        contains_ci(detail, "credential") || contains_ci(detail, "id_rsa")) {
      technique_add(hits, count, "T1552", "Unsecured Credentials",
                    "Credential Access", example);
    }
    if (contains_ci(detail, ".git")) {
      technique_add(hits, count, "T1213", "Data from Information Repositories",
                    "Collection", example);
    }
    if (contains_ci(detail, "/etc/passwd") ||
        contains_ci(detail, "/etc/shadow")) {
      technique_add(hits, count, "T1003", "OS Credential Dumping",
                    "Credential Access", example);
    }
  }
  if (strcmp(event->event, "file_modify") == 0) {
    technique_add(hits, count, "T1105", "Ingress Tool Transfer",
                  "Command and Control", example);
  }
  if (strcmp(event->event, "command") == 0) {
    technique_add(hits, count, "T1059", "Command and Scripting Interpreter",
                  "Execution", example);
    if (contains_ci(detail, "whoami") || contains_ci(detail, " id") ||
        contains_ci(detail, "user")) {
      technique_add(hits, count, "T1033", "System Owner/User Discovery",
                    "Discovery", example);
    }
    if (contains_ci(detail, "uname") || contains_ci(detail, "hostname")) {
      technique_add(hits, count, "T1082", "System Information Discovery",
                    "Discovery", example);
    }
    if (contains_ci(detail, "ps ") || contains_ci(detail, "top")) {
      technique_add(hits, count, "T1057", "Process Discovery", "Discovery",
                    example);
    }
    if (contains_ci(detail, "ifconfig") || contains_ci(detail, "ip addr") ||
        contains_ci(detail, "netstat")) {
      technique_add(hits, count, "T1016",
                    "System Network Configuration Discovery", "Discovery",
                    example);
    }
    if (contains_ci(detail, "wget") || contains_ci(detail, "curl") ||
        contains_ci(detail, "tftp")) {
      technique_add(hits, count, "T1105", "Ingress Tool Transfer",
                    "Command and Control", example);
    }
    if (contains_ci(detail, "crontab") || contains_ci(detail, "systemctl")) {
      technique_add(hits, count, "T1053",
                    "Scheduled Task/Job", "Persistence", example);
    }
    if (contains_ci(detail, "chmod") || contains_ci(detail, "chown")) {
      technique_add(hits, count, "T1222",
                    "File and Directory Permissions Modification",
                    "Defense Evasion", example);
    }
    if (contains_ci(detail, "ssh ") || contains_ci(detail, "scp ")) {
      technique_add(hits, count, "T1021", "Remote Services",
                    "Lateral Movement", example);
    }
    if (contains_ci(detail, "docker") || contains_ci(detail, "kubectl")) {
      technique_add(hits, count, "T1610", "Deploy Container", "Execution",
                    example);
    }
    if (contains_ci(detail, "base64") || contains_ci(detail, "xxd")) {
      technique_add(hits, count, "T1140",
                    "Deobfuscate/Decode Files or Information",
                    "Defense Evasion", example);
    }
    if (contains_ci(detail, "sudo")) {
      technique_add(hits, count, "T1548",
                    "Abuse Elevation Control Mechanism",
                    "Privilege Escalation", example);
    }
    if (contains_ci(detail, "rm -rf") || contains_ci(detail, "shred")) {
      technique_add(hits, count, "T1485", "Data Destruction", "Impact",
                    example);
    }
    if (contains_ci(detail, "nc ") || contains_ci(detail, "socat") ||
        contains_ci(detail, "ncat")) {
      technique_add(hits, count, "T1095",
                    "Non-Application Layer Protocol", "Command and Control",
                    example);
    }
    if (contains_ci(detail, "cat /etc/passwd") ||
        contains_ci(detail, "cat /etc/shadow")) {
      technique_add(hits, count, "T1003", "OS Credential Dumping",
                    "Credential Access", example);
    }
  }
  if (contains_ci(detail, "AXFR") || contains_ci(detail, "zone transfer")) {
    technique_add(hits, count, "T1590.002", "Gather Victim Network Information: DNS",
                  "Reconnaissance", example);
  }
  if (strcmp(event->protocol, "snmp") == 0 && contains_ci(detail, "SET")) {
    technique_add(hits, count, "T1562", "Impair Defenses", "Defense Evasion",
                  example);
  }
  if (strcmp(event->protocol, "redis") == 0 &&
      (contains_ci(detail, "CONFIG SET") || contains_ci(detail, "SLAVEOF"))) {
    technique_add(hits, count, "T1562", "Impair Defenses", "Defense Evasion",
                  example);
  }
  if (strcmp(event->protocol, "smb") == 0) {
    technique_add(hits, count, "T1021.002",
                  "Remote Services: SMB/Windows Admin Shares",
                  "Lateral Movement", example);
  }
  if (strcmp(event->protocol, "socks5") == 0) {
    technique_add(hits, count, "T1090", "Proxy", "Command and Control",
                  example);
  }
  if (strcmp(event->protocol, "mqtt") == 0) {
    technique_add(hits, count, "T1071", "Application Layer Protocol",
                  "Command and Control", example);
  }
}

static int compare_techniques(const void *left, const void *right) {
  const technique_hit_t *a = left;
  const technique_hit_t *b = right;
  if (a->count != b->count) {
    return b->count - a->count;
  }
  return strcmp(a->id, b->id);
}

/* ---------------------------------------------------------------------- */
/* Analysis                                                               */
/* ---------------------------------------------------------------------- */

typedef struct {
  int score;
  const char *risk;
  const char *classification;
  int canary;
  int auth_success;
  int auth_failure;
  int exploits;
  int commands;
  int file_access;
  int scan_probes;
  int protocols;
} risk_t;

static risk_t score_ip(const char *ip, const event_filter_t *filter) {
  risk_t risk;
  memset(&risk, 0, sizeof(risk));
  char protocols[16][32];
  int protocol_count = 0;
  char cutoff[64];
  make_cutoff(filter, cutoff, sizeof(cutoff));

  for (size_t i = 0; i < g_store.count; i++) {
    const audit_event_t *event = &g_store.items[i];
    if (ip && ip[0] && strcmp(event->source_ip, ip) != 0) {
      continue;
    }
    if (!event_matches(event, filter, cutoff)) {
      continue;
    }
    if (strcmp(event->event, "canary") == 0) {
      risk.canary++;
    } else if (strcmp(event->event, "auth_success") == 0) {
      risk.auth_success++;
    } else if (strcmp(event->event, "auth_failure") == 0) {
      risk.auth_failure++;
    } else if (strcmp(event->event, "exploit_attempt") == 0) {
      risk.exploits++;
    } else if (strcmp(event->event, "command") == 0) {
      risk.commands++;
    } else if (strcmp(event->event, "file_access") == 0) {
      risk.file_access++;
    } else if (strcmp(event->event, "scan_probe") == 0) {
      risk.scan_probes++;
    }
    int seen = 0;
    for (int j = 0; j < protocol_count; j++) {
      if (hd_strcasecmp(protocols[j], event->protocol) == 0) {
        seen = 1;
        break;
      }
    }
    if (!seen && protocol_count < 16) {
      snprintf(protocols[protocol_count++], sizeof(protocols[0]), "%s",
               event->protocol);
    }
  }

  risk.protocols = protocol_count;
  risk.score = risk.canary * 80 + risk.auth_success * 50 +
               risk.exploits * 25 + risk.commands * 5 +
               risk.file_access * 4 + risk.auth_failure * 3 +
               risk.scan_probes;
  if (risk.protocols > 3) {
    risk.score += 5;
  }
  if (risk.score > 100) {
    risk.score = 100;
  }
  risk.risk = risk.score >= 80   ? "critical"
              : risk.score >= 60 ? "high"
              : risk.score >= 40 ? "medium"
                                 : "low";
  if (risk.canary || risk.auth_success) {
    risk.classification = "possible compromise / post-exploitation";
  } else if (risk.exploits) {
    risk.classification = "exploit scanner";
  } else if (risk.auth_failure >= 3) {
    risk.classification = "credential attack";
  } else if (risk.file_access >= 2) {
    risk.classification = "credential/content harvesting";
  } else if (risk.protocols >= 4) {
    risk.classification = "multi-protocol network scanner";
  } else {
    risk.classification = "reconnaissance";
  }
  return risk;
}

static int collect_ip_techniques(const char *ip, const event_filter_t *filter,
                                 technique_hit_t *hits) {
  char cutoff[64];
  int count = 0;
  make_cutoff(filter, cutoff, sizeof(cutoff));
  for (size_t i = 0; i < g_store.count; i++) {
    const audit_event_t *event = &g_store.items[i];
    if (ip && ip[0] && strcmp(event->source_ip, ip) != 0) {
      continue;
    }
    if (!event_matches(event, filter, cutoff)) {
      continue;
    }
    if (strcmp(event->event, "connection") == 0 ||
        strcmp(event->event, "disconnection") == 0) {
      continue;
    }
    map_event_techniques(event, hits, &count, event->detail);
  }
  qsort(hits, (size_t)count, sizeof(technique_hit_t), compare_techniques);
  return count;
}

static int count_ip_events(const char *ip, const event_filter_t *filter) {
  char cutoff[64];
  int count = 0;
  make_cutoff(filter, cutoff, sizeof(cutoff));
  for (size_t i = 0; i < g_store.count; i++) {
    if (ip && ip[0] && strcmp(g_store.items[i].source_ip, ip) != 0) {
      continue;
    }
    if (event_matches(&g_store.items[i], filter, cutoff)) {
      count++;
    }
  }
  return count;
}

/* ---------------------------------------------------------------------- */
/* Tool output helpers                                                    */
/* ---------------------------------------------------------------------- */

static const char *arg_string(const json_value *arguments, const char *key,
                              const char *fallback) {
  return json_object_string(arguments, key, fallback);
}

static int arg_integer(const json_value *arguments, const char *key,
                       int fallback) {
  return json_object_integer(arguments, key, fallback);
}

static void tool_result_text(string_buffer_t *result, const char *text,
                             int is_error) {
  sb_append(result, "{\"content\":[{\"type\":\"text\",\"text\":");
  sb_json_string(result, text);
  sb_append(result, "}],\"isError\":");
  sb_append(result, is_error ? "true" : "false");
  sb_append(result, "}");
}

static void format_event_line(string_buffer_t *output,
                              const audit_event_t *event) {
  char detail[1024];
  snprintf(detail, sizeof(detail), "%s", event->detail);
  for (size_t i = 0; detail[i]; i++) {
    if (detail[i] == '\n' || detail[i] == '\r') {
      detail[i] = ' ';
    }
  }
  sb_appendf(output, "- `%s` **%s/%s** `%s:%d` user=%s session=%s  \n  %s\n",
             event->timestamp, event->severity, event->event, event->source_ip,
             event->source_port, event->user[0] ? event->user : "-",
             event->session[0] ? event->session : "-", detail);
}

/* ---------------------------------------------------------------------- */
/* Tools                                                                  */
/* ---------------------------------------------------------------------- */

static char *tool_status(void) {
  string_buffer_t output;
  sb_init(&output);
  sb_append(&output, "# HoneyDew status\n\n");
  sb_appendf(&output, "- device: **%s**\n",
             g_store.device[0] ? g_store.device : "honeydew");
  sb_appendf(&output, "- config: `%s`\n",
             g_store.config_path[0] ? g_store.config_path : "(defaults)");
  sb_appendf(&output, "- audit dir: `%s`\n", g_store.audit_dir);
  sb_appendf(&output, "- audit files: %zu\n", g_store.files_scanned);
  sb_appendf(&output, "- records loaded: %zu (max %d)\n", g_store.count,
             MAX_EVENTS);
  if (g_store.count > 0) {
    sb_appendf(&output, "- first record: %s\n", g_store.items[0].timestamp);
    sb_appendf(&output, "- last record: %s\n",
               g_store.items[g_store.count - 1].timestamp);
  }
  sb_append(&output,
            "\nThis MCP server is read-only. It does not execute firewall "
            "commands or modify audit files.\n");
  return sb_detach(&output);
}

static char *tool_audit_recent(const json_value *arguments) {
  event_filter_t filter;
  memset(&filter, 0, sizeof(filter));
  filter.ip = arg_string(arguments, "ip", "");
  filter.protocol = arg_string(arguments, "protocol", "");
  filter.severity = arg_string(arguments, "severity", "");
  filter.event = arg_string(arguments, "event", "");
  filter.since = arg_string(arguments, "since", "");
  filter.hours = arg_integer(arguments, "hours", 24);
  filter.limit = arg_integer(arguments, "limit", 50);
  if (filter.limit <= 0 || filter.limit > 500) {
    filter.limit = 50;
  }
  char cutoff[64];
  make_cutoff(&filter, cutoff, sizeof(cutoff));

  size_t total = 0;
  for (size_t i = 0; i < g_store.count; i++) {
    if (event_matches(&g_store.items[i], &filter, cutoff)) {
      total++;
    }
  }

  string_buffer_t output;
  sb_init(&output);
  sb_appendf(&output, "# Recent audit events\n\nMatches: %zu. Showing up to %d.\n\n",
             total, filter.limit);
  size_t printed = 0;
  for (size_t i = g_store.count; i > 0 && printed < (size_t)filter.limit; i--) {
    const audit_event_t *event = &g_store.items[i - 1];
    if (event_matches(event, &filter, cutoff)) {
      format_event_line(&output, event);
      printed++;
    }
  }
  if (printed == 0) {
    sb_append(&output, "No matching records in the selected window.\n");
  }
  return sb_detach(&output);
}

static char *tool_audit_summary(const json_value *arguments) {
  event_filter_t filter;
  memset(&filter, 0, sizeof(filter));
  filter.hours = arg_integer(arguments, "hours", 24);
  filter.since = arg_string(arguments, "since", "");
  char cutoff[64];
  make_cutoff(&filter, cutoff, sizeof(cutoff));

  struct {
    const char *name;
    int count;
  } events[32], protocols[32], severities[8];
  int event_count = 0, protocol_count = 0, severity_count = 0;
  char ips[256][64];
  int ip_counts[256];
  int ip_count = 0;
  int total = 0;

  for (size_t i = 0; i < g_store.count; i++) {
    const audit_event_t *event = &g_store.items[i];
    if (!event_matches(event, &filter, cutoff)) {
      continue;
    }
    total++;
    int found = 0;
    for (int j = 0; j < event_count; j++) {
      if (strcmp(events[j].name, event->event) == 0) {
        events[j].count++;
        found = 1;
        break;
      }
    }
    if (!found && event_count < 32) {
      events[event_count].name = event->event;
      events[event_count].count = 1;
      event_count++;
    }
    found = 0;
    for (int j = 0; j < protocol_count; j++) {
      if (strcmp(protocols[j].name, event->protocol) == 0) {
        protocols[j].count++;
        found = 1;
        break;
      }
    }
    if (!found && protocol_count < 32) {
      protocols[protocol_count].name = event->protocol;
      protocols[protocol_count].count = 1;
      protocol_count++;
    }
    found = 0;
    for (int j = 0; j < severity_count; j++) {
      if (strcmp(severities[j].name, event->severity) == 0) {
        severities[j].count++;
        found = 1;
        break;
      }
    }
    if (!found && severity_count < 8) {
      severities[severity_count].name = event->severity;
      severities[severity_count].count = 1;
      severity_count++;
    }
    found = 0;
    for (int j = 0; j < ip_count; j++) {
      if (strcmp(ips[j], event->source_ip) == 0) {
        ip_counts[j]++;
        found = 1;
        break;
      }
    }
    if (!found && ip_count < 256) {
      snprintf(ips[ip_count], sizeof(ips[0]), "%s", event->source_ip);
      ip_counts[ip_count] = 1;
      ip_count++;
    }
  }

  string_buffer_t output;
  sb_init(&output);
  sb_appendf(&output, "# Audit summary\n\nWindow: %s. Records: %d.\n\n",
             cutoff[0] ? cutoff : "all available", total);
  sb_append(&output, "## Severity\n\n| Severity | Count |\n|---|---:|\n");
  for (int i = 0; i < severity_count; i++) {
    sb_appendf(&output, "| %s | %d |\n", severities[i].name,
               severities[i].count);
  }
  sb_append(&output, "\n## Events\n\n| Event | Count |\n|---|---:|\n");
  for (int i = 0; i < event_count; i++) {
    sb_appendf(&output, "| %s | %d |\n", events[i].name, events[i].count);
  }
  sb_append(&output, "\n## Protocols\n\n| Protocol | Count |\n|---|---:|\n");
  for (int i = 0; i < protocol_count; i++) {
    sb_appendf(&output, "| %s | %d |\n", protocols[i].name,
               protocols[i].count);
  }
  sb_append(&output, "\n## Top sources\n\n| Source | Count |\n|---|---:|\n");
  for (int rank = 0; rank < 10 && rank < ip_count; rank++) {
    int best = -1;
    for (int i = 0; i < ip_count; i++) {
      if (ip_counts[i] > 0 &&
          (best < 0 || ip_counts[i] > ip_counts[best])) {
        best = i;
      }
    }
    if (best < 0) {
      break;
    }
    sb_appendf(&output, "| %s | %d |\n", ips[best], ip_counts[best]);
    ip_counts[best] = -ip_counts[best];
  }
  return sb_detach(&output);
}

static char *tool_mitre_map(const json_value *arguments) {
  event_filter_t filter;
  memset(&filter, 0, sizeof(filter));
  filter.hours = arg_integer(arguments, "hours", 24);
  filter.since = arg_string(arguments, "since", "");
  filter.ip = arg_string(arguments, "ip", "");
  char cutoff[64];
  make_cutoff(&filter, cutoff, sizeof(cutoff));

  technique_hit_t hits[MAX_TECHNIQUES];
  memset(hits, 0, sizeof(hits));
  int hit_count = 0;
  for (size_t i = 0; i < g_store.count; i++) {
    const audit_event_t *event = &g_store.items[i];
    if (!event_matches(event, &filter, cutoff)) {
      continue;
    }
    if (strcmp(event->event, "connection") == 0 ||
        strcmp(event->event, "disconnection") == 0) {
      continue;
    }
    map_event_techniques(event, hits, &hit_count, event->detail);
  }
  qsort(hits, (size_t)hit_count, sizeof(technique_hit_t), compare_techniques);

  string_buffer_t output;
  sb_init(&output);
  sb_append(&output, "# MITRE ATT&CK mapping\n\n");
  sb_appendf(&output,
             "Window: %s. Events: %zu. Techniques: %d.\n\n"
             "| Technique | Name | Tactic | Hits | Example |\n"
             "|---|---|---|---:|---|\n",
             cutoff[0] ? cutoff : "all available", g_store.count, hit_count);
  for (int i = 0; i < hit_count; i++) {
    char example[128];
    snprintf(example, sizeof(example), "%s", hits[i].example);
    for (size_t j = 0; example[j]; j++) {
      if (example[j] == '|' || example[j] == '\n' || example[j] == '\r') {
        example[j] = ' ';
      }
    }
    sb_appendf(&output, "| %s | %s | %s | %d | %s |\n", hits[i].id,
               hits[i].name, hits[i].tactic, hits[i].count, example);
  }
  sb_append(&output,
            "\nMapping is heuristic: honeypot traffic is attacker intent, not "
            "proof of a successful technique. Correlate with host and network "
            "telemetry before containment.\n");
  return sb_detach(&output);
}

static int valid_ip(const char *ip) {
  unsigned char address[16];
  return inet_pton(AF_INET, ip, address) == 1 ||
         inet_pton(AF_INET6, ip, address) == 1;
}

static char *tool_analyze_ip(const json_value *arguments) {
  const char *ip = arg_string(arguments, "ip", "");
  if (!ip || !ip[0] || !valid_ip(ip)) {
    return NULL;
  }
  event_filter_t filter;
  memset(&filter, 0, sizeof(filter));
  filter.hours = arg_integer(arguments, "hours", 24);
  filter.since = arg_string(arguments, "since", "");
  int matches = count_ip_events(ip, &filter);
  if (matches == 0) {
    string_buffer_t output;
    sb_init(&output);
    sb_appendf(&output,
               "# Source analysis: `%s`\n\nNo records in the selected window. "
               "Try a larger `hours` value or check the audit directory.\n",
               ip);
    return output.data;
  }
  risk_t risk = score_ip(ip, &filter);
  technique_hit_t hits[MAX_TECHNIQUES];
  memset(hits, 0, sizeof(hits));
  int hit_count = collect_ip_techniques(ip, &filter, hits);
  qsort(hits, (size_t)hit_count, sizeof(technique_hit_t), compare_techniques);

  string_buffer_t output;
  sb_init(&output);
  sb_appendf(&output, "# Source analysis: `%s`\n\n", ip);
  sb_appendf(&output, "- risk: **%s** (%d/100)\n", risk.risk, risk.score);
  sb_appendf(&output, "- classification: **%s**\n", risk.classification);
  sb_appendf(&output, "- events: %d\n", matches);
  sb_appendf(&output,
             "- signals: canary=%d auth_success=%d auth_failure=%d "
             "exploit=%d command=%d file_access=%d scan=%d protocols=%d\n",
             risk.canary, risk.auth_success, risk.auth_failure, risk.exploits,
             risk.commands, risk.file_access, risk.scan_probes, risk.protocols);
  sb_append(&output, "\n## Techniques\n\n");
  if (hit_count == 0) {
    sb_append(&output, "No technique mapping for this source.\n");
  } else {
    sb_append(&output, "| Technique | Name | Tactic | Hits |\n|---|---|---|---:|\n");
    for (int i = 0; i < hit_count; i++) {
      sb_appendf(&output, "| %s | %s | %s | %d |\n", hits[i].id, hits[i].name,
                 hits[i].tactic, hits[i].count);
    }
  }
  if (risk.canary || risk.auth_success) {
    sb_append(&output,
              "\n## Priority\n\nThis source reached a canary or a fake "
              "authenticated shell. Treat it as a potential compromise: "
              "preserve logs, check whether the decoy credentials are used "
              "elsewhere, and rotate them.\n");
  } else if (risk.exploits || risk.auth_failure >= 3) {
    sb_append(&output,
              "\n## Priority\n\nActive exploitation or credential attack "
              "attempts. Block at the edge and monitor for source rotation.\n");
  } else {
    sb_append(&output,
              "\n## Priority\n\nReconnaissance-level activity. Enrich the IP "
              "with threat intelligence before blocking; automated scanners "
              "often share cloud ranges.\n");
  }
  return sb_detach(&output);
}

static char *tool_quarantine_plan(const json_value *arguments) {
  const char *ip = arg_string(arguments, "ip", "");
  if (!ip || !ip[0] || !valid_ip(ip)) {
    return NULL;
  }
  event_filter_t filter;
  memset(&filter, 0, sizeof(filter));
  filter.hours = arg_integer(arguments, "hours", 24);
  int matches = count_ip_events(ip, &filter);
  risk_t risk = score_ip(ip, &filter);
  technique_hit_t hits[MAX_TECHNIQUES];
  memset(hits, 0, sizeof(hits));
  int hit_count = collect_ip_techniques(ip, &filter, hits);

  string_buffer_t output;
  sb_init(&output);
  sb_appendf(&output, "# Quarantine plan: `%s`\n\n", ip);
  sb_appendf(&output,
             "**Read-only recommendation.** This MCP server never executes "
             "firewall commands.\n\n");
  sb_appendf(&output, "- risk: **%s** (%d/100)\n", risk.risk, risk.score);
  sb_appendf(&output, "- classification: **%s**\n", risk.classification);
  sb_appendf(&output, "- events in window: %d\n", matches);
  if (risk.canary || risk.auth_success) {
    sb_appendf(&output,
               "- immediate: preserve audit files, rotate any credential "
               "referenced by this source, and isolate the honeypot host if it "
               "is not already isolated\n");
  } else if (risk.exploits || risk.auth_failure >= 3) {
    sb_appendf(&output,
               "- immediate: block the source at the edge firewall or cloud "
               "security group; keep the audit trail\n");
  } else {
    sb_appendf(&output,
               "- immediate: monitor; blocking an office/cloud NAT range can "
               "affect legitimate users. Enrich the IP first\n");
  }
  sb_appendf(&output,
             "\n## Suggested commands (review before use)\n\n"
             "These are examples only. Replace interface/table/group names "
             "with your environment.\n\n"
             "```bash\n"
             "# nftables\n"
             "sudo nft add rule inet filter input ip saddr %s drop\n\n"
             "# ufw\n"
             "sudo ufw deny from %s\n\n"
             "# iptables\n"
             "sudo iptables -I INPUT -s %s -j DROP\n"
             "```\n\n",
             ip, ip, ip);
  sb_appendf(&output,
             "Do not apply these rules inside the container or in the "
             "honeypot network namespace; block at the host/edge so the "
             "source cannot reach other services.\n\n");
  if (hit_count > 0) {
    sb_append(&output, "## Evidence techniques\n\n");
    for (int i = 0; i < hit_count && i < 8; i++) {
      sb_appendf(&output, "- %s %s (%s), %d hits\n", hits[i].id, hits[i].name,
                 hits[i].tactic, hits[i].count);
    }
  }
  return sb_detach(&output);
}

static char *tool_ioc_export(const json_value *arguments) {
  event_filter_t filter;
  memset(&filter, 0, sizeof(filter));
  filter.hours = arg_integer(arguments, "hours", 24);
  filter.since = arg_string(arguments, "since", "");
  char cutoff[64];
  make_cutoff(&filter, cutoff, sizeof(cutoff));

  string_buffer_t output;
  sb_init(&output);
  char generated_at[64];
  hd_format_iso8601(hd_now_ms(), generated_at, sizeof(generated_at));
  sb_append(&output, "{\"generated_at\":");
  sb_json_string(&output, generated_at);
  sb_append(&output, ",\"window\":");
  sb_json_string(&output, cutoff[0] ? cutoff : "all");
  sb_append(&output, ",\"sources\":[");

  char ips[256][64];
  int ip_count = 0;
  for (size_t i = 0; i < g_store.count; i++) {
    const audit_event_t *event = &g_store.items[i];
    if (!event_matches(event, &filter, cutoff)) {
      continue;
    }
    int found = 0;
    for (int j = 0; j < ip_count; j++) {
      if (strcmp(ips[j], event->source_ip) == 0) {
        found = 1;
        break;
      }
    }
    if (!found && ip_count < 256 && event->source_ip[0]) {
      snprintf(ips[ip_count++], sizeof(ips[0]), "%s", event->source_ip);
    }
  }
  for (int i = 0; i < ip_count; i++) {
    risk_t risk = score_ip(ips[i], &filter);
    if (i) {
      sb_append(&output, ",");
    }
    sb_append(&output, "{\"type\":\"ip\",\"value\":");
    sb_json_string(&output, ips[i]);
    sb_appendf(&output,
               ",\"risk\":\"%s\",\"score\":%d,\"classification\":\"%s\"}",
               risk.risk, risk.score, risk.classification);
  }
  sb_append(&output, "],\"users\":[");
  char users[256][128];
  int user_count = 0;
  for (size_t i = 0; i < g_store.count; i++) {
    const audit_event_t *event = &g_store.items[i];
    if (!event_matches(event, &filter, cutoff) || !event->user[0]) {
      continue;
    }
    int found = 0;
    for (int j = 0; j < user_count; j++) {
      if (strcmp(users[j], event->user) == 0) {
        found = 1;
        break;
      }
    }
    if (!found && user_count < 256) {
      snprintf(users[user_count++], sizeof(users[0]), "%s", event->user);
    }
  }
  for (int i = 0; i < user_count; i++) {
    if (i) {
      sb_append(&output, ",");
    }
    sb_json_string(&output, users[i]);
  }
  sb_append(&output, "]}\n");
  return sb_detach(&output);
}

static char *tool_threat_report(const json_value *arguments) {
  event_filter_t filter;
  memset(&filter, 0, sizeof(filter));
  filter.hours = arg_integer(arguments, "hours", 24);
  filter.since = arg_string(arguments, "since", "");
  char cutoff[64];
  make_cutoff(&filter, cutoff, sizeof(cutoff));

  int total = 0, critical = 0, high = 0;
  char ips[128][64];
  int ip_counts[128];
  int ip_count = 0;
  for (size_t i = 0; i < g_store.count; i++) {
    const audit_event_t *event = &g_store.items[i];
    if (!event_matches(event, &filter, cutoff)) {
      continue;
    }
    total++;
    if (strcmp(event->severity, "critical") == 0) {
      critical++;
    } else if (strcmp(event->severity, "high") == 0) {
      high++;
    }
    int found = 0;
    for (int j = 0; j < ip_count; j++) {
      if (strcmp(ips[j], event->source_ip) == 0) {
        ip_counts[j]++;
        found = 1;
        break;
      }
    }
    if (!found && ip_count < 128) {
      snprintf(ips[ip_count], sizeof(ips[0]), "%s", event->source_ip);
      ip_counts[ip_count++] = 1;
    }
  }

  string_buffer_t output;
  sb_init(&output);
  sb_appendf(&output,
             "# HoneyDew threat report\n\nWindow: %s\n\n"
             "- events: %d\n- critical: %d\n- high: %d\n\n",
             cutoff[0] ? cutoff : "all available", total, critical, high);
  sb_append(&output, "## Top sources\n\n| Source | Events | Risk | Classification |\n|---|---:|---|---|\n");
  for (int rank = 0; rank < 10; rank++) {
    int best = -1;
    for (int i = 0; i < ip_count; i++) {
      if (ip_counts[i] > 0 &&
          (best < 0 || ip_counts[i] > ip_counts[best])) {
        best = i;
      }
    }
    if (best < 0) {
      break;
    }
    risk_t risk = score_ip(ips[best], &filter);
    sb_appendf(&output, "| %s | %d | %s | %s |\n", ips[best], ip_counts[best],
               risk.risk, risk.classification);
    ip_counts[best] = -ip_counts[best];
  }
  sb_append(&output, "\n## What to do next\n\n");
  if (critical > 0) {
    sb_append(&output,
              "1. Review `canary` and `auth_success` events first.\n"
              "2. Preserve the JSONL audit files and check whether decoy "
              "credentials were reused elsewhere.\n"
              "3. Use `quarantine_plan` for the top sources, then verify at "
              "the edge before applying any rule.\n");
  } else if (high > 0) {
    sb_append(&output,
              "1. Review high-severity file access and command events.\n"
              "2. Compare source IPs with your own scanners and health checks.\n"
              "3. Enrich top sources before blocking shared cloud ranges.\n");
  } else {
    sb_append(&output,
              "Activity is reconnaissance-level. Keep collecting, verify "
              "whether the sources are your own scanners, and tune allowlists "
              "if needed.\n");
  }
  sb_append(&output,
            "\nMCP tools provide analysis, not automatic enforcement. Any "
            "quarantine action must be reviewed and applied by an operator.\n");
  return sb_detach(&output);
}

static char *tool_canary_status(void) {
  int hits = 0;
  char last[64] = "";
  for (size_t i = 0; i < g_store.count; i++) {
    if (strcmp(g_store.items[i].event, "canary") == 0) {
      hits++;
      snprintf(last, sizeof(last), "%s", g_store.items[i].timestamp);
    }
  }
  string_buffer_t output;
  sb_init(&output);
  sb_appendf(&output,
             "# Canary status\n\n- canary events: %d\n- last hit: %s\n\n", hits,
             last[0] ? last : "never");
  if (hits == 0) {
    sb_append(&output,
              "No canary hits in the loaded audit window. The token is written "
              "to `<audit.dir>/canary.token`; HTTP `/canary/<token>` and DNS "
              "`<token>.<zone>` hits create critical events.\n");
  } else {
    sb_append(&output,
              "Canary hits are high-confidence signals. Preserve the matching "
              "JSONL records and review the source IP with `analyze_ip`.\n");
  }
  return sb_detach(&output);
}

static char *tool_search_events(const json_value *arguments) {
  const char *query = arg_string(arguments, "query", "");
  if (!query || !query[0]) {
    return NULL;
  }
  event_filter_t filter;
  memset(&filter, 0, sizeof(filter));
  filter.query = query;
  filter.hours = arg_integer(arguments, "hours", 24);
  filter.limit = arg_integer(arguments, "limit", 50);
  if (filter.limit <= 0 || filter.limit > 500) {
    filter.limit = 50;
  }
  char cutoff[64];
  make_cutoff(&filter, cutoff, sizeof(cutoff));

  string_buffer_t output;
  sb_init(&output);
  sb_appendf(&output, "# Search: `%s`\n\n", query);
  int printed = 0;
  for (size_t i = g_store.count; i > 0 && printed < filter.limit; i--) {
    const audit_event_t *event = &g_store.items[i - 1];
    if (event_matches(event, &filter, cutoff)) {
      format_event_line(&output, event);
      printed++;
    }
  }
  if (printed == 0) {
    sb_append(&output, "No matching events.\n");
  }
  return sb_detach(&output);
}

/* ---------------------------------------------------------------------- */
/* JSON-RPC / MCP plumbing                                                */
/* ---------------------------------------------------------------------- */

static void json_id_to_text(const json_value *id, char *buffer,
                            size_t buffer_len) {
  if (!id) {
    snprintf(buffer, buffer_len, "null");
    return;
  }
  switch (id->type) {
  case JSON_NUMBER:
    snprintf(buffer, buffer_len, "%.0f", id->value.number);
    break;
  case JSON_STRING: {
    char escaped[512];
    json_escape(id->value.string, escaped, sizeof(escaped));
    snprintf(buffer, buffer_len, "\"%s\"", escaped);
    break;
  }
  case JSON_BOOL:
    snprintf(buffer, buffer_len, "%s", id->value.boolean ? "true" : "false");
    break;
  default:
    snprintf(buffer, buffer_len, "null");
    break;
  }
}

static void send_response(const char *id_text, const char *result_json) {
  printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":%s}\n", id_text,
         result_json);
  fflush(stdout);
}

static void send_error(const char *id_text, int code, const char *message) {
  string_buffer_t output;
  sb_init(&output);
  sb_appendf(&output, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":%d,"
                      "\"message\":",
             id_text, code);
  sb_json_string(&output, message);
  sb_append(&output, "}}");
  printf("%s\n", output.data);
  fflush(stdout);
  sb_free(&output);
}

static int tool_known(const char *name) {
  return strcmp(name, "honeydew_status") == 0 ||
         strcmp(name, "audit_recent") == 0 ||
         strcmp(name, "audit_summary") == 0 ||
         strcmp(name, "mitre_map") == 0 ||
         strcmp(name, "analyze_ip") == 0 ||
         strcmp(name, "quarantine_plan") == 0 ||
         strcmp(name, "ioc_export") == 0 ||
         strcmp(name, "threat_report") == 0 ||
         strcmp(name, "canary_status") == 0 ||
         strcmp(name, "search_events") == 0;
}

static char *tool_dispatch(const char *name, const json_value *arguments) {
  if (strcmp(name, "honeydew_status") == 0) {
    return tool_status();
  }
  if (strcmp(name, "audit_recent") == 0) {
    return tool_audit_recent(arguments);
  }
  if (strcmp(name, "audit_summary") == 0) {
    return tool_audit_summary(arguments);
  }
  if (strcmp(name, "mitre_map") == 0) {
    return tool_mitre_map(arguments);
  }
  if (strcmp(name, "analyze_ip") == 0) {
    return tool_analyze_ip(arguments);
  }
  if (strcmp(name, "quarantine_plan") == 0) {
    return tool_quarantine_plan(arguments);
  }
  if (strcmp(name, "ioc_export") == 0) {
    return tool_ioc_export(arguments);
  }
  if (strcmp(name, "threat_report") == 0) {
    return tool_threat_report(arguments);
  }
  if (strcmp(name, "canary_status") == 0) {
    return tool_canary_status();
  }
  if (strcmp(name, "search_events") == 0) {
    return tool_search_events(arguments);
  }
  return NULL;
}

static const char *TOOLS_JSON =
    "{\"tools\":["
    "{\"name\":\"honeydew_status\",\"description\":\"Show HoneyDew config, "
    "audit directory, files and loaded record count.\",\"inputSchema\":{"
    "\"type\":\"object\",\"properties\":{},\"additionalProperties\":false}},"
    "{\"name\":\"audit_recent\",\"description\":\"Return recent honeypot "
    "audit events, newest first. Filter by IP, protocol, severity, event or "
    "substring query.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{"
    "\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":500},"
    "\"hours\":{\"type\":\"integer\",\"description\":\"Lookback window; 0 "
    "means all loaded data.\"},\"since\":{\"type\":\"string\"},"
    "\"ip\":{\"type\":\"string\"},\"protocol\":{\"type\":\"string\"},"
    "\"severity\":{\"type\":\"string\"},\"event\":{\"type\":\"string\"}},"
    "\"additionalProperties\":false}},"
    "{\"name\":\"audit_summary\",\"description\":\"Aggregate counts by "
    "severity, event, protocol and top source IP.\",\"inputSchema\":{"
    "\"type\":\"object\",\"properties\":{\"hours\":{\"type\":\"integer\"},"
    "\"since\":{\"type\":\"string\"}},\"additionalProperties\":false}},"
    "{\"name\":\"mitre_map\",\"description\":\"Map audit events and shell "
    "commands to MITRE ATT&CK techniques with hit counts and examples.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
    "\"hours\":{\"type\":\"integer\"},\"since\":{\"type\":\"string\"},"
    "\"ip\":{\"type\":\"string\"}},\"additionalProperties\":false}},"
    "{\"name\":\"analyze_ip\",\"description\":\"Profile one source IP: risk "
    "score, classification, event signals and MITRE techniques.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
    "\"ip\":{\"type\":\"string\"},\"hours\":{\"type\":\"integer\"},"
    "\"since\":{\"type\":\"string\"}},\"required\":[\"ip\"],"
    "\"additionalProperties\":false}},"
    "{\"name\":\"quarantine_plan\",\"description\":\"Generate a read-only "
    "containment recommendation and example firewall commands for an IP. "
    "Never executes commands.\",\"inputSchema\":{\"type\":\"object\","
    "\"properties\":{\"ip\":{\"type\":\"string\"},\"hours\":{\"type\":"
    "\"integer\"}},\"required\":[\"ip\"],\"additionalProperties\":false}},"
    "{\"name\":\"ioc_export\",\"description\":\"Export source IPs, risk "
    "labels, classifications and usernames observed in the window as JSON.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
    "\"hours\":{\"type\":\"integer\"},\"since\":{\"type\":\"string\"}},"
    "\"additionalProperties\":false}},"
    "{\"name\":\"threat_report\",\"description\":\"Generate a Markdown "
    "incident/threat report with top sources and next actions.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
    "\"hours\":{\"type\":\"integer\"},\"since\":{\"type\":\"string\"}},"
    "\"additionalProperties\":false}},"
    "{\"name\":\"canary_status\",\"description\":\"Show canary event count "
    "and last hit.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{},"
    "\"additionalProperties\":false}},"
    "{\"name\":\"search_events\",\"description\":\"Full-text search over "
    "detail, user, source IP and event fields.\",\"inputSchema\":{"
    "\"type\":\"object\",\"properties\":{\"query\":{\"type\":\"string\"},"
    "\"hours\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\","
    "\"minimum\":1,\"maximum\":500}},\"required\":[\"query\"],"
    "\"additionalProperties\":false}}"
    "]}";

static const char *RESOURCES_JSON =
    "{\"resources\":["
    "{\"uri\":\"honeydew://status\",\"name\":\"HoneyDew status\","
    "\"mimeType\":\"text/markdown\"},"
    "{\"uri\":\"honeydew://mitre\",\"name\":\"MITRE mapping\","
    "\"mimeType\":\"text/markdown\"},"
    "{\"uri\":\"honeydew://audit/recent\",\"name\":\"Recent audit events\","
    "\"mimeType\":\"text/markdown\"}"
    "]}";

static const char *PROMPTS_JSON =
    "{\"prompts\":["
    "{\"name\":\"triage-ip\",\"description\":\"Triage one source IP using "
    "HoneyDew audit and MITRE mapping.\",\"arguments\":[{\"name\":\"ip\","
    "\"required\":true}]},"
    "{\"name\":\"daily-threat-report\",\"description\":\"Generate a daily "
    "honeypot threat report.\",\"arguments\":[{\"name\":\"hours\","
    "\"required\":false}]},"
    "{\"name\":\"quarantine-ip\",\"description\":\"Build a reviewable "
    "containment plan for an IP.\",\"arguments\":[{\"name\":\"ip\","
    "\"required\":true}]}"
    "]}";

static void handle_initialize(const char *id_text) {
  string_buffer_t result;
  sb_init(&result);
  sb_append(&result, "{\"protocolVersion\":\"" MCP_PROTOCOL_VERSION "\","
                     "\"capabilities\":{\"tools\":{},\"resources\":{},"
                     "\"prompts\":{}},\"serverInfo\":{\"name\":"
                     "\"honeydew-mcp\",\"version\":\"" HONEYDEW_MCP_VERSION
                     "\"},\"instructions\":\"HoneyDew is a defensive "
                     "honeypot. Use audit_recent, mitre_map and analyze_ip to "
                     "triage. quarantine_plan is read-only and never applies "
                     "firewall rules. Treat honeypot traffic as attacker "
                     "intent, not proof of compromise.\"}");
  send_response(id_text, result.data);
  sb_free(&result);
}

static void handle_tool_call(const char *id_text, const json_value *params) {
  const json_value *name_value = json_object_get(params, "name");
  const json_value *arguments = json_object_get(params, "arguments");
  const char *name = json_string(name_value, "");
  if (!name || !name[0]) {
    send_error(id_text, -32602, "tools/call requires a tool name");
    return;
  }
  if (!tool_known(name)) {
    send_error(id_text, -32602, "unknown tool");
    return;
  }
  char *text = tool_dispatch(name, arguments);
  if (!text) {
    string_buffer_t error_result;
    sb_init(&error_result);
    tool_result_text(&error_result, "Missing or invalid arguments: analyze_ip "
                                    "and quarantine_plan require a valid IP; "
                                    "search_events requires query.",
                     1);
    send_response(id_text, error_result.data);
    sb_free(&error_result);
    return;
  }
  string_buffer_t result;
  sb_init(&result);
  tool_result_text(&result, text, 0);
  free(text);
  send_response(id_text, result.data);
  sb_free(&result);
}

static void handle_resource_read(const char *id_text, const json_value *params) {
  const char *uri = json_object_string(params, "uri", "");
  char *text = NULL;
  if (strcmp(uri, "honeydew://status") == 0) {
    text = tool_status();
  } else if (strcmp(uri, "honeydew://mitre") == 0) {
    text = tool_mitre_map(NULL);
  } else if (strcmp(uri, "honeydew://audit/recent") == 0) {
    text = tool_audit_recent(NULL);
  }
  if (!text) {
    send_error(id_text, -32602, "unknown resource URI");
    return;
  }
  string_buffer_t result;
  sb_init(&result);
  sb_append(&result, "{\"contents\":[{\"uri\":");
  sb_json_string(&result, uri);
  sb_append(&result, ",\"mimeType\":\"text/markdown\",\"text\":");
  sb_json_string(&result, text);
  sb_append(&result, "}]}");
  free(text);
  send_response(id_text, result.data);
  sb_free(&result);
}

static void handle_prompt_get(const char *id_text, const json_value *params) {
  const char *name = json_object_string(params, "name", "");
  const json_value *arguments = json_object_get(params, "arguments");
  const char *ip = arg_string(arguments, "ip", "");
  int hours = arg_integer(arguments, "hours", 24);
  string_buffer_t result;
  sb_init(&result);
  sb_append(&result, "{\"description\":\"HoneyDew threat analysis prompt\","
                     "\"messages\":[{\"role\":\"user\",\"content\":{\"type\":"
                     "\"text\",\"text\":");
  string_buffer_t prompt;
  sb_init(&prompt);
  if (strcmp(name, "triage-ip") == 0) {
    sb_appendf(&prompt,
               "Use HoneyDew MCP tools to triage source `%s`. Call analyze_ip "
               "and mitre_map, then summarize risk, evidence, false-positive "
               "possibilities and a containment recommendation. Do not claim "
               "compromise from honeypot traffic alone.",
               ip[0] ? ip : "<IP>");
  } else if (strcmp(name, "daily-threat-report") == 0) {
    sb_appendf(&prompt,
               "Generate a HoneyDew daily threat report for the last %d hours. "
               "Use audit_summary, mitre_map, threat_report and ioc_export. "
               "Separate scanners from post-exploitation signals and list "
               "reviewable next actions.",
               hours);
  } else if (strcmp(name, "quarantine-ip") == 0) {
    sb_appendf(&prompt,
               "Use quarantine_plan for `%s`. Explain the evidence and "
               "false-positive risk before suggesting any firewall command. "
               "Never execute the command; ask an operator to review it.",
               ip[0] ? ip : "<IP>");
  } else {
    sb_append(&prompt, "Use the HoneyDew MCP tools to analyze audit events.");
  }
  sb_json_string(&result, prompt.data);
  sb_append(&result, "}}]}");
  send_response(id_text, result.data);
  sb_free(&prompt);
  sb_free(&result);
}

static json_value *parse_line(const char *line) {
  char error[256];
  json_value *root = json_parse(line, error, sizeof(error));
  if (!root && g_verbose) {
    fprintf(stderr, "honeydew-mcp: invalid JSON: %s\n", error);
  }
  return root;
}

int main(int argc, char **argv) {
  char config_path[512] = "";
  char audit_override[512] = "";
  snprintf(g_store.device, sizeof(g_store.device), "honeydew");
  snprintf(g_store.audit_dir, sizeof(g_store.audit_dir), "logs/audit");

  for (int i = 1; i < argc; i++) {
    const char *argument = argv[i];
    if (strcmp(argument, "-h") == 0 || strcmp(argument, "--help") == 0) {
      printf("HoneyDew MCP server %s\n\n"
             "Usage: honeydew-mcp [options]\n\n"
             "  -c, --config <path>      HoneyDew/OpenCanary config\n"
             "      --audit-dir <path>   override audit directory\n"
             "  -v, --verbose            diagnostics on stderr\n"
             "      --version            print version\n"
             "  -h, --help               this help\n\n"
             "Read-only MCP stdio server. stdout carries JSON-RPC only.\n",
             HONEYDEW_MCP_VERSION);
      return 0;
    }
    if (strcmp(argument, "--version") == 0) {
      printf("honeydew-mcp %s\n", HONEYDEW_MCP_VERSION);
      return 0;
    }
    if ((strcmp(argument, "-c") == 0 || strcmp(argument, "--config") == 0) &&
        i + 1 < argc) {
      snprintf(config_path, sizeof(config_path), "%s", argv[++i]);
    } else if (strcmp(argument, "--audit-dir") == 0 && i + 1 < argc) {
      snprintf(audit_override, sizeof(audit_override), "%s", argv[++i]);
    } else if (strcmp(argument, "-v") == 0 ||
               strcmp(argument, "--verbose") == 0) {
      g_verbose = 1;
    } else {
      fprintf(stderr, "honeydew-mcp: unknown option %s\n", argument);
      return 2;
    }
  }

  if (!config_path[0]) {
    resolve_config_path(config_path, sizeof(config_path));
  }
  if (config_path[0]) {
    load_configuration(config_path, &g_store);
  }
  if (audit_override[0]) {
    snprintf(g_store.audit_dir, sizeof(g_store.audit_dir), "%s", audit_override);
  }
  if (load_events(&g_store) != 0) {
    fprintf(stderr,
            "honeydew-mcp: cannot read audit directory %s; starting with zero "
            "events\n",
            g_store.audit_dir);
  }

  fprintf(stderr,
          "honeydew-mcp %s audit=%s files=%zu records=%zu\n",
          HONEYDEW_MCP_VERSION, g_store.audit_dir, g_store.files_scanned,
          g_store.count);

  char line[MAX_LINE];
  while (fgets(line, sizeof(line), stdin)) {
    size_t length = strlen(line);
    while (length > 0 &&
           (line[length - 1] == '\n' || line[length - 1] == '\r')) {
      line[--length] = '\0';
    }
    if (length == 0) {
      continue;
    }
    json_value *root = parse_line(line);
    if (!root || root->type != JSON_OBJECT) {
      json_free(root);
      send_error("null", -32700, "parse error");
      continue;
    }
    const char *id_text = "null";
    char id_buffer[1024];
    const json_value *id = json_object_get(root, "id");
    if (id) {
      json_id_to_text(id, id_buffer, sizeof(id_buffer));
      id_text = id_buffer;
    }
    const char *method = json_object_string(root, "method", "");
    const json_value *params = json_object_get(root, "params");

    if (!method || !method[0]) {
      if (id) {
        send_error(id_text, -32600, "missing method");
      }
      json_free(root);
      continue;
    }
    if (strcmp(method, "initialize") == 0) {
      handle_initialize(id_text);
    } else if (strcmp(method, "notifications/initialized") == 0 ||
               strcmp(method, "notifications/cancelled") == 0) {
      /* notification: no response */
    } else if (strcmp(method, "ping") == 0) {
      send_response(id_text, "{}");
    } else if (strcmp(method, "tools/list") == 0) {
      send_response(id_text, TOOLS_JSON);
    } else if (strcmp(method, "tools/call") == 0) {
      handle_tool_call(id_text, params);
    } else if (strcmp(method, "resources/list") == 0) {
      send_response(id_text, RESOURCES_JSON);
    } else if (strcmp(method, "resources/read") == 0) {
      handle_resource_read(id_text, params);
    } else if (strcmp(method, "prompts/list") == 0) {
      send_response(id_text, PROMPTS_JSON);
    } else if (strcmp(method, "prompts/get") == 0) {
      handle_prompt_get(id_text, params);
    } else if (strcmp(method, "shutdown") == 0) {
      send_response(id_text, "null");
      json_free(root);
      break;
    } else if (id) {
      send_error(id_text, -32601, "method not found");
    }
    json_free(root);
  }

  free(g_store.items);
  return 0;
}
