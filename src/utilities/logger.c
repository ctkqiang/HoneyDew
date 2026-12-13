/* SPDX-License-Identifier: MIT */
#include "../include/logger.h"
#include "../include/json.h"
#include "../include/platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static hd_mutex_t g_log_mutex;
static int g_log_mutex_ready = 0;
static FILE *g_log_file = NULL;
static hd_log_level g_level = HD_LOG_INFO;
static int g_json_mode = 0;
static int g_console = 1;
static int g_color = 0;
static char g_device_name[64] = "honeydew";

static const char *level_name(hd_log_level level) {
  switch (level) {
  case HD_LOG_TRACE:
    return "TRACE";
  case HD_LOG_DEBUG:
    return "DEBUG";
  case HD_LOG_INFO:
    return "INFO";
  case HD_LOG_WARN:
    return "WARN";
  case HD_LOG_ERROR:
    return "ERROR";
  default:
    return "INFO";
  }
}

static const char *level_color(hd_log_level level) {
  switch (level) {
  case HD_LOG_TRACE:
    return "\033[90m";
  case HD_LOG_DEBUG:
    return "\033[36m";
  case HD_LOG_INFO:
    return "\033[32m";
  case HD_LOG_WARN:
    return "\033[33m";
  case HD_LOG_ERROR:
    return "\033[31m";
  default:
    return "";
  }
}

int logger_init(hd_log_level level, int json_mode, int console, int color,
                const char *file_path, const char *device_name) {
  if (!g_log_mutex_ready) {
    if (hd_mutex_init(&g_log_mutex) != 0) {
      return -1;
    }
    g_log_mutex_ready = 1;
  }

  hd_mutex_lock(&g_log_mutex);
  g_level = level;
  g_json_mode = json_mode;
  g_console = console;
  g_color = color;
  if (device_name && device_name[0]) {
    snprintf(g_device_name, sizeof(g_device_name), "%s", device_name);
  }

  if (g_log_file) {
    fclose(g_log_file);
    g_log_file = NULL;
  }
  if (file_path && file_path[0]) {
    char directory[1024];
    snprintf(directory, sizeof(directory), "%s", file_path);
    char *slash = strrchr(directory, '/');
#if defined(_WIN32)
    char *backslash = strrchr(directory, '\\');
    if (!slash || (backslash && backslash > slash)) {
      slash = backslash;
    }
#endif
    if (slash) {
      *slash = '\0';
      if (directory[0]) {
        hd_mkdir_p(directory);
      }
    }
    g_log_file = fopen(file_path, "a");
    if (!g_log_file) {
      hd_mutex_unlock(&g_log_mutex);
      return -1;
    }
  }
  hd_mutex_unlock(&g_log_mutex);
  return 0;
}

void logger_shutdown(void) {
  if (!g_log_mutex_ready) {
    return;
  }
  hd_mutex_lock(&g_log_mutex);
  if (g_log_file) {
    fflush(g_log_file);
    fclose(g_log_file);
    g_log_file = NULL;
  }
  hd_mutex_unlock(&g_log_mutex);
}

void utilities_set_log_level(const char *level) {
  g_level = (hd_log_level)hd_log_level_parse(level, g_level);
}

void utilities_log(UtilitiesLogLevel level, const char *format, ...) {
  char message[UTILITIES_LOG_BUFFER_SIZE];
  va_list arguments;

  if ((int)level < (int)g_level && level != UTILITIES_ERROR) {
    return;
  }

  va_start(arguments, format);
  vsnprintf(message, sizeof(message), format, arguments);
  va_end(arguments);
  for (size_t i = 0; message[i]; i++) {
    unsigned char c = (unsigned char)message[i];
    if (c < 0x20 || c == 0x7F) {
      message[i] = ' ';
    }
  }

  int64_t now = hd_now_ms();
  char timestamp[64];
  hd_format_iso8601(now, timestamp, sizeof(timestamp));

  if (!g_log_mutex_ready) {
    fprintf(stderr, "%s [%s] %s\n", timestamp, level_name((hd_log_level)level),
            message);
    return;
  }

  hd_mutex_lock(&g_log_mutex);

  if (g_console) {
    if (g_json_mode) {
      char escaped[UTILITIES_LOG_BUFFER_SIZE * 2];
      char device[256];
      json_escape(message, escaped, sizeof(escaped));
      json_escape(g_device_name, device, sizeof(device));
      fprintf(stdout,
              "{\"ts\":\"%s\",\"level\":\"%s\",\"device\":\"%s\","
              "\"pid\":%d,\"tid\":%lu,\"msg\":\"%s\"}\n",
              timestamp, level_name((hd_log_level)level), device,
              (int)hd_getpid(), hd_thread_id(), escaped);
      fflush(stdout);
    } else {
      FILE *stream = (level >= UTILITIES_WARN) ? stderr : stdout;
      if (g_color) {
        fprintf(stream, "\033[90m%s\033[0m %s[%s]\033[0m %s\n", timestamp,
                level_color((hd_log_level)level), level_name((hd_log_level)level),
                message);
      } else {
        fprintf(stream, "%s [%s] %s\n", timestamp,
                level_name((hd_log_level)level), message);
      }
      fflush(stream);
    }
  }

  if (g_log_file) {
    char escaped[UTILITIES_LOG_BUFFER_SIZE * 2];
    json_escape(message, escaped, sizeof(escaped));
    fprintf(g_log_file,
            "{\"ts\":\"%s\",\"level\":\"%s\",\"pid\":%d,\"tid\":%lu,"
            "\"msg\":\"%s\"}\n",
            timestamp, level_name((hd_log_level)level), (int)hd_getpid(),
            hd_thread_id(), escaped);
    fflush(g_log_file);
  }

  hd_mutex_unlock(&g_log_mutex);
}

const char *utilities_mask(const char *sensitive) {
  static HD_THREAD_LOCAL char masked[64];
  if (!sensitive) {
    return "-";
  }
  size_t length = strlen(sensitive);
  if (length <= 2) {
    return "**";
  }
  snprintf(masked, sizeof(masked), "%.1s***", sensitive);
  return masked;
}
