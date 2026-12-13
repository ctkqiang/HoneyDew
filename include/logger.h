/* SPDX-License-Identifier: MIT */
#ifndef HONEYDEW_LOGGER_H
#define HONEYDEW_LOGGER_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>

#include "config.h"

#ifdef __cplusplus
extern "C" {
#endif

#define UTILITIES_APP_NAME "HoneyDew"
#define UTILITIES_VERSION "2.0.0"
#define UTILITIES_LOG_BUFFER_SIZE 4096

typedef enum {
  UTILITIES_VERBOSE = HD_LOG_TRACE,
  UTILITIES_DEBUG = HD_LOG_DEBUG,
  UTILITIES_INFO = HD_LOG_INFO,
  UTILITIES_WARN = HD_LOG_WARN,
  UTILITIES_ERROR = HD_LOG_ERROR
} UtilitiesLogLevel;

int logger_init(hd_log_level level, int json_mode, int console, int color,
                const char *file_path, const char *device_name);
void logger_shutdown(void);
void utilities_set_log_level(const char *level);

void utilities_log(UtilitiesLogLevel level, const char *format, ...);

#define UTILITIES_LOG_VERBOSE(...) utilities_log(UTILITIES_VERBOSE, __VA_ARGS__)
#define UTILITIES_LOG_DEBUG(...) utilities_log(UTILITIES_DEBUG, __VA_ARGS__)
#define UTILITIES_LOG_INFO(...) utilities_log(UTILITIES_INFO, __VA_ARGS__)
#define UTILITIES_LOG_WARN(...) utilities_log(UTILITIES_WARN, __VA_ARGS__)
#define UTILITIES_LOG_ERROR(...) utilities_log(UTILITIES_ERROR, __VA_ARGS__)

const char *utilities_mask(const char *sensitive);

#ifdef __cplusplus
}
#endif

#endif
