/* SPDX-License-Identifier: MIT */
#ifndef HONEYDEW_JSON_H
#define HONEYDEW_JSON_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  JSON_NULL,
  JSON_BOOL,
  JSON_NUMBER,
  JSON_STRING,
  JSON_ARRAY,
  JSON_OBJECT
} json_type;

typedef struct json_value json_value;

struct json_value {
  json_type type;
  union {
    int boolean;
    double number;
    char *string;
    struct {
      json_value **items;
      size_t length;
    } array;
    struct {
      char **keys;
      json_value **values;
      size_t length;
    } object;
  } value;
};

/* Parse a NUL terminated document. Returns NULL on failure and fills err. */
json_value *json_parse(const char *text, char *err, size_t err_len);
json_value *json_parse_file(const char *path, char *err, size_t err_len);
void json_free(json_value *value);

const json_value *json_object_get(const json_value *object, const char *key);
const json_value *json_array_get(const json_value *array, size_t index);
size_t json_array_length(const json_value *array);

const char *json_string(const json_value *value, const char *fallback);
int json_integer(const json_value *value, int fallback);
double json_number(const json_value *value, double fallback);
int json_boolean(const json_value *value, int fallback);

/* Convenience accessors on objects. */
const char *json_object_string(const json_value *object, const char *key,
                               const char *fallback);
int json_object_integer(const json_value *object, const char *key,
                        int fallback);
double json_object_number(const json_value *object, const char *key,
                          double fallback);
int json_object_boolean(const json_value *object, const char *key,
                        int fallback);

/* Escape a string for JSON output. Returns bytes written. */
size_t json_escape(const char *input, char *output, size_t output_len);

#ifdef __cplusplus
}
#endif

#endif
