/* SPDX-License-Identifier: MIT */
#include "../include/json.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  const char *start;
  const char *cursor;
  char *error;
  size_t error_len;
  int failed;
} json_parser;

static void json_set_error(json_parser *parser, const char *message) {
  if (parser->failed) {
    return;
  }
  parser->failed = 1;
  if (parser->error && parser->error_len > 0) {
    snprintf(parser->error, parser->error_len, "%s near offset %ld", message,
             (long)(parser->cursor - parser->start));
  }
}

static void json_skip_whitespace(json_parser *parser) {
  while (*parser->cursor == ' ' || *parser->cursor == '\t' ||
         *parser->cursor == '\r' || *parser->cursor == '\n') {
    parser->cursor++;
  }
}

static json_value *json_new(json_type type) {
  json_value *value = calloc(1, sizeof(*value));
  if (value) {
    value->type = type;
  }
  return value;
}

static int json_append_utf8(char **buffer, size_t *length, size_t *capacity,
                            unsigned int codepoint) {
  unsigned char encoded[4];
  size_t count = 0;

  if (codepoint <= 0x7F) {
    encoded[count++] = (unsigned char)codepoint;
  } else if (codepoint <= 0x7FF) {
    encoded[count++] = (unsigned char)(0xC0 | (codepoint >> 6));
    encoded[count++] = (unsigned char)(0x80 | (codepoint & 0x3F));
  } else if (codepoint <= 0xFFFF) {
    encoded[count++] = (unsigned char)(0xE0 | (codepoint >> 12));
    encoded[count++] = (unsigned char)(0x80 | ((codepoint >> 6) & 0x3F));
    encoded[count++] = (unsigned char)(0x80 | (codepoint & 0x3F));
  } else {
    encoded[count++] = (unsigned char)(0xF0 | (codepoint >> 18));
    encoded[count++] = (unsigned char)(0x80 | ((codepoint >> 12) & 0x3F));
    encoded[count++] = (unsigned char)(0x80 | ((codepoint >> 6) & 0x3F));
    encoded[count++] = (unsigned char)(0x80 | (codepoint & 0x3F));
  }

  if (*length + count + 1 > *capacity) {
    size_t next = *capacity ? *capacity * 2 : 32;
    while (next < *length + count + 1) {
      next *= 2;
    }
    char *resized = realloc(*buffer, next);
    if (!resized) {
      return -1;
    }
    *buffer = resized;
    *capacity = next;
  }

  memcpy(*buffer + *length, encoded, count);
  *length += count;
  return 0;
}

static int json_hex_digit(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

static char *json_parse_string_raw(json_parser *parser) {
  char *buffer = NULL;
  size_t length = 0;
  size_t capacity = 0;

  if (*parser->cursor != '"') {
    json_set_error(parser, "expected string");
    return NULL;
  }
  parser->cursor++;

  while (*parser->cursor != '\0') {
    unsigned char c = (unsigned char)*parser->cursor;

    if (c == '"') {
      parser->cursor++;
      if (!buffer) {
        buffer = malloc(1);
        if (!buffer) {
          json_set_error(parser, "out of memory");
          return NULL;
        }
      }
      buffer[length] = '\0';
      return buffer;
    }

    if (c == '\\') {
      parser->cursor++;
      char escape = *parser->cursor;
      parser->cursor++;
      switch (escape) {
      case '"':
      case '\\':
      case '/':
        if (json_append_utf8(&buffer, &length, &capacity, (unsigned char)escape) != 0) {
          json_set_error(parser, "out of memory");
          free(buffer);
          return NULL;
        }
        break;
      case 'b':
        json_append_utf8(&buffer, &length, &capacity, '\b');
        break;
      case 'f':
        json_append_utf8(&buffer, &length, &capacity, '\f');
        break;
      case 'n':
        json_append_utf8(&buffer, &length, &capacity, '\n');
        break;
      case 'r':
        json_append_utf8(&buffer, &length, &capacity, '\r');
        break;
      case 't':
        json_append_utf8(&buffer, &length, &capacity, '\t');
        break;
      case 'u': {
        unsigned int codepoint = 0;
        for (int i = 0; i < 4; i++) {
          int digit = json_hex_digit(parser->cursor[i]);
          if (digit < 0) {
            json_set_error(parser, "invalid unicode escape");
            free(buffer);
            return NULL;
          }
          codepoint = (codepoint << 4) | (unsigned int)digit;
        }
        parser->cursor += 4;
        if (codepoint >= 0xD800 && codepoint <= 0xDBFF &&
            parser->cursor[0] == '\\' && parser->cursor[1] == 'u') {
          unsigned int low = 0;
          int valid = 1;
          for (int i = 0; i < 4; i++) {
            int digit = json_hex_digit(parser->cursor[2 + i]);
            if (digit < 0) {
              valid = 0;
              break;
            }
            low = (low << 4) | (unsigned int)digit;
          }
          if (valid && low >= 0xDC00 && low <= 0xDFFF) {
            codepoint = 0x10000 + ((codepoint - 0xD800) << 10) + (low - 0xDC00);
            parser->cursor += 6;
          }
        }
        if (json_append_utf8(&buffer, &length, &capacity, codepoint) != 0) {
          json_set_error(parser, "out of memory");
          free(buffer);
          return NULL;
        }
        break;
      }
      default:
        json_set_error(parser, "invalid escape");
        free(buffer);
        return NULL;
      }
      continue;
    }

    if (c < 0x20) {
      json_set_error(parser, "control character in string");
      free(buffer);
      return NULL;
    }

    if (json_append_utf8(&buffer, &length, &capacity, c) != 0) {
      json_set_error(parser, "out of memory");
      free(buffer);
      return NULL;
    }
    parser->cursor++;
  }

  json_set_error(parser, "unterminated string");
  free(buffer);
  return NULL;
}

static json_value *json_parse_value(json_parser *parser, int depth);

static json_value *json_parse_array(json_parser *parser, int depth) {
  json_value *array = json_new(JSON_ARRAY);
  if (!array) {
    json_set_error(parser, "out of memory");
    return NULL;
  }
  parser->cursor++; /* '[' */
  json_skip_whitespace(parser);

  if (*parser->cursor == ']') {
    parser->cursor++;
    return array;
  }

  for (;;) {
    json_value *item = json_parse_value(parser, depth + 1);
    if (!item) {
      json_free(array);
      return NULL;
    }

    json_value **items =
        realloc(array->value.array.items,
                (array->value.array.length + 1) * sizeof(json_value *));
    if (!items) {
      json_free(item);
      json_free(array);
      json_set_error(parser, "out of memory");
      return NULL;
    }
    array->value.array.items = items;
    array->value.array.items[array->value.array.length++] = item;

    json_skip_whitespace(parser);
    if (*parser->cursor == ',') {
      parser->cursor++;
      json_skip_whitespace(parser);
      continue;
    }
    if (*parser->cursor == ']') {
      parser->cursor++;
      return array;
    }
    json_free(array);
    json_set_error(parser, "expected ',' or ']'");
    return NULL;
  }
}

static json_value *json_parse_object(json_parser *parser, int depth) {
  json_value *object = json_new(JSON_OBJECT);
  if (!object) {
    json_set_error(parser, "out of memory");
    return NULL;
  }
  parser->cursor++; /* '{' */
  json_skip_whitespace(parser);

  if (*parser->cursor == '}') {
    parser->cursor++;
    return object;
  }

  for (;;) {
    char *key;
    json_value *item;
    size_t count;

    if (*parser->cursor != '"') {
      json_free(object);
      json_set_error(parser, "expected object key");
      return NULL;
    }
    key = json_parse_string_raw(parser);
    if (!key) {
      json_free(object);
      return NULL;
    }

    json_skip_whitespace(parser);
    if (*parser->cursor != ':') {
      free(key);
      json_free(object);
      json_set_error(parser, "expected ':'");
      return NULL;
    }
    parser->cursor++;
    json_skip_whitespace(parser);

    item = json_parse_value(parser, depth + 1);
    if (!item) {
      free(key);
      json_free(object);
      return NULL;
    }

    count = object->value.object.length;
    char **keys = realloc(object->value.object.keys,
                          (count + 1) * sizeof(char *));
    if (!keys) {
      free(key);
      json_free(item);
      json_free(object);
      json_set_error(parser, "out of memory");
      return NULL;
    }
    object->value.object.keys = keys;

    json_value **values =
        realloc(object->value.object.values,
                (count + 1) * sizeof(json_value *));
    if (!values) {
      free(key);
      json_free(item);
      json_free(object);
      json_set_error(parser, "out of memory");
      return NULL;
    }
    object->value.object.values = values;
    object->value.object.keys[count] = key;
    object->value.object.values[count] = item;
    object->value.object.length = count + 1;

    json_skip_whitespace(parser);
    if (*parser->cursor == ',') {
      parser->cursor++;
      json_skip_whitespace(parser);
      continue;
    }
    if (*parser->cursor == '}') {
      parser->cursor++;
      return object;
    }
    json_free(object);
    json_set_error(parser, "expected ',' or '}'");
    return NULL;
  }
}

static json_value *json_parse_value(json_parser *parser, int depth) {
  json_value *value;

  if (depth > 64) {
    json_set_error(parser, "nesting too deep");
    return NULL;
  }

  json_skip_whitespace(parser);

  switch (*parser->cursor) {
  case '{':
    return json_parse_object(parser, depth);
  case '[':
    return json_parse_array(parser, depth);
  case '"': {
    char *text = json_parse_string_raw(parser);
    if (!text) {
      return NULL;
    }
    value = json_new(JSON_STRING);
    if (!value) {
      free(text);
      json_set_error(parser, "out of memory");
      return NULL;
    }
    value->value.string = text;
    return value;
  }
  case 't':
    if (strncmp(parser->cursor, "true", 4) == 0) {
      parser->cursor += 4;
      value = json_new(JSON_BOOL);
      if (value) {
        value->value.boolean = 1;
      }
      return value;
    }
    break;
  case 'f':
    if (strncmp(parser->cursor, "false", 5) == 0) {
      parser->cursor += 5;
      value = json_new(JSON_BOOL);
      if (value) {
        value->value.boolean = 0;
      }
      return value;
    }
    break;
  case 'n':
    if (strncmp(parser->cursor, "null", 4) == 0) {
      parser->cursor += 4;
      return json_new(JSON_NULL);
    }
    break;
  default: {
    char *end = NULL;
    errno = 0;
    double number = strtod(parser->cursor, &end);
    if (end != parser->cursor && errno == 0) {
      parser->cursor = end;
      value = json_new(JSON_NUMBER);
      if (value) {
        value->value.number = number;
      }
      return value;
    }
    break;
  }
  }

  json_set_error(parser, "unexpected token");
  return NULL;
}

json_value *json_parse(const char *text, char *err, size_t err_len) {
  json_parser parser;
  json_value *value;

  if (!text) {
    if (err && err_len) {
      snprintf(err, err_len, "empty document");
    }
    return NULL;
  }

  memset(&parser, 0, sizeof(parser));
  parser.start = text;
  parser.cursor = text;
  parser.error = err;
  parser.error_len = err_len;

  value = json_parse_value(&parser, 0);
  if (!value) {
    return NULL;
  }

  json_skip_whitespace(&parser);
  if (*parser.cursor != '\0') {
    json_set_error(&parser, "trailing data");
    json_free(value);
    return NULL;
  }
  return value;
}

json_value *json_parse_file(const char *path, char *err, size_t err_len) {
  FILE *file;
  long size;
  char *buffer;
  json_value *value;

  if (!path) {
    return NULL;
  }

  file = fopen(path, "rb");
  if (!file) {
    if (err && err_len) {
      snprintf(err, err_len, "cannot open %s", path);
    }
    return NULL;
  }

  if (fseek(file, 0, SEEK_END) != 0) {
    fclose(file);
    if (err && err_len) {
      snprintf(err, err_len, "cannot seek %s", path);
    }
    return NULL;
  }
  size = ftell(file);
  if (size < 0 || size > 4 * 1024 * 1024) {
    fclose(file);
    if (err && err_len) {
      snprintf(err, err_len, "config file too large or unreadable");
    }
    return NULL;
  }
  rewind(file);

  buffer = malloc((size_t)size + 1);
  if (!buffer) {
    fclose(file);
    if (err && err_len) {
      snprintf(err, err_len, "out of memory");
    }
    return NULL;
  }

  size_t read = fread(buffer, 1, (size_t)size, file);
  fclose(file);
  buffer[read] = '\0';

  /* Accept a UTF-8 BOM produced by common Windows editors. */
  char *document = buffer;
  if ((unsigned char)document[0] == 0xEF &&
      (unsigned char)document[1] == 0xBB &&
      (unsigned char)document[2] == 0xBF) {
    document += 3;
  }

  value = json_parse(document, err, err_len);
  free(buffer);
  return value;
}

void json_free(json_value *value) {
  if (!value) {
    return;
  }

  switch (value->type) {
  case JSON_STRING:
    free(value->value.string);
    break;
  case JSON_ARRAY:
    for (size_t i = 0; i < value->value.array.length; i++) {
      json_free(value->value.array.items[i]);
    }
    free(value->value.array.items);
    break;
  case JSON_OBJECT:
    for (size_t i = 0; i < value->value.object.length; i++) {
      free(value->value.object.keys[i]);
      json_free(value->value.object.values[i]);
    }
    free(value->value.object.keys);
    free(value->value.object.values);
    break;
  default:
    break;
  }
  free(value);
}

const json_value *json_object_get(const json_value *object, const char *key) {
  if (!object || object->type != JSON_OBJECT || !key) {
    return NULL;
  }
  for (size_t i = 0; i < object->value.object.length; i++) {
    if (strcmp(object->value.object.keys[i], key) == 0) {
      return object->value.object.values[i];
    }
  }
  return NULL;
}

const json_value *json_array_get(const json_value *array, size_t index) {
  if (!array || array->type != JSON_ARRAY || index >= array->value.array.length) {
    return NULL;
  }
  return array->value.array.items[index];
}

size_t json_array_length(const json_value *array) {
  if (!array || array->type != JSON_ARRAY) {
    return 0;
  }
  return array->value.array.length;
}

const char *json_string(const json_value *value, const char *fallback) {
  if (!value || value->type != JSON_STRING) {
    return fallback;
  }
  return value->value.string;
}

int json_integer(const json_value *value, int fallback) {
  if (!value || value->type != JSON_NUMBER) {
    return fallback;
  }
  return (int)value->value.number;
}

double json_number(const json_value *value, double fallback) {
  if (!value || value->type != JSON_NUMBER) {
    return fallback;
  }
  return value->value.number;
}

int json_boolean(const json_value *value, int fallback) {
  if (!value || value->type != JSON_BOOL) {
    return fallback;
  }
  return value->value.boolean;
}

const char *json_object_string(const json_value *object, const char *key,
                               const char *fallback) {
  return json_string(json_object_get(object, key), fallback);
}

int json_object_integer(const json_value *object, const char *key,
                        int fallback) {
  return json_integer(json_object_get(object, key), fallback);
}

double json_object_number(const json_value *object, const char *key,
                          double fallback) {
  return json_number(json_object_get(object, key), fallback);
}

int json_object_boolean(const json_value *object, const char *key,
                        int fallback) {
  return json_boolean(json_object_get(object, key), fallback);
}

size_t json_escape(const char *input, char *output, size_t output_len) {
  size_t written = 0;
  if (!output || output_len == 0) {
    return 0;
  }
  if (!input) {
    input = "";
  }
  for (size_t i = 0; input[i] != '\0' && written + 7 < output_len; i++) {
    unsigned char c = (unsigned char)input[i];
    switch (c) {
    case '"':
      output[written++] = '\\';
      output[written++] = '"';
      break;
    case '\\':
      output[written++] = '\\';
      output[written++] = '\\';
      break;
    case '\b':
      output[written++] = '\\';
      output[written++] = 'b';
      break;
    case '\f':
      output[written++] = '\\';
      output[written++] = 'f';
      break;
    case '\n':
      output[written++] = '\\';
      output[written++] = 'n';
      break;
    case '\r':
      output[written++] = '\\';
      output[written++] = 'r';
      break;
    case '\t':
      output[written++] = '\\';
      output[written++] = 't';
      break;
    default:
      if (c < 0x20) {
        int count = snprintf(output + written, output_len - written, "\\u%04x",
                             c);
        if (count > 0) {
          written += (size_t)count;
        }
      } else {
        output[written++] = (char)c;
      }
      break;
    }
  }
  output[written] = '\0';
  return written;
}
