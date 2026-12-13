/* SPDX-License-Identifier: MIT */
#include "../include/session.h"

#include "../include/connection.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

static unsigned int hash_socket(hd_socket_t socket_fd) {
  uintptr_t value = (uintptr_t)socket_fd;
  return (unsigned int)(value % SESSION_TABLE_SIZE);
}

session_table_t *session_table_create(void) {
  session_table_t *table = calloc(1, sizeof(*table));
  if (!table) {
    return NULL;
  }
  hd_mutex_init(&table->lock);
  return table;
}

void session_table_destroy(session_table_t *table) {
  if (!table) {
    return;
  }
  hd_mutex_lock(&table->lock);
  for (int i = 0; i < SESSION_TABLE_SIZE; i++) {
    session_node_t *node = table->session_bucket[i];
    while (node) {
      session_node_t *next = node->next;
      connection_destroy(node->connection);
      free(node);
      node = next;
    }
  }
  hd_mutex_unlock(&table->lock);
  hd_mutex_destroy(&table->lock);
  free(table);
}

void session_table_add(session_table_t *table, connection_t *connection) {
  unsigned int index = hash_socket(connection->socket_file_descriptor);
  session_node_t *node = malloc(sizeof(*node));
  if (!node) {
    return;
  }
  node->connection = connection;
  hd_mutex_lock(&table->lock);
  node->next = table->session_bucket[index];
  table->session_bucket[index] = node;
  hd_mutex_unlock(&table->lock);
}

connection_t *session_table_get(session_table_t *table,
                                hd_socket_t socket_fd) {
  unsigned int index = hash_socket(socket_fd);
  hd_mutex_lock(&table->lock);
  session_node_t *node = table->session_bucket[index];
  while (node) {
    if (node->connection->socket_file_descriptor == socket_fd) {
      hd_mutex_unlock(&table->lock);
      return node->connection;
    }
    node = node->next;
  }
  hd_mutex_unlock(&table->lock);
  return NULL;
}

void session_table_remove(session_table_t *table, hd_socket_t socket_fd) {
  unsigned int index = hash_socket(socket_fd);
  hd_mutex_lock(&table->lock);
  session_node_t **previous = &table->session_bucket[index];
  session_node_t *node = table->session_bucket[index];
  while (node) {
    if (node->connection->socket_file_descriptor == socket_fd) {
      *previous = node->next;
      connection_destroy(node->connection);
      free(node);
      break;
    }
    previous = &node->next;
    node = node->next;
  }
  hd_mutex_unlock(&table->lock);
}

connection_t *connection_create(hd_socket_t socket_fd, const char *ip,
                                uint16_t peer_port, uint16_t local_port,
                                protocol_type protocol,
                                const char *service_name, const char *persona,
                                int is_udp) {
  connection_t *connection = calloc(1, sizeof(*connection));
  if (!connection) {
    return NULL;
  }
  connection->socket_file_descriptor = socket_fd;
  snprintf(connection->remote_ip, sizeof(connection->remote_ip), "%s",
           ip ? ip : "");
  connection->remote_port = peer_port;
  connection->local_port = local_port;
  connection->protocol = protocol;
  connection->state = RUNNING_STATE;
  connection->last_activity = time(NULL);
  connection->is_udp = is_udp;
  snprintf(connection->service_name, sizeof(connection->service_name), "%s",
           service_name ? service_name : "");
  snprintf(connection->persona, sizeof(connection->persona), "%s",
           persona ? persona : "");
  hd_mutex_init(&connection->mutex);
  return connection;
}

void connection_destroy(connection_t *connection) {
  if (!connection) {
    return;
  }
  hd_mutex_destroy(&connection->mutex);
  free(connection->tcp_reassembly_buffer);
  free(connection);
}

void connection_append_data(connection_t *connection, const unsigned char *data,
                            size_t length) {
  if (!connection || !data || length == 0) {
    return;
  }
  hd_mutex_lock(&connection->mutex);
  if (connection->buffer_length + length > connection->buffer_capacity) {
    size_t capacity = connection->buffer_capacity ? connection->buffer_capacity
                                                  : 4096;
    while (connection->buffer_length + length > capacity) {
      capacity *= 2;
    }
    unsigned char *resized =
        realloc(connection->tcp_reassembly_buffer, capacity);
    if (!resized) {
      hd_mutex_unlock(&connection->mutex);
      return;
    }
    connection->tcp_reassembly_buffer = resized;
    connection->buffer_capacity = capacity;
  }
  memcpy(connection->tcp_reassembly_buffer + connection->buffer_length, data,
         length);
  connection->buffer_length += length;
  hd_mutex_unlock(&connection->mutex);
}

void connection_consume_buffer(connection_t *connection, size_t length) {
  if (!connection) {
    return;
  }
  hd_mutex_lock(&connection->mutex);
  if (length >= connection->buffer_length) {
    connection->buffer_length = 0;
  } else {
    memmove(connection->tcp_reassembly_buffer,
            connection->tcp_reassembly_buffer + length,
            connection->buffer_length - length);
    connection->buffer_length -= length;
  }
  hd_mutex_unlock(&connection->mutex);
}

void session_table_shutdown_all(session_table_t *table) {
  if (!table) {
    return;
  }
  hd_mutex_lock(&table->lock);
  for (int i = 0; i < SESSION_TABLE_SIZE; i++) {
    for (session_node_t *node = table->session_bucket[i]; node;
         node = node->next) {
      if (node->connection &&
          hd_socket_valid(node->connection->socket_file_descriptor)) {
#if defined(_WIN32)
        shutdown(node->connection->socket_file_descriptor, SD_BOTH);
#else
        shutdown(node->connection->socket_file_descriptor, SHUT_RDWR);
#endif
      }
    }
  }
  hd_mutex_unlock(&table->lock);
}
