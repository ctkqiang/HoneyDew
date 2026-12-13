/* SPDX-License-Identifier: MIT */
#ifndef HONEYDEW_CONNECTION_H
#define HONEYDEW_CONNECTION_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "platform.h"
#include "session.h"
#include "state.h"

typedef struct connection {
  hd_socket_t socket_file_descriptor;
  char remote_ip[INET6_ADDRSTRLEN];
  uint16_t remote_port;
  uint16_t local_port;
  protocol_type protocol;
  state_condition state;
  time_t last_activity;
  unsigned char *tcp_reassembly_buffer;
  size_t buffer_length;
  size_t buffer_capacity;
  hd_mutex_t mutex;
  int is_udp;
  int socket_owned_by_handler;
  struct sockaddr_storage peer;
  socklen_t peer_len;
  char service_name[SESSION_SERVICE_NAME_LEN];
  char persona[SESSION_PERSONA_LEN];
} connection_t;

#endif
