/* SPDX-License-Identifier: MIT */
#ifndef HONEYDEW_SESSION_H
#define HONEYDEW_SESSION_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "platform.h"

#define SESSION_TABLE_SIZE 0x0100
#define SESSION_SERVICE_NAME_LEN 24
#define SESSION_PERSONA_LEN 48

typedef enum {
  UNKNOWN_PROTOCOL = 0,
  HTTP_PROTOCOL,
  HTTPS_PROTOCOL,
  FTP_PROTOCOL,
  FTPS_PROTOCOL,
  SSH_PROTOCOL,
  TELNET_PROTOCOL,
  SMTP_PROTOCOL,
  POP3_PROTOCOL,
  IMAP_PROTOCOL,
  DNS_PROTOCOL,
  MYSQL_PROTOCOL,
  POSTGRESQL_PROTOCOL,
  REDIS_PROTOCOL,
  QUESTDB_PROTOCOL,
  VNC_PROTOCOL,
  SOCKS5_PROTOCOL,
  MQTT_PROTOCOL,
  MSSQL_PROTOCOL,
  SMB_PROTOCOL,
  MEMCACHED_PROTOCOL,
  SIP_PROTOCOL,
  SNMP_PROTOCOL,
  NTP_PROTOCOL,
  TFTP_PROTOCOL,
  ELASTICSEARCH_PROTOCOL
} protocol_type;

typedef enum { TRANSPORT_TCP = 0, TRANSPORT_UDP = 1 } transport_type;

struct connection;

typedef struct session_node {
  struct connection *connection;
  struct session_node *next;
} session_node_t;

typedef struct {
  session_node_t *session_bucket[SESSION_TABLE_SIZE];
  hd_mutex_t lock;
} session_table_t;

session_table_t *session_table_create(void);
void session_table_destroy(session_table_t *table);
void session_table_add(session_table_t *table, struct connection *conn);
struct connection *session_table_get(session_table_t *table,
                                     hd_socket_t socket_fd);
void session_table_remove(session_table_t *table, hd_socket_t socket_fd);
void session_table_shutdown_all(session_table_t *table);

struct connection *connection_create(hd_socket_t socket_fd, const char *ip,
                                     uint16_t peer_port, uint16_t local_port,
                                     protocol_type protocol,
                                     const char *service_name,
                                     const char *persona, int is_udp);
void connection_destroy(struct connection *conn);

void connection_append_data(struct connection *conn, const unsigned char *data,
                            size_t len);
void connection_consume_buffer(struct connection *conn, size_t length);

#endif
