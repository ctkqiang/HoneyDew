/* SPDX-License-Identifier: MIT */
#ifndef HONEYDEW_DISPATCHER_H
#define HONEYDEW_DISPATCHER_H

#include <stddef.h>

#include "connection.h"

typedef void (*service_handler_t)(connection_t *conn);

typedef struct {
  const char *name;
  protocol_type protocol;
  int default_port;
  int production_port;
  int transport; /* transport_type */
  const char *default_persona;
  service_handler_t handler;
} service_definition_t;

extern const service_definition_t hd_service_definitions[];
extern const size_t hd_service_definition_count;

const service_definition_t *service_definition_find(const char *name);
const char *protocol_display_name(protocol_type protocol);
int protocol_from_name(const char *name);

int ssh_honeypot_prepare_key(const char *path);

void run_http_service(connection_t *conn);
void run_ssh_service(connection_t *conn);
void run_ftp_service(connection_t *conn);
void run_telnet_service(connection_t *conn);
void run_smtp_service(connection_t *conn);
void run_pop3_service(connection_t *conn);
void run_imap_service(connection_t *conn);
void run_dns_service(connection_t *conn);
void run_mysql_service(connection_t *conn);
void run_postgresql_service(connection_t *conn);
void run_redis_service(connection_t *conn);
void run_questdb_service(connection_t *conn);
void run_vnc_service(connection_t *conn);
void run_socks5_service(connection_t *conn);
void run_mqtt_service(connection_t *conn);
void run_mssql_service(connection_t *conn);
void run_smb_service(connection_t *conn);
void run_memcached_service(connection_t *conn);
void run_sip_service(connection_t *conn);
void run_snmp_service(connection_t *conn);
void run_ntp_service(connection_t *conn);
void run_tftp_service(connection_t *conn);

#endif
