/* SPDX-License-Identifier: MIT */
#include "../include/dispatcher.h"

#include <stddef.h>
#include <string.h>

#include "../include/platform.h"

const service_definition_t hd_service_definitions[] = {
    {"http", HTTP_PROTOCOL, 8080, 80, TRANSPORT_TCP, "apache",
     run_http_service},
    {"ssh", SSH_PROTOCOL, 2222, 22, TRANSPORT_TCP, "ubuntu", run_ssh_service},
    {"ftp", FTP_PROTOCOL, 2121, 21, TRANSPORT_TCP, "vsftpd", run_ftp_service},
    {"telnet", TELNET_PROTOCOL, 2323, 23, TRANSPORT_TCP, "busybox",
     run_telnet_service},
    {"smtp", SMTP_PROTOCOL, 2525, 25, TRANSPORT_TCP, "postfix",
     run_smtp_service},
    {"pop3", POP3_PROTOCOL, 1100, 110, TRANSPORT_TCP, "dovecot",
     run_pop3_service},
    {"imap", IMAP_PROTOCOL, 1430, 143, TRANSPORT_TCP, "dovecot",
     run_imap_service},
    {"dns", DNS_PROTOCOL, 5354, 53, TRANSPORT_UDP, "bind9", run_dns_service},
    {"dns-tcp", DNS_PROTOCOL, 5354, 53, TRANSPORT_TCP, "bind9",
     run_dns_service},
    {"mysql", MYSQL_PROTOCOL, 13306, 3306, TRANSPORT_TCP, "mysql57",
     run_mysql_service},
    {"postgresql", POSTGRESQL_PROTOCOL, 15432, 5432, TRANSPORT_TCP,
     "postgres14", run_postgresql_service},
    {"redis", REDIS_PROTOCOL, 16379, 6379, TRANSPORT_TCP, "redis6",
     run_redis_service},
    {"questdb", QUESTDB_PROTOCOL, 18812, 8812, TRANSPORT_TCP, "questdb",
     run_questdb_service},
    {"vnc", VNC_PROTOCOL, 5901, 5900, TRANSPORT_TCP, "realvnc",
     run_vnc_service},
    {"socks5", SOCKS5_PROTOCOL, 11080, 1080, TRANSPORT_TCP, "socks5",
     run_socks5_service},
    {"mqtt", MQTT_PROTOCOL, 11883, 1883, TRANSPORT_TCP, "mosquitto",
     run_mqtt_service},
    {"mssql", MSSQL_PROTOCOL, 11433, 1433, TRANSPORT_TCP, "sql2019",
     run_mssql_service},
    {"smb", SMB_PROTOCOL, 14450, 445, TRANSPORT_TCP, "samba4",
     run_smb_service},
    {"memcached", MEMCACHED_PROTOCOL, 21211, 11211, TRANSPORT_TCP,
     "memcached", run_memcached_service},
    {"sip", SIP_PROTOCOL, 15060, 5060, TRANSPORT_UDP, "asterisk",
     run_sip_service},
    {"snmp", SNMP_PROTOCOL, 11161, 161, TRANSPORT_UDP, "net-snmp",
     run_snmp_service},
    {"ntp", NTP_PROTOCOL, 11123, 123, TRANSPORT_UDP, "ntpd", run_ntp_service},
    {"tftp", TFTP_PROTOCOL, 16969, 69, TRANSPORT_UDP, "tftpd", run_tftp_service},
    {"elasticsearch", ELASTICSEARCH_PROTOCOL, 19200, 9200, TRANSPORT_TCP,
     "elastic7", run_http_service},
};

const size_t hd_service_definition_count =
    sizeof(hd_service_definitions) / sizeof(hd_service_definitions[0]);

static const char *service_aliases(const char *name) {
  if (hd_strcasecmp(name, "postgres") == 0) {
    return "postgresql";
  }
  if (hd_strcasecmp(name, "www") == 0 || hd_strcasecmp(name, "web") == 0) {
    return "http";
  }
  if (hd_strcasecmp(name, "es") == 0) {
    return "elasticsearch";
  }
  if (hd_strcasecmp(name, "socks") == 0) {
    return "socks5";
  }
  return name;
}

const service_definition_t *service_definition_find(const char *name) {
  if (!name) {
    return NULL;
  }
  name = service_aliases(name);
  for (size_t i = 0; i < hd_service_definition_count; i++) {
    if (hd_strcasecmp(hd_service_definitions[i].name, name) == 0) {
      return &hd_service_definitions[i];
    }
  }
  return NULL;
}

const char *protocol_display_name(protocol_type protocol) {
  switch (protocol) {
  case HTTP_PROTOCOL:
    return "http";
  case HTTPS_PROTOCOL:
    return "https";
  case FTP_PROTOCOL:
    return "ftp";
  case FTPS_PROTOCOL:
    return "ftps";
  case SSH_PROTOCOL:
    return "ssh";
  case TELNET_PROTOCOL:
    return "telnet";
  case SMTP_PROTOCOL:
    return "smtp";
  case POP3_PROTOCOL:
    return "pop3";
  case IMAP_PROTOCOL:
    return "imap";
  case DNS_PROTOCOL:
    return "dns";
  case MYSQL_PROTOCOL:
    return "mysql";
  case POSTGRESQL_PROTOCOL:
    return "postgresql";
  case REDIS_PROTOCOL:
    return "redis";
  case QUESTDB_PROTOCOL:
    return "questdb";
  case VNC_PROTOCOL:
    return "vnc";
  case SOCKS5_PROTOCOL:
    return "socks5";
  case MQTT_PROTOCOL:
    return "mqtt";
  case MSSQL_PROTOCOL:
    return "mssql";
  case SMB_PROTOCOL:
    return "smb";
  case MEMCACHED_PROTOCOL:
    return "memcached";
  case SIP_PROTOCOL:
    return "sip";
  case SNMP_PROTOCOL:
    return "snmp";
  case NTP_PROTOCOL:
    return "ntp";
  case TFTP_PROTOCOL:
    return "tftp";
  case ELASTICSEARCH_PROTOCOL:
    return "elasticsearch";
  default:
    return "unknown";
  }
}

int protocol_from_name(const char *name) {
  for (size_t i = 0; i < hd_service_definition_count; i++) {
    if (hd_strcasecmp(hd_service_definitions[i].name, name) == 0) {
      return hd_service_definitions[i].protocol;
    }
  }
  return UNKNOWN_PROTOCOL;
}
