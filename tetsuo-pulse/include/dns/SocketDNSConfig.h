/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNSCONFIG_INCLUDED
#define SOCKETDNSCONFIG_INCLUDED


#include "core/Arena.h"
#include "dns/SocketDNSDeadServer.h"
#include <stddef.h>


#define DNS_CONFIG_MAX_NAMESERVERS 3


#define DNS_CONFIG_MAX_SEARCH_DOMAINS 6


#define DNS_CONFIG_MAX_DOMAIN_LEN 255


#define DNS_CONFIG_MAX_SEARCH_LEN 256


#define DNS_CONFIG_MAX_LINE_LEN 1024


#define DNS_CONFIG_DEFAULT_TIMEOUT 5


#define DNS_CONFIG_MAX_TIMEOUT 30


#define DNS_CONFIG_DEFAULT_ATTEMPTS 2


#define DNS_CONFIG_MAX_ATTEMPTS 5


#define DNS_CONFIG_DEFAULT_NDOTS 1


#define DNS_CONFIG_MAX_NDOTS 15


#define DNS_CONFIG_MAX_LINE_LEN 1024


#define DNS_CONFIG_DEFAULT_PATH "/etc/resolv.conf"


#define DNS_CONFIG_FALLBACK_NAMESERVER "127.0.0.53"


#define DNS_CONFIG_FALLBACK_NAMESERVER_ALT "127.0.0.1"


#define DNS_CONFIG_MAX_ADDRESS_LEN 64


typedef enum
{
  DNS_CONFIG_OPT_NONE = 0,
  DNS_CONFIG_OPT_ROTATE = 1,
  DNS_CONFIG_OPT_EDNS0 = 2,
  DNS_CONFIG_OPT_USE_VC = 4,
  DNS_CONFIG_OPT_TRUST_AD = 8,
  DNS_CONFIG_OPT_NO_AAAA = 16
} SocketDNSConfig_Options;


typedef struct
{
  char address[DNS_ADDR_STR_MAX];
  int family;
} SocketDNSConfig_Nameserver;


typedef struct
{
  SocketDNSConfig_Nameserver nameservers[DNS_CONFIG_MAX_NAMESERVERS];
  int nameserver_count;

  char search[DNS_CONFIG_MAX_SEARCH_DOMAINS][DNS_CONFIG_MAX_DOMAIN_LEN + 1];
  int search_count;

  int timeout_secs;
  int attempts;
  int ndots;
  unsigned int opts;

  char local_domain[DNS_CONFIG_MAX_DOMAIN_LEN + 1];
} SocketDNSConfig_T;


extern void SocketDNSConfig_init (SocketDNSConfig_T *config);


extern int SocketDNSConfig_load (SocketDNSConfig_T *config);


extern int
SocketDNSConfig_load_file (SocketDNSConfig_T *config, const char *path);


extern int
SocketDNSConfig_parse (SocketDNSConfig_T *config, const char *content);


extern int
SocketDNSConfig_add_nameserver (SocketDNSConfig_T *config, const char *address);


extern int
SocketDNSConfig_add_search (SocketDNSConfig_T *config, const char *domain);


extern int SocketDNSConfig_has_rotate (const SocketDNSConfig_T *config);


extern int SocketDNSConfig_has_edns0 (const SocketDNSConfig_T *config);


extern int SocketDNSConfig_use_tcp (const SocketDNSConfig_T *config);


extern const char *
SocketDNSConfig_local_domain (const SocketDNSConfig_T *config);

#ifndef NDEBUG


extern void SocketDNSConfig_dump (const SocketDNSConfig_T *config);
#endif


#endif
