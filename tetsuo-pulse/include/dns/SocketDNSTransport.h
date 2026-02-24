/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNSTRANSPORT_INCLUDED
#define SOCKETDNSTRANSPORT_INCLUDED


#include "core/Arena.h"
#include "core/Except.h"
#include "dns/SocketDNSDeadServer.h"
#include "dns/SocketDNSWire.h"
#include "poll/SocketPoll.h"
#include <stddef.h>
#include <stdint.h>


#define DNS_UDP_MAX_SIZE 512


#define DNS_PORT 53


#define DNS_RETRY_INITIAL_MS 2000


#define DNS_RETRY_MAX_MS 5000


#define DNS_RETRY_MAX_ATTEMPTS 3


#define DNS_MAX_NAMESERVERS 8


#define DNS_MAX_PENDING_QUERIES 1000


#define DNS_TCP_MAX_SIZE 65535


#define DNS_TCP_CONNECT_TIMEOUT_MS 5000


#define DNS_TCP_IDLE_TIMEOUT_MS 120000


#define DNS_ERROR_SUCCESS 0
#define DNS_ERROR_TIMEOUT -1
#define DNS_ERROR_TRUNCATED -2
#define DNS_ERROR_CANCELLED -3
#define DNS_ERROR_NETWORK -4
#define DNS_ERROR_INVALID -5
#define DNS_ERROR_FORMERR -6
#define DNS_ERROR_SERVFAIL -7
#define DNS_ERROR_NXDOMAIN -8
#define DNS_ERROR_REFUSED -9
#define DNS_ERROR_NONS -10
#define DNS_ERROR_CONNFAIL -11


extern const Except_T SocketDNSTransport_Failed;

#define T SocketDNSTransport_T
typedef struct T *T;


typedef struct SocketDNSQuery *SocketDNSQuery_T;


typedef void (*SocketDNSTransport_Callback) (SocketDNSQuery_T query,
                                             const unsigned char *response,
                                             size_t len,
                                             int error,
                                             void *userdata);


typedef struct
{
  char address[DNS_ADDR_STR_MAX];
  int port;
  int family;
} SocketDNS_Nameserver;


typedef struct
{
  int initial_timeout_ms;
  int max_timeout_ms;
  int max_retries;
  int rotate_nameservers;

} SocketDNSTransport_Config;


extern T SocketDNSTransport_new (Arena_T arena, SocketPoll_T poll);


extern void SocketDNSTransport_free (T *transport);


extern int
SocketDNSTransport_add_nameserver (T transport, const char *address, int port);


extern void SocketDNSTransport_clear_nameservers (T transport);


extern int SocketDNSTransport_nameserver_count (T transport);


extern void
SocketDNSTransport_configure (T transport,
                              const SocketDNSTransport_Config *config);


extern void
SocketDNSTransport_set_dead_server_tracker (T transport,
                                            SocketDNSDeadServer_T tracker);


extern SocketDNSDeadServer_T
SocketDNSTransport_get_dead_server_tracker (T transport);


extern SocketDNSQuery_T
SocketDNSTransport_query_udp (T transport,
                              const unsigned char *query,
                              size_t len,
                              SocketDNSTransport_Callback callback,
                              void *userdata);


extern SocketDNSQuery_T
SocketDNSTransport_query_tcp (T transport,
                              const unsigned char *query,
                              size_t len,
                              SocketDNSTransport_Callback callback,
                              void *userdata);


extern void SocketDNSTransport_tcp_close_all (T transport);


extern int SocketDNSTransport_tcp_fd (T transport, int ns_index);


extern int SocketDNSTransport_cancel (T transport, SocketDNSQuery_T query);


extern int SocketDNSTransport_process (T transport, int timeout_ms);


extern uint16_t SocketDNSQuery_get_id (SocketDNSQuery_T query);


extern int SocketDNSQuery_get_retry_count (SocketDNSQuery_T query);


extern int SocketDNSTransport_is_pending (T transport, SocketDNSQuery_T query);


extern int SocketDNSTransport_fd_v4 (T transport);


extern int SocketDNSTransport_fd_v6 (T transport);


extern int SocketDNSTransport_pending_count (T transport);


extern const char *SocketDNSTransport_strerror (int error);


#undef T

#endif
