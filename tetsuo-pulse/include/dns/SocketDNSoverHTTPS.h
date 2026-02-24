/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNSOVERHTTPS_INCLUDED
#define SOCKETDNSOVERHTTPS_INCLUDED


#include "core/Arena.h"
#include "core/Except.h"
#include <stddef.h>
#include <stdint.h>

#if SOCKET_HAS_TLS


#define DOH_DEFAULT_PATH "/dns-query"


#define DOH_QUERY_TIMEOUT_MS 5000


#define DOH_CONNECT_TIMEOUT_MS 10000


#define DOH_MAX_SERVERS 8


#define DOH_MAX_PENDING_QUERIES 100


#define DOH_MAX_SERVER_URL_LENGTH 512


#define DOH_ERROR_SUCCESS 0
#define DOH_ERROR_TIMEOUT -1
#define DOH_ERROR_CANCELLED -2
#define DOH_ERROR_NETWORK -3
#define DOH_ERROR_TLS -4
#define DOH_ERROR_HTTP -5
#define DOH_ERROR_INVALID -6
#define DOH_ERROR_NO_SERVER -7
#define DOH_ERROR_CONTENT_TYPE -8
#define DOH_ERROR_FORMERR -9
#define DOH_ERROR_SERVFAIL -10
#define DOH_ERROR_NXDOMAIN -11
#define DOH_ERROR_REFUSED -12


typedef enum
{


  DOH_METHOD_POST = 0,


  DOH_METHOD_GET = 1

} SocketDNSoverHTTPS_Method;


extern const Except_T SocketDNSoverHTTPS_Failed;

#define T SocketDNSoverHTTPS_T
typedef struct T *T;


typedef struct SocketDNSoverHTTPS_Query *SocketDNSoverHTTPS_Query_T;


typedef void (*SocketDNSoverHTTPS_Callback) (SocketDNSoverHTTPS_Query_T query,
                                             const unsigned char *response,
                                             size_t len,
                                             int error,
                                             void *userdata);


typedef struct
{
  const char *url;
  SocketDNSoverHTTPS_Method method;
  int prefer_http2;
  int timeout_ms;

} SocketDNSoverHTTPS_Config;


typedef struct
{
  uint64_t queries_sent;
  uint64_t queries_completed;
  uint64_t queries_failed;
  uint64_t http2_requests;
  uint64_t http1_requests;
  uint64_t bytes_sent;
  uint64_t bytes_received;
} SocketDNSoverHTTPS_Stats;


extern T SocketDNSoverHTTPS_new (Arena_T arena);


extern void SocketDNSoverHTTPS_free (T *transport);


extern int
SocketDNSoverHTTPS_configure (T transport,
                              const SocketDNSoverHTTPS_Config *config);


extern int SocketDNSoverHTTPS_add_server (T transport, const char *server_name);


extern void SocketDNSoverHTTPS_clear_servers (T transport);


extern int SocketDNSoverHTTPS_server_count (T transport);


extern SocketDNSoverHTTPS_Query_T
SocketDNSoverHTTPS_query (T transport,
                          const unsigned char *query,
                          size_t len,
                          SocketDNSoverHTTPS_Callback callback,
                          void *userdata);


extern int
SocketDNSoverHTTPS_cancel (T transport, SocketDNSoverHTTPS_Query_T query);


extern uint16_t SocketDNSoverHTTPS_query_id (SocketDNSoverHTTPS_Query_T query);


extern int SocketDNSoverHTTPS_process (T transport, int timeout_ms);


extern int SocketDNSoverHTTPS_pending_count (T transport);


extern void
SocketDNSoverHTTPS_stats (T transport, SocketDNSoverHTTPS_Stats *stats);


extern const char *SocketDNSoverHTTPS_strerror (int error);


#undef T

#endif

#endif
