/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNSOVERTLS_INCLUDED
#define SOCKETDNSOVERTLS_INCLUDED


#include "core/Arena.h"
#include "core/Except.h"
#include <stddef.h>
#include <stdint.h>

#if SOCKET_HAS_TLS


#define DOT_PORT 853


#define DOT_HANDSHAKE_TIMEOUT_MS 5000


#define DOT_DEFAULT_QUERY_TIMEOUT_MS 5000


#define DOT_IDLE_TIMEOUT_MS 120000


#define DOT_MAX_CONNECTIONS 8


#define DOT_MAX_PENDING_QUERIES 100


#define DOT_ERROR_SUCCESS 0
#define DOT_ERROR_TIMEOUT -1
#define DOT_ERROR_CANCELLED -2
#define DOT_ERROR_NETWORK -3
#define DOT_ERROR_TLS_HANDSHAKE -4
#define DOT_ERROR_TLS_VERIFY -5
#define DOT_ERROR_TLS_IO -6
#define DOT_ERROR_INVALID -7
#define DOT_ERROR_NO_SERVER -8
#define DOT_ERROR_FORMERR -9
#define DOT_ERROR_SERVFAIL -10
#define DOT_ERROR_NXDOMAIN -11
#define DOT_ERROR_REFUSED -12
#define DOT_ERROR_SPKI_MISMATCH -13


typedef enum
{


  DOT_MODE_OPPORTUNISTIC = 0,


  DOT_MODE_STRICT = 1

} SocketDNSoverTLS_Mode;


extern const Except_T SocketDNSoverTLS_Failed;

#define T SocketDNSoverTLS_T
typedef struct T *T;


typedef struct SocketDNSoverTLS_Query *SocketDNSoverTLS_Query_T;


typedef void (*SocketDNSoverTLS_Callback) (SocketDNSoverTLS_Query_T query,
                                           const unsigned char *response,
                                           size_t len,
                                           int error,
                                           void *userdata);


typedef struct
{
  const char *server_address;
  int port;
  const char *server_name;
  SocketDNSoverTLS_Mode mode;


  const char *spki_pin;


  const char *spki_pin_backup;

} SocketDNSoverTLS_Config;


typedef struct
{
  uint64_t queries_sent;
  uint64_t queries_completed;
  uint64_t queries_failed;
  uint64_t connections_opened;
  uint64_t connections_reused;
  uint64_t handshake_failures;
  uint64_t verify_failures;
  uint64_t bytes_sent;
  uint64_t bytes_received;
} SocketDNSoverTLS_Stats;


extern T SocketDNSoverTLS_new (Arena_T arena);


extern void SocketDNSoverTLS_free (T *transport);


extern int
SocketDNSoverTLS_configure (T transport, const SocketDNSoverTLS_Config *config);


extern int SocketDNSoverTLS_add_server (T transport,
                                        const char *server_name,
                                        SocketDNSoverTLS_Mode mode);


extern void SocketDNSoverTLS_clear_servers (T transport);


extern int SocketDNSoverTLS_server_count (T transport);


extern SocketDNSoverTLS_Query_T
SocketDNSoverTLS_query (T transport,
                        const unsigned char *query,
                        size_t len,
                        SocketDNSoverTLS_Callback callback,
                        void *userdata);


extern int
SocketDNSoverTLS_cancel (T transport, SocketDNSoverTLS_Query_T query);


extern uint16_t SocketDNSoverTLS_query_id (SocketDNSoverTLS_Query_T query);


extern int SocketDNSoverTLS_process (T transport, int timeout_ms);


extern int SocketDNSoverTLS_fd (T transport);


extern int SocketDNSoverTLS_pending_count (T transport);


extern void SocketDNSoverTLS_close_all (T transport);


extern int SocketDNSoverTLS_is_connected (T transport);


extern void SocketDNSoverTLS_stats (T transport, SocketDNSoverTLS_Stats *stats);


extern const char *SocketDNSoverTLS_strerror (int error);


#undef T

#endif

#endif
