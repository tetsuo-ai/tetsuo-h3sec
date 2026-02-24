/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETPROXY_INCLUDED
#define SOCKETPROXY_INCLUDED

#include <stddef.h>

#include "core/Arena.h"
#include "core/Except.h"
#include "dns/SocketDNSResolver.h"
#include "poll/SocketPoll.h"
#include "socket/Socket.h"


#if SOCKET_HAS_TLS
#include "tls/SocketTLSContext.h"
#else
typedef struct SocketTLSContext_T *SocketTLSContext_T;
#endif


struct SocketHTTP_Headers;
typedef struct SocketHTTP_Headers *SocketHTTP_Headers_T;


#define T SocketProxy_Conn_T
typedef struct T *T;


extern const Except_T SocketProxy_Failed;


#ifndef SOCKET_PROXY_DEFAULT_CONNECT_TIMEOUT_MS
#define SOCKET_PROXY_DEFAULT_CONNECT_TIMEOUT_MS 30000
#endif


#ifndef SOCKET_PROXY_DEFAULT_HANDSHAKE_TIMEOUT_MS
#define SOCKET_PROXY_DEFAULT_HANDSHAKE_TIMEOUT_MS 30000
#endif


#ifndef SOCKET_PROXY_MAX_HOSTNAME_LEN
#define SOCKET_PROXY_MAX_HOSTNAME_LEN 255
#endif


#ifndef SOCKET_PROXY_MAX_USERNAME_LEN
#define SOCKET_PROXY_MAX_USERNAME_LEN 255
#endif


#ifndef SOCKET_PROXY_MAX_PASSWORD_LEN
#define SOCKET_PROXY_MAX_PASSWORD_LEN 255
#endif


#ifndef SOCKET_PROXY_MAX_USERINFO_LEN
#define SOCKET_PROXY_MAX_USERINFO_LEN 512
#endif


#ifndef SOCKET_PROXY_DEFAULT_SOCKS_PORT
#define SOCKET_PROXY_DEFAULT_SOCKS_PORT 1080
#endif


#ifndef SOCKET_PROXY_DEFAULT_HTTP_PORT
#define SOCKET_PROXY_DEFAULT_HTTP_PORT 8080
#endif


#ifndef SOCKET_PROXY_DEFAULT_HTTPS_PORT
#define SOCKET_PROXY_DEFAULT_HTTPS_PORT 8080
#endif


typedef enum
{
  SOCKET_PROXY_NONE = 0,
  SOCKET_PROXY_HTTP,

  SOCKET_PROXY_HTTPS,

  SOCKET_PROXY_SOCKS4,
  SOCKET_PROXY_SOCKS4A,

  SOCKET_PROXY_SOCKS5,

  SOCKET_PROXY_SOCKS5H

} SocketProxyType;


typedef enum
{
  PROXY_OK = 0,
  PROXY_IN_PROGRESS,
  PROXY_ERROR,
  PROXY_ERROR_CONNECT,
  PROXY_ERROR_AUTH_REQUIRED,

  PROXY_ERROR_AUTH_FAILED,
  PROXY_ERROR_FORBIDDEN,
  PROXY_ERROR_HOST_UNREACHABLE,

  PROXY_ERROR_NETWORK_UNREACHABLE,

  PROXY_ERROR_CONNECTION_REFUSED,

  PROXY_ERROR_TTL_EXPIRED,

  PROXY_ERROR_PROTOCOL,
  PROXY_ERROR_UNSUPPORTED,

  PROXY_ERROR_TIMEOUT,
  PROXY_ERROR_CANCELLED
} SocketProxy_Result;


typedef enum
{
  PROXY_STATE_IDLE = 0,
  PROXY_STATE_CONNECTING_PROXY,

  PROXY_STATE_TLS_TO_PROXY,
  PROXY_STATE_HANDSHAKE_SEND,

  PROXY_STATE_HANDSHAKE_RECV,
  PROXY_STATE_AUTH_SEND,
  PROXY_STATE_AUTH_RECV,
  PROXY_STATE_CONNECTED,

  PROXY_STATE_FAILED,
  PROXY_STATE_CANCELLED
} SocketProxy_State;


typedef struct SocketProxy_Config
{
  SocketProxyType type;


  const char *host;

  int port;


  const char *username;

  const char *password;


  SocketHTTP_Headers_T extra_headers;


#if SOCKET_HAS_TLS

  SocketTLSContext_T tls_ctx;

#endif


  int connect_timeout_ms;

  int handshake_timeout_ms;

} SocketProxy_Config;


extern void SocketProxy_config_defaults (SocketProxy_Config *config);


extern int SocketProxy_parse_url (const char *url,
                                  SocketProxy_Config *config,
                                  Arena_T arena);


extern Socket_T SocketProxy_connect (const SocketProxy_Config *proxy,
                                     const char *target_host,
                                     int target_port);


extern SocketProxy_Result SocketProxy_tunnel (Socket_T socket,
                                              const SocketProxy_Config *proxy,
                                              const char *target_host,
                                              int target_port,
                                              Arena_T arena);


extern T SocketProxy_Conn_start (SocketDNSResolver_T resolver,
                                 SocketPoll_T poll,
                                 const SocketProxy_Config *proxy,
                                 const char *target_host,
                                 int target_port);


extern T SocketProxy_Conn_new (const SocketProxy_Config *proxy,
                               const char *target_host,
                               int target_port);


extern int SocketProxy_Conn_poll (T conn);


extern void SocketProxy_Conn_process (T conn);


extern Socket_T SocketProxy_Conn_socket (T conn);


extern void SocketProxy_Conn_cancel (T conn);


extern void SocketProxy_Conn_free (T *conn);


extern SocketProxy_State SocketProxy_Conn_state (T conn);


extern SocketProxy_Result SocketProxy_Conn_result (T conn);


extern const char *SocketProxy_Conn_error (T conn);


extern int SocketProxy_Conn_fd (T conn);


extern unsigned SocketProxy_Conn_events (T conn);


extern int SocketProxy_Conn_next_timeout_ms (T conn);


extern const char *SocketProxy_result_string (SocketProxy_Result result);


extern const char *SocketProxy_state_string (SocketProxy_State state);


extern const char *SocketProxy_type_string (SocketProxyType type);

#undef T


#endif
