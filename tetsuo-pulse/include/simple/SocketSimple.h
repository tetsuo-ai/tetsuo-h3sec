/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_INCLUDED
#define SOCKETSIMPLE_INCLUDED


#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C"
{
#endif


  typedef enum
  {
    SOCKET_SIMPLE_OK = 0,


    SOCKET_SIMPLE_ERR_SOCKET,
    SOCKET_SIMPLE_ERR_CONNECT,
    SOCKET_SIMPLE_ERR_BIND,
    SOCKET_SIMPLE_ERR_LISTEN,
    SOCKET_SIMPLE_ERR_ACCEPT,
    SOCKET_SIMPLE_ERR_SEND,
    SOCKET_SIMPLE_ERR_RECV,
    SOCKET_SIMPLE_ERR_CLOSED,
    SOCKET_SIMPLE_ERR_TIMEOUT,


    SOCKET_SIMPLE_ERR_DNS,


    SOCKET_SIMPLE_ERR_TLS,
    SOCKET_SIMPLE_ERR_TLS_HANDSHAKE,
    SOCKET_SIMPLE_ERR_TLS_VERIFY,


    SOCKET_SIMPLE_ERR_HTTP,
    SOCKET_SIMPLE_ERR_HTTP_PARSE,


    SOCKET_SIMPLE_ERR_WS,
    SOCKET_SIMPLE_ERR_WS_PROTOCOL,
    SOCKET_SIMPLE_ERR_WS_CLOSED,


    SOCKET_SIMPLE_ERR_MEMORY,
    SOCKET_SIMPLE_ERR_INVALID_ARG,
    SOCKET_SIMPLE_ERR_UNSUPPORTED,
    SOCKET_SIMPLE_ERR_IO,


    SOCKET_SIMPLE_ERR_POOL,
    SOCKET_SIMPLE_ERR_POLL,
    SOCKET_SIMPLE_ERR_POOL_FULL,
    SOCKET_SIMPLE_ERR_POOL_DRAINING,


    SOCKET_SIMPLE_ERR_PROXY,
    SOCKET_SIMPLE_ERR_PROXY_AUTH,
    SOCKET_SIMPLE_ERR_PROXY_DENIED,


    SOCKET_SIMPLE_ERR_SERVER,


    SOCKET_SIMPLE_ERR_RATELIMIT,


    SOCKET_SIMPLE_ERR_SECURITY,


    SOCKET_SIMPLE_ERR_ASYNC
  } SocketSimple_ErrorCode;


  extern const char *Socket_simple_error (void);


  extern int Socket_simple_errno (void);


  extern SocketSimple_ErrorCode Socket_simple_code (void);


  extern int Socket_simple_is_retryable (void);


  extern void Socket_simple_clear_error (void);


#include "SocketSimple-tcp.h"
#include "SocketSimple-tls.h"
#include "SocketSimple-dtls.h"
#include "SocketSimple-dns.h"


#include "SocketSimple-http.h"
#include "SocketSimple-ws.h"


#include "SocketSimple-pool.h"
#include "SocketSimple-poll.h"
#include "SocketSimple-timer.h"
#include "SocketSimple-proxy.h"
#include "SocketSimple-ratelimit.h"
#include "SocketSimple-buf.h"


#include "SocketSimple-happyeyeballs.h"
#include "SocketSimple-reconnect.h"


#include "SocketSimple-http-server.h"


#include "SocketSimple-security.h"


#include "SocketSimple-async.h"

#ifdef __cplusplus
}
#endif

#endif
