/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETPROXY_PRIVATE_INCLUDED
#define SOCKETPROXY_PRIVATE_INCLUDED

#include "core/Arena.h"
#include "core/SocketUtil.h"
#include "dns/SocketDNSResolver.h"
#include "http/SocketHTTP1.h"
#include "poll/SocketPoll.h"
#include "socket/Socket.h"
#include "socket/SocketBuf.h"
#include "socket/SocketHappyEyeballs.h"
#include "socket/SocketProxy.h"

#include <stdint.h>
#include <time.h>


#ifndef SOCKET_PROXY_ERROR_BUFSIZE
#define SOCKET_PROXY_ERROR_BUFSIZE 256
#endif


#ifndef SOCKET_PROXY_BUFFER_SIZE
#define SOCKET_PROXY_BUFFER_SIZE 65536
#endif


#ifndef SOCKET_PROXY_MAX_URL_LEN
#define SOCKET_PROXY_MAX_URL_LEN 2048
#endif


#ifndef SOCKET_PROXY_STATIC_BUFFER_SIZE
#define SOCKET_PROXY_STATIC_BUFFER_SIZE 1024
#endif


#define SOCKET_PROXY_MS_PER_SEC 1000


#define SOCKET_PROXY_NS_PER_MS 1000000LL


#ifndef SOCKET_PROXY_DEFAULT_POLL_TIMEOUT_MS
#define SOCKET_PROXY_DEFAULT_POLL_TIMEOUT_MS 1000
#endif


#define SOCKS4_VERSION 4


#define SOCKS4_CMD_CONNECT 1


#define SOCKS4_REPLY_GRANTED 90
#define SOCKS4_REPLY_REJECTED 91
#define SOCKS4_REPLY_NO_IDENTD 92
#define SOCKS4_REPLY_IDENTD_MISMATCH 93


#define SOCKS4_ERROR_MSG_REQUEST_TOO_LARGE "Request too large"


#define SOCKS5_VERSION 5


#define SOCKS5_AUTH_VERSION 1


#define SOCKS5_AUTH_NONE 0x00
#define SOCKS5_AUTH_GSSAPI 0x01
#define SOCKS5_AUTH_PASSWORD 0x02
#define SOCKS5_AUTH_NO_ACCEPTABLE 0xFF


#define SOCKS5_CMD_CONNECT 0x01
#define SOCKS5_CMD_BIND 0x02
#define SOCKS5_CMD_UDP_ASSOCIATE 0x03


#define SOCKS5_ATYP_IPV4 0x01
#define SOCKS5_ATYP_DOMAIN 0x03
#define SOCKS5_ATYP_IPV6 0x04


#define SOCKS5_REPLY_SUCCESS 0x00
#define SOCKS5_REPLY_GENERAL_FAILURE 0x01
#define SOCKS5_REPLY_NOT_ALLOWED 0x02
#define SOCKS5_REPLY_NETWORK_UNREACHABLE 0x03
#define SOCKS5_REPLY_HOST_UNREACHABLE 0x04
#define SOCKS5_REPLY_CONNECTION_REFUSED 0x05
#define SOCKS5_REPLY_TTL_EXPIRED 0x06
#define SOCKS5_REPLY_COMMAND_NOT_SUPPORTED 0x07
#define SOCKS5_REPLY_ADDRESS_TYPE_NOT_SUPPORTED 0x08


#define SOCKS5_IPV4_ADDR_SIZE 4
#define SOCKS5_IPV6_ADDR_SIZE 16
#define SOCKS5_PORT_SIZE 2
#define SOCKS5_DOMAIN_LENGTH_SIZE 1


#define SOCKS5_METHOD_RESPONSE_SIZE 2
#define SOCKS5_AUTH_RESPONSE_SIZE 2
#define SOCKS5_CONNECT_HEADER_SIZE 4


#define SOCKS5_CONNECT_IPV4_RESPONSE_SIZE \
  (SOCKS5_CONNECT_HEADER_SIZE + SOCKS5_IPV4_ADDR_SIZE + SOCKS5_PORT_SIZE)
#define SOCKS5_CONNECT_IPV6_RESPONSE_SIZE \
  (SOCKS5_CONNECT_HEADER_SIZE + SOCKS5_IPV6_ADDR_SIZE + SOCKS5_PORT_SIZE)


typedef enum
{
  PROTO_STATE_INIT = 0,


  PROTO_STATE_SOCKS5_GREETING_SENT,


  PROTO_STATE_SOCKS5_METHOD_RECEIVED,


  PROTO_STATE_SOCKS5_AUTH_SENT,


  PROTO_STATE_SOCKS5_AUTH_RECEIVED,


  PROTO_STATE_SOCKS5_CONNECT_SENT,


  PROTO_STATE_SOCKS5_CONNECT_RECEIVED,


  PROTO_STATE_SOCKS4_CONNECT_SENT,


  PROTO_STATE_SOCKS4_CONNECT_RECEIVED,


  PROTO_STATE_HTTP_REQUEST_SENT,


  PROTO_STATE_HTTP_RESPONSE_RECEIVED,


  PROTO_STATE_DONE


} SocketProxy_ProtoState;


#undef SOCKET_LOG_COMPONENT
#define SOCKET_LOG_COMPONENT "Proxy"


#define PROXY_ERROR_FMT(fmt, ...) SOCKET_ERROR_FMT (fmt, ##__VA_ARGS__)


#define PROXY_ERROR_MSG(fmt, ...) SOCKET_ERROR_MSG (fmt, ##__VA_ARGS__)


#define RAISE_PROXY_ERROR(e) SOCKET_RAISE_MODULE_ERROR (Proxy, e)


struct SocketProxy_Conn_T
{
  SocketProxyType type;
  char *proxy_host;
  int proxy_port;
  char *username;
  char *password;
  char *target_host;
  int target_port;
  int connect_timeout_ms;
  int handshake_timeout_ms;
  SocketHTTP_Headers_T extra_headers;
#if SOCKET_HAS_TLS
  SocketTLSContext_T tls_ctx;
  int tls_enabled;
#endif


  Arena_T arena;
  Socket_T socket;
  SocketBuf_T recvbuf;


  SocketDNSResolver_T resolver;
  SocketPoll_T poll;
  SocketHE_T he;
  int owns_resolver_poll;


  SocketHTTP1_Parser_T http_parser;


  SocketProxy_State state;
  SocketProxy_ProtoState proto_state;
  SocketProxy_Result result;


  int socks5_auth_method;
  int socks5_need_auth;
  size_t password_len;


  int64_t start_time_ms;
  int64_t handshake_start_time_ms;


  unsigned char send_buf[SOCKET_PROXY_BUFFER_SIZE];
  size_t send_len;
  size_t send_offset;
  unsigned char recv_buf[SOCKET_PROXY_BUFFER_SIZE];
  size_t recv_len;
  size_t recv_offset;


  char error_buf[SOCKET_PROXY_ERROR_BUFSIZE];
  int transferred;
};


static inline int64_t
socketproxy_get_time_ms (void)
{
  struct timespec ts;

  if (clock_gettime (CLOCK_MONOTONIC, &ts) < 0)
    return 0;

  return (int64_t)ts.tv_sec * SOCKET_PROXY_MS_PER_SEC
         + (int64_t)ts.tv_nsec / SOCKET_PROXY_NS_PER_MS;
}


static inline int64_t
socketproxy_elapsed_ms (int64_t start_ms)
{
  int64_t elapsed = socketproxy_get_time_ms () - start_ms;
  return (elapsed < 0) ? 0 : elapsed;
}


typedef int (*ProxySendFunc) (struct SocketProxy_Conn_T *conn);


typedef SocketProxy_Result (*ProxyRecvFunc) (struct SocketProxy_Conn_T *conn);


extern int proxy_socks5_send_greeting (struct SocketProxy_Conn_T *conn);


extern SocketProxy_Result
proxy_socks5_recv_method (struct SocketProxy_Conn_T *conn);


extern int proxy_socks5_send_auth (struct SocketProxy_Conn_T *conn);


extern SocketProxy_Result
proxy_socks5_recv_auth (struct SocketProxy_Conn_T *conn);


extern int proxy_socks5_send_connect (struct SocketProxy_Conn_T *conn);


extern SocketProxy_Result
proxy_socks5_recv_connect (struct SocketProxy_Conn_T *conn);


extern SocketProxy_Result proxy_socks5_reply_to_result (int reply);


extern int proxy_socks4_send_connect (struct SocketProxy_Conn_T *conn);


extern int proxy_socks4a_send_connect (struct SocketProxy_Conn_T *conn);


extern SocketProxy_Result
proxy_socks4_recv_response (struct SocketProxy_Conn_T *conn);


extern SocketProxy_Result proxy_socks4_reply_to_result (int reply);


extern int proxy_http_send_connect (struct SocketProxy_Conn_T *conn);


extern SocketProxy_Result
proxy_http_recv_response (struct SocketProxy_Conn_T *conn);


extern SocketProxy_Result proxy_http_status_to_result (int status);


extern void socketproxy_advance_state (struct SocketProxy_Conn_T *conn);


extern void socketproxy_set_error (struct SocketProxy_Conn_T *conn,
                                   SocketProxy_Result result,
                                   const char *fmt,
                                   ...);


extern int socketproxy_do_send (struct SocketProxy_Conn_T *conn);


extern int socketproxy_do_recv (struct SocketProxy_Conn_T *conn);


extern int socketproxy_parse_scheme (const char *url,
                                     SocketProxy_Config *config,
                                     const char **end);


extern int socketproxy_parse_userinfo (const char *start,
                                       SocketProxy_Config *config,
                                       Arena_T arena,
                                       const char **end);


extern int socketproxy_parse_hostport (const char *start,
                                       SocketProxy_Config *config,
                                       Arena_T arena,
                                       size_t *consumed_out);


#endif
