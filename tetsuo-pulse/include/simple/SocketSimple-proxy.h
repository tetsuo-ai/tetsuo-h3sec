/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_PROXY_INCLUDED
#define SOCKETSIMPLE_PROXY_INCLUDED


#include "SocketSimple-tcp.h"

#ifdef __cplusplus
extern "C"
{
#endif


  typedef enum
  {
    SOCKET_SIMPLE_PROXY_NONE,
    SOCKET_SIMPLE_PROXY_HTTP,
    SOCKET_SIMPLE_PROXY_HTTPS,
    SOCKET_SIMPLE_PROXY_SOCKS4,
    SOCKET_SIMPLE_PROXY_SOCKS4A,
    SOCKET_SIMPLE_PROXY_SOCKS5,
    SOCKET_SIMPLE_PROXY_SOCKS5H
  } SocketSimple_ProxyType;


  typedef struct SocketSimple_ProxyConfig
  {
    SocketSimple_ProxyType type;
    char host[256];
    int port;
    char username[128];
    char password[128];
    int connect_timeout_ms;
    int handshake_timeout_ms;
  } SocketSimple_ProxyConfig;


  extern void
  Socket_simple_proxy_config_init (SocketSimple_ProxyConfig *config);


  extern void
  Socket_simple_proxy_config_clear (SocketSimple_ProxyConfig *config);


  extern int Socket_simple_proxy_parse_url (const char *url,
                                            SocketSimple_ProxyConfig *config);


  extern const char *
  Socket_simple_proxy_type_name (SocketSimple_ProxyType type);


  extern SocketSimple_Socket_T
  Socket_simple_proxy_connect (const SocketSimple_ProxyConfig *config,
                               const char *target_host,
                               int target_port);


  extern SocketSimple_Socket_T
  Socket_simple_proxy_connect_timeout (const SocketSimple_ProxyConfig *config,
                                       const char *target_host,
                                       int target_port,
                                       int timeout_ms);


  extern SocketSimple_Socket_T
  Socket_simple_proxy_connect_tls (const SocketSimple_ProxyConfig *config,
                                   const char *target_host,
                                   int target_port);


  extern int Socket_simple_proxy_tunnel (SocketSimple_Socket_T sock,
                                         const SocketSimple_ProxyConfig *config,
                                         const char *target_host,
                                         int target_port);

#ifdef __cplusplus
}
#endif

#endif
