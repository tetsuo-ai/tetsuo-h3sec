/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_HAPPYEYEBALLS_INCLUDED
#define SOCKETSIMPLE_HAPPYEYEBALLS_INCLUDED


#include "SocketSimple-tcp.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif


#define SOCKET_HE_DEFAULT_RESOLUTION_DELAY_MS 50


#define SOCKET_HE_DEFAULT_CONNECTION_DELAY_MS 250


  typedef struct SocketSimple_HappyEyeballs_Config
  {
    int resolution_delay_ms;

    int connection_delay_ms;

    int prefer_ipv6;
    int max_attempts;

  } SocketSimple_HappyEyeballs_Config;


  extern SocketSimple_Socket_T
  Socket_simple_happyeyeballs_connect (const char *host,
                                       int port,
                                       int timeout_ms);


  extern SocketSimple_Socket_T Socket_simple_happyeyeballs_connect_config (
      const char *host,
      int port,
      int timeout_ms,
      const SocketSimple_HappyEyeballs_Config *config);


  extern void Socket_simple_happyeyeballs_config_defaults (
      SocketSimple_HappyEyeballs_Config *config);


  extern int Socket_simple_get_family (SocketSimple_Socket_T sock);


  extern int Socket_simple_is_ipv6 (SocketSimple_Socket_T sock);


  extern int Socket_simple_is_ipv4 (SocketSimple_Socket_T sock);

#ifdef __cplusplus
}
#endif

#endif
