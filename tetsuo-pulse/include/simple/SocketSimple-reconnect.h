/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_RECONNECT_INCLUDED
#define SOCKETSIMPLE_RECONNECT_INCLUDED


#include "SocketSimple-tcp.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif


  typedef struct SocketSimple_Reconnect *SocketSimple_Reconnect_T;


  typedef enum
  {
    SIMPLE_RECONNECT_DISCONNECTED = 0,
    SIMPLE_RECONNECT_CONNECTING,
    SIMPLE_RECONNECT_CONNECTED,
    SIMPLE_RECONNECT_BACKOFF,
    SIMPLE_RECONNECT_CIRCUIT_OPEN
  } SocketSimple_Reconnect_State;


  typedef struct SocketSimple_Reconnect_Policy
  {
    int initial_delay_ms;
    int max_delay_ms;
    double multiplier;
    double jitter;
    int max_attempts;


    int circuit_threshold;
    int circuit_reset_ms;


    int health_interval_ms;
    int health_timeout_ms;
  } SocketSimple_Reconnect_Policy;


  typedef void (*SocketSimple_Reconnect_Callback) (
      SocketSimple_Reconnect_T conn,
      SocketSimple_Reconnect_State old_state,
      SocketSimple_Reconnect_State new_state,
      void *userdata);


  typedef int (*SocketSimple_Reconnect_HealthCheck) (
      SocketSimple_Reconnect_T conn,
      SocketSimple_Socket_T sock,
      int timeout_ms,
      void *userdata);


  extern SocketSimple_Reconnect_T
  Socket_simple_reconnect_new (const char *host,
                               int port,
                               const SocketSimple_Reconnect_Policy *policy);


  extern void Socket_simple_reconnect_free (SocketSimple_Reconnect_T *conn);


  extern void Socket_simple_reconnect_policy_defaults (
      SocketSimple_Reconnect_Policy *policy);


  extern int Socket_simple_reconnect_connect (SocketSimple_Reconnect_T conn);


  extern int Socket_simple_reconnect_disconnect (SocketSimple_Reconnect_T conn);


  extern int Socket_simple_reconnect_reset (SocketSimple_Reconnect_T conn);


  extern SocketSimple_Reconnect_State
  Socket_simple_reconnect_state (SocketSimple_Reconnect_T conn);


  extern const char *
  Socket_simple_reconnect_state_name (SocketSimple_Reconnect_State state);


  extern int
  Socket_simple_reconnect_is_connected (SocketSimple_Reconnect_T conn);


  extern int Socket_simple_reconnect_attempts (SocketSimple_Reconnect_T conn);


  extern int Socket_simple_reconnect_failures (SocketSimple_Reconnect_T conn);


  extern int Socket_simple_reconnect_fd (SocketSimple_Reconnect_T conn);


  extern int
  Socket_simple_reconnect_next_timeout (SocketSimple_Reconnect_T conn);


  extern int Socket_simple_reconnect_tick (SocketSimple_Reconnect_T conn);


  extern int Socket_simple_reconnect_process (SocketSimple_Reconnect_T conn);


  extern ssize_t Socket_simple_reconnect_send (SocketSimple_Reconnect_T conn,
                                               const void *data,
                                               size_t len);


  extern ssize_t Socket_simple_reconnect_recv (SocketSimple_Reconnect_T conn,
                                               void *buf,
                                               size_t len);


  extern int Socket_simple_reconnect_set_callback (
      SocketSimple_Reconnect_T conn,
      SocketSimple_Reconnect_Callback callback,
      void *userdata);


  extern int Socket_simple_reconnect_set_health_check (
      SocketSimple_Reconnect_T conn, SocketSimple_Reconnect_HealthCheck check);


  extern SocketSimple_Socket_T
  Socket_simple_reconnect_get_socket (SocketSimple_Reconnect_T conn);

#ifdef __cplusplus
}
#endif

#endif
