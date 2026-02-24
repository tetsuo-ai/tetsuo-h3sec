/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETRECONNECT_PRIVATE_INCLUDED
#define SOCKETRECONNECT_PRIVATE_INCLUDED


#include "core/Arena.h"
#include "core/SocketCrypto.h"
#include "core/SocketUtil.h"
#include "socket/Socket.h"
#include "socket/SocketReconnect.h"
#include <stdint.h>

#if SOCKET_HAS_TLS
#include "tls/SocketTLS.h"
#include "tls/SocketTLSContext.h"
#endif


#ifndef SOCKET_RECONNECT_ERROR_BUFSIZE
#define SOCKET_RECONNECT_ERROR_BUFSIZE 256
#endif


#ifndef SOCKET_RECONNECT_MAX_HOST_LEN
#define SOCKET_RECONNECT_MAX_HOST_LEN 255
#endif


typedef enum
{
  CIRCUIT_CLOSED = 0,
  CIRCUIT_OPEN,
  CIRCUIT_HALF_OPEN

} SocketReconnect_CircuitState;


struct SocketReconnect_T
{
  SocketReconnect_Policy_T policy;


  char *host;


  int port;


  Arena_T arena;


  Socket_T socket;


  SocketReconnect_Callback callback;


  SocketReconnect_HealthCheck health_check;


  void *userdata;


  SocketReconnect_State state;


  SocketReconnect_CircuitState circuit_state;


  int attempt_count;


  int consecutive_failures;


  int total_attempts;


  int total_successes;


  int64_t state_start_time_ms;

  int64_t last_attempt_time_ms;

  int64_t last_success_time_ms;


  int64_t backoff_until_ms;


  int64_t circuit_open_time_ms;


  int64_t last_health_check_ms;


  int current_backoff_delay_ms;


  int connect_in_progress;


  char error_buf[SOCKET_RECONNECT_ERROR_BUFSIZE];


  int last_error;

#if SOCKET_HAS_TLS


  SocketTLSContext_T tls_ctx;


  char *tls_hostname;


  TLSHandshakeState tls_handshake_state;


  int tls_handshake_started;


  int tls_session_resumption_enabled;


  unsigned char *tls_session_data;


  size_t tls_session_data_len;
#endif
};


static int64_t
socketreconnect_now_ms (void)
{
  return Socket_get_monotonic_ms ();
}


static int64_t
socketreconnect_elapsed_ms (int64_t start_ms)
{
  int64_t now = socketreconnect_now_ms ();
  int64_t delta = now - start_ms;
  return delta > 0 ? delta : 0;
}


static double
reconnect_jitter (void)
{
  unsigned int value;
  if (SocketCrypto_random_bytes (&value, sizeof (value)) == 0)
    {
      return (double)value / (double)0xFFFFFFFFU;
    }
  else
    {
#ifdef _WIN32
      static __declspec (thread) unsigned int seed = 0;
#else
      static __thread unsigned int seed = 0;
#endif
      if (seed == 0)
        {
          seed = (unsigned int)Socket_get_monotonic_ms ();
        }

      seed ^= seed << 13;
      seed ^= seed >> 17;
      seed ^= seed << 5;
      return (double)seed / (double)0xFFFFFFFFU;
    }
}


#endif
