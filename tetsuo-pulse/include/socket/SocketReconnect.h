/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETRECONNECT_INCLUDED
#define SOCKETRECONNECT_INCLUDED

#include "core/Except.h"
#include "socket/Socket.h"
#include <stddef.h>
#include <sys/types.h>

#define T SocketReconnect_T


typedef struct T *T;


extern const Except_T SocketReconnect_Failed;


typedef enum
{
  RECONNECT_DISCONNECTED = 0,
  RECONNECT_CONNECTING,
  RECONNECT_CONNECTED,
  RECONNECT_BACKOFF,
  RECONNECT_CIRCUIT_OPEN
} SocketReconnect_State;


typedef struct SocketReconnect_Policy
{
  int initial_delay_ms;
  int max_delay_ms;
  double multiplier;
  double jitter;
  int max_attempts;


  int circuit_failure_threshold;
  int circuit_reset_timeout_ms;


  int health_check_interval_ms;

  int health_check_timeout_ms;
} SocketReconnect_Policy_T;


#ifndef SOCKET_RECONNECT_DEFAULT_INITIAL_DELAY_MS
#define SOCKET_RECONNECT_DEFAULT_INITIAL_DELAY_MS 100
#endif

#ifndef SOCKET_RECONNECT_DEFAULT_MAX_DELAY_MS
#define SOCKET_RECONNECT_DEFAULT_MAX_DELAY_MS 30000
#endif

#ifndef SOCKET_RECONNECT_DEFAULT_MULTIPLIER
#define SOCKET_RECONNECT_DEFAULT_MULTIPLIER 2.0
#endif

#ifndef SOCKET_RECONNECT_DEFAULT_JITTER
#define SOCKET_RECONNECT_DEFAULT_JITTER 0.25
#endif

#ifndef SOCKET_RECONNECT_DEFAULT_MAX_ATTEMPTS
#define SOCKET_RECONNECT_DEFAULT_MAX_ATTEMPTS 10
#endif

#ifndef SOCKET_RECONNECT_DEFAULT_CIRCUIT_THRESHOLD
#define SOCKET_RECONNECT_DEFAULT_CIRCUIT_THRESHOLD 5
#endif

#ifndef SOCKET_RECONNECT_DEFAULT_CIRCUIT_RESET_MS
#define SOCKET_RECONNECT_DEFAULT_CIRCUIT_RESET_MS 60000
#endif

#ifndef SOCKET_RECONNECT_DEFAULT_HEALTH_INTERVAL_MS
#define SOCKET_RECONNECT_DEFAULT_HEALTH_INTERVAL_MS 30000
#endif

#ifndef SOCKET_RECONNECT_DEFAULT_HEALTH_TIMEOUT_MS
#define SOCKET_RECONNECT_DEFAULT_HEALTH_TIMEOUT_MS 5000
#endif


#ifndef SOCKET_RECONNECT_MIN_CIRCUIT_RESET_MS
#define SOCKET_RECONNECT_MIN_CIRCUIT_RESET_MS 1000
#endif

#ifndef SOCKET_RECONNECT_MIN_HEALTH_TIMEOUT_MS
#define SOCKET_RECONNECT_MIN_HEALTH_TIMEOUT_MS 100
#endif


typedef void (*SocketReconnect_Callback) (T conn,
                                          SocketReconnect_State old_state,
                                          SocketReconnect_State new_state,
                                          void *userdata);


typedef int (*SocketReconnect_HealthCheck) (T conn,
                                            Socket_T socket,
                                            int timeout_ms,
                                            void *userdata);


extern T SocketReconnect_new (const char *host,
                              int port,
                              const SocketReconnect_Policy_T *policy,
                              SocketReconnect_Callback callback,
                              void *userdata);


extern void SocketReconnect_free (T *conn);


extern void SocketReconnect_connect (T conn);


extern void SocketReconnect_disconnect (T conn);


extern void SocketReconnect_reset (T conn);


extern Socket_T SocketReconnect_socket (T conn);


extern SocketReconnect_State SocketReconnect_state (T conn);


extern int SocketReconnect_isconnected (T conn);


extern int SocketReconnect_attempts (T conn);


extern int SocketReconnect_failures (T conn);


extern int SocketReconnect_pollfd (T conn);


extern void SocketReconnect_process (T conn);


extern int SocketReconnect_next_timeout_ms (T conn);


extern void SocketReconnect_tick (T conn);


extern void
SocketReconnect_set_health_check (T conn, SocketReconnect_HealthCheck check);


extern void SocketReconnect_policy_defaults (SocketReconnect_Policy_T *policy);


extern ssize_t SocketReconnect_send (T conn, const void *buf, size_t len);


extern ssize_t SocketReconnect_recv (T conn, void *buf, size_t len);


extern const char *SocketReconnect_state_name (SocketReconnect_State state);

#if SOCKET_HAS_TLS
#undef T
#include "tls/SocketTLS.h"
#include "tls/SocketTLSContext.h"
#define T SocketReconnect_T


extern void
SocketReconnect_set_tls (T conn, SocketTLSContext_T ctx, const char *hostname);


extern void SocketReconnect_disable_tls (T conn);


extern int SocketReconnect_tls_enabled (T conn);


extern const char *SocketReconnect_get_tls_hostname (T conn);


extern TLSHandshakeState SocketReconnect_tls_handshake_state (T conn);


extern void SocketReconnect_set_session_resumption (T conn, int enable);


extern int SocketReconnect_is_session_reused (T conn);

#endif

#undef T
#endif
