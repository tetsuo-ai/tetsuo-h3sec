/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETHAPPYEYEBALLS_INCLUDED
#define SOCKETHAPPYEYEBALLS_INCLUDED


#include "core/Except.h"
#include "dns/SocketDNSResolver.h"
#include "poll/SocketPoll.h"
#include "socket/Socket.h"


#define T SocketHE_T
typedef struct T *T;


extern const Except_T SocketHE_Failed;


typedef enum
{
  HE_STATE_IDLE = 0,
  HE_STATE_RESOLVING,
  HE_STATE_CONNECTING,
  HE_STATE_CONNECTED,
  HE_STATE_FAILED,
  HE_STATE_CANCELLED
} SocketHE_State;


typedef struct SocketHE_Config
{
  int first_attempt_delay_ms;

  int attempt_timeout_ms;
  int total_timeout_ms;
  int dns_timeout_ms;
  int prefer_ipv6;
  int max_attempts;
} SocketHE_Config_T;


#ifndef SOCKET_HE_DEFAULT_FIRST_ATTEMPT_DELAY_MS
#define SOCKET_HE_DEFAULT_FIRST_ATTEMPT_DELAY_MS 250
#endif


#ifndef SOCKET_HE_DEFAULT_ATTEMPT_TIMEOUT_MS
#define SOCKET_HE_DEFAULT_ATTEMPT_TIMEOUT_MS 5000
#endif


#ifndef SOCKET_HE_DEFAULT_TOTAL_TIMEOUT_MS
#define SOCKET_HE_DEFAULT_TOTAL_TIMEOUT_MS 30000
#endif


#ifndef SOCKET_HE_DEFAULT_DNS_TIMEOUT_MS
#define SOCKET_HE_DEFAULT_DNS_TIMEOUT_MS 5000
#endif


#ifndef SOCKET_HE_DEFAULT_MAX_ATTEMPTS
#define SOCKET_HE_DEFAULT_MAX_ATTEMPTS 2
#endif


#ifndef SOCKET_HE_SYNC_POLL_INTERVAL_MS
#define SOCKET_HE_SYNC_POLL_INTERVAL_MS 50
#endif


#ifndef SOCKET_HE_PORT_STR_SIZE
#define SOCKET_HE_PORT_STR_SIZE 8
#endif


extern Socket_T SocketHappyEyeballs_connect (const char *host,
                                             int port,
                                             const SocketHE_Config_T *config);


extern T SocketHappyEyeballs_start (SocketDNSResolver_T resolver,
                                    SocketPoll_T poll,
                                    const char *host,
                                    int port,
                                    const SocketHE_Config_T *config);


extern int SocketHappyEyeballs_poll (T he);


extern void SocketHappyEyeballs_process (T he);


extern Socket_T SocketHappyEyeballs_result (T he);


extern void SocketHappyEyeballs_cancel (T he);


extern void SocketHappyEyeballs_free (T *he);


extern SocketHE_State SocketHappyEyeballs_state (T he);


extern const char *SocketHappyEyeballs_error (T he);


extern void SocketHappyEyeballs_config_defaults (SocketHE_Config_T *config);


extern void SocketHappyEyeballs_process_events (T he,
                                                SocketEvent_T *events,
                                                int num_events);


extern int SocketHappyEyeballs_next_timeout_ms (T he);

#undef T
#endif
