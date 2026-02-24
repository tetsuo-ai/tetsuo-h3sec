/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETRETRY_INCLUDED
#define SOCKETRETRY_INCLUDED


#include <stddef.h>
#include <stdint.h>

#include "core/Except.h"


#define T SocketRetry_T
typedef struct T *T;


extern const Except_T SocketRetry_Failed;


typedef struct SocketRetry_Policy
{
  int max_attempts;

  int initial_delay_ms;
  int max_delay_ms;
  double multiplier;
  double jitter;
} SocketRetry_Policy;

#ifndef SOCKET_RETRY_DEFAULT_MAX_ATTEMPTS
#define SOCKET_RETRY_DEFAULT_MAX_ATTEMPTS 3
#endif

#ifndef SOCKET_RETRY_DEFAULT_INITIAL_DELAY_MS
#define SOCKET_RETRY_DEFAULT_INITIAL_DELAY_MS 100
#endif

#ifndef SOCKET_RETRY_DEFAULT_MAX_DELAY_MS
#define SOCKET_RETRY_DEFAULT_MAX_DELAY_MS 30000
#endif

#ifndef SOCKET_RETRY_DEFAULT_MULTIPLIER
#define SOCKET_RETRY_DEFAULT_MULTIPLIER 2.0
#endif

#ifndef SOCKET_RETRY_DEFAULT_JITTER
#define SOCKET_RETRY_DEFAULT_JITTER 0.25
#endif

#ifndef SOCKET_RETRY_MAX_ATTEMPTS
#define SOCKET_RETRY_MAX_ATTEMPTS 10000
#endif


typedef int (*SocketRetry_Operation) (void *context, int attempt);


typedef int (*SocketRetry_ShouldRetry) (int error, int attempt, void *context);


typedef struct SocketRetry_Stats
{
  int attempts;
  int last_error;
  int64_t total_delay_ms;
  int64_t total_time_ms;
} SocketRetry_Stats;


extern T SocketRetry_new (const SocketRetry_Policy *policy);


extern void SocketRetry_free (T *retry);


extern int SocketRetry_execute (T retry,
                                SocketRetry_Operation operation,
                                SocketRetry_ShouldRetry should_retry,
                                void *context);


extern int SocketRetry_execute_simple (T retry,
                                       SocketRetry_Operation operation,
                                       void *context);


extern void SocketRetry_get_stats (const T retry, SocketRetry_Stats *stats);


extern void SocketRetry_reset (T retry);


extern void SocketRetry_get_policy (const T retry, SocketRetry_Policy *policy);


extern void SocketRetry_set_policy (T retry, const SocketRetry_Policy *policy);


extern void SocketRetry_policy_defaults (SocketRetry_Policy *policy);


extern int
SocketRetry_calculate_delay (const SocketRetry_Policy *policy, int attempt);


#undef T
#endif
