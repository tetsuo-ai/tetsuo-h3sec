/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_RATELIMIT_INCLUDED
#define SOCKETSIMPLE_RATELIMIT_INCLUDED


#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif


  typedef struct SocketSimple_RateLimit *SocketSimple_RateLimit_T;


  extern SocketSimple_RateLimit_T
  Socket_simple_ratelimit_new (int tokens_per_sec, int burst);


  extern void Socket_simple_ratelimit_free (SocketSimple_RateLimit_T *limit);


  extern int
  Socket_simple_ratelimit_try_acquire (SocketSimple_RateLimit_T limit,
                                       int tokens);


  extern int
  Socket_simple_ratelimit_wait_ms (SocketSimple_RateLimit_T limit, int tokens);


  extern int
  Socket_simple_ratelimit_acquire (SocketSimple_RateLimit_T limit, int tokens);


  extern int
  Socket_simple_ratelimit_acquire_timeout (SocketSimple_RateLimit_T limit,
                                           int tokens,
                                           int timeout_ms);


  extern int Socket_simple_ratelimit_available (SocketSimple_RateLimit_T limit);


  extern int Socket_simple_ratelimit_reset (SocketSimple_RateLimit_T limit);


  extern int Socket_simple_ratelimit_set_rate (SocketSimple_RateLimit_T limit,
                                               int tokens_per_sec,
                                               int burst);


  typedef struct SocketSimple_RateLimitStats
  {
    uint64_t total_acquired;
    uint64_t total_rejected;
    uint64_t total_waited_ms;
  } SocketSimple_RateLimitStats;


  extern int
  Socket_simple_ratelimit_get_stats (SocketSimple_RateLimit_T limit,
                                     SocketSimple_RateLimitStats *stats);


  extern int
  Socket_simple_ratelimit_reset_stats (SocketSimple_RateLimit_T limit);

#ifdef __cplusplus
}
#endif

#endif
