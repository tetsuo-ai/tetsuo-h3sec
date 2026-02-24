/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETUTIL_TIME_H
#define SOCKETUTIL_TIME_H


#include <stdint.h>
#include <time.h>

#include "core/SocketConfig.h"


int64_t Socket_get_monotonic_ms (void);


uint64_t Socket_get_monotonic_us (void);


uint64_t Socket_get_monotonic_ns (void);


static inline struct timespec
socket_util_ms_to_timespec (unsigned long ms)
{
  struct timespec ts;
  ts.tv_sec = ms / SOCKET_MS_PER_SECOND;
  ts.tv_nsec = (ms % SOCKET_MS_PER_SECOND) * SOCKET_NS_PER_MS;
  return ts;
}


static inline unsigned long
socket_util_timespec_to_ms (struct timespec ts)
{
  return (unsigned long)ts.tv_sec * SOCKET_MS_PER_SECOND
         + ts.tv_nsec / SOCKET_NS_PER_MS;
}


static inline struct timespec
socket_util_timespec_add (struct timespec ts1, struct timespec ts2)
{
  struct timespec result;
  result.tv_sec = ts1.tv_sec + ts2.tv_sec;
  result.tv_nsec = ts1.tv_nsec + ts2.tv_nsec;
  if (result.tv_nsec >= SOCKET_NS_PER_SECOND)
    {
      result.tv_sec++;
      result.tv_nsec -= SOCKET_NS_PER_SECOND;
    }
  return result;
}

#endif
