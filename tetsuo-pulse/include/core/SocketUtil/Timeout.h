/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETUTIL_TIMEOUT_H
#define SOCKETUTIL_TIMEOUT_H


#include <limits.h>
#include <stdint.h>

#include "core/SocketUtil/Core.h"
#include "core/SocketUtil/Time.h"


static inline int64_t
SocketTimeout_now_ms (void)
{
  return Socket_get_monotonic_ms ();
}


static inline int64_t
SocketTimeout_deadline_ms (int timeout_ms)
{
  if (timeout_ms <= 0)
    return 0;
  return SocketTimeout_now_ms () + timeout_ms;
}


static inline int64_t
SocketTimeout_remaining_ms (int64_t deadline_ms)
{
  int64_t remaining;

  if (deadline_ms == 0)
    return -1;

  remaining = deadline_ms - SocketTimeout_now_ms ();
  return (remaining > 0) ? remaining : 0;
}


static inline int
SocketTimeout_expired (int64_t deadline_ms)
{
  if (deadline_ms == 0)
    return 0;

  return SocketTimeout_now_ms () >= deadline_ms;
}


static inline int
SocketTimeout_poll_timeout (int current_timeout_ms, int64_t deadline_ms)
{
  int64_t remaining;

  if (deadline_ms == 0)
    return current_timeout_ms;

  remaining = SocketTimeout_remaining_ms (deadline_ms);
  if (remaining == 0)
    return 0;

  if (remaining == -1)
    return current_timeout_ms;


  if (remaining > INT_MAX)
    remaining = INT_MAX;


  if (current_timeout_ms < 0)
    return (int)remaining;

  return MIN (current_timeout_ms, (int)remaining);
}


static inline int64_t
SocketTimeout_elapsed_ms (int64_t start_ms)
{
  return SocketTimeout_now_ms () - start_ms;
}

#endif
