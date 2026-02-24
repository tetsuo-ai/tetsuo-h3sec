/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETUTIL_TTL_H
#define SOCKETUTIL_TTL_H


#include <stdint.h>

#include "core/SocketConfig.h"


static inline int
socket_util_ttl_expired (int64_t insert_time_ms,
                         uint32_t ttl_sec,
                         int64_t now_ms)
{
  if (now_ms < insert_time_ms)
    return 0;

  int64_t age_ms = now_ms - insert_time_ms;
  int64_t ttl_ms = (int64_t)ttl_sec * SOCKET_MS_PER_SECOND;
  return age_ms >= ttl_ms;
}


static inline uint32_t
socket_util_ttl_remaining (int64_t insert_time_ms,
                           uint32_t ttl_sec,
                           int64_t now_ms)
{
  if (now_ms < insert_time_ms)
    return ttl_sec;

  int64_t age_ms = now_ms - insert_time_ms;
  int64_t ttl_ms = (int64_t)ttl_sec * SOCKET_MS_PER_SECOND;
  int64_t remaining_ms = ttl_ms - age_ms;

  if (remaining_ms <= 0)
    return 0;

  return (uint32_t)(remaining_ms / SOCKET_MS_PER_SECOND);
}

#endif
