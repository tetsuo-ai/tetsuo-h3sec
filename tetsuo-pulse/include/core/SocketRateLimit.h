/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETRATELIMIT_INCLUDED
#define SOCKETRATELIMIT_INCLUDED


#include "core/Arena.h"
#include "core/Except.h"
#include <stddef.h>
#include <stdint.h>


#define T SocketRateLimit_T
typedef struct T *T;


extern const Except_T SocketRateLimit_Failed;


extern T
SocketRateLimit_new (Arena_T arena, size_t tokens_per_sec, size_t bucket_size);


extern void SocketRateLimit_free (T *limiter);


extern int SocketRateLimit_try_acquire (T limiter, size_t tokens);


extern int64_t SocketRateLimit_wait_time_ms (T limiter, size_t tokens);


extern size_t SocketRateLimit_available (T limiter);


extern void SocketRateLimit_reset (T limiter);


extern void SocketRateLimit_configure (T limiter,
                                       size_t tokens_per_sec,
                                       size_t bucket_size);


extern size_t SocketRateLimit_get_rate (T limiter);


extern size_t SocketRateLimit_get_bucket_size (T limiter);


extern int SocketRateLimit_debug_live_count (void);

#undef T


#endif
