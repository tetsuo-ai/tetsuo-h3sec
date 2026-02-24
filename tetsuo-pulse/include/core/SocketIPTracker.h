/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETIPTRACKER_INCLUDED
#define SOCKETIPTRACKER_INCLUDED


#include "core/Arena.h"
#include "core/Except.h"
#include <stddef.h>


#define T SocketIPTracker_T
typedef struct T *T;


extern const Except_T SocketIPTracker_Failed;


extern T SocketIPTracker_new (Arena_T arena, int max_per_ip);


extern void SocketIPTracker_free (T *tracker);


extern int SocketIPTracker_track (T tracker, const char *ip);


extern void SocketIPTracker_release (T tracker, const char *ip);


extern int SocketIPTracker_count (T tracker, const char *ip);


extern void SocketIPTracker_setmax (T tracker, int max_per_ip);


extern int SocketIPTracker_getmax (T tracker);


extern void SocketIPTracker_setmaxunique (T tracker, size_t max_unique);


extern size_t SocketIPTracker_getmaxunique (T tracker);


extern size_t SocketIPTracker_total (T tracker);


extern size_t SocketIPTracker_unique_ips (T tracker);


extern void SocketIPTracker_clear (T tracker);

#undef T
#endif
