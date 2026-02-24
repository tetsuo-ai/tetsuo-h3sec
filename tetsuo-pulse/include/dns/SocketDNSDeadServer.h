/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNSDEADSERVER_INCLUDED
#define SOCKETDNSDEADSERVER_INCLUDED


#include "core/Arena.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>


#define DNS_ADDR_STR_MAX 64


#define DNS_DEAD_SERVER_MAX_ADDR DNS_ADDR_STR_MAX


#define DNS_DEAD_SERVER_MAX_TRACKED 32


#define DNS_DEAD_SERVER_MAX_TTL 300


#define DNS_DEAD_SERVER_DEFAULT_THRESHOLD 2

#define T SocketDNSDeadServer_T
typedef struct T *T;


typedef struct
{
  uint32_t ttl_remaining;


  int consecutive_failures;


  int64_t marked_dead_ms;
} SocketDNS_DeadServerEntry;


typedef struct
{
  uint64_t checks;
  uint64_t dead_hits;
  uint64_t alive_marks;
  uint64_t dead_marks;
  uint64_t expirations;
  size_t current_dead;
  size_t max_tracked;
} SocketDNS_DeadServerStats;


extern T SocketDNSDeadServer_new (Arena_T arena);


extern void SocketDNSDeadServer_free (T *tracker);


extern bool SocketDNSDeadServer_is_dead (T tracker,
                                         const char *address,
                                         SocketDNS_DeadServerEntry *entry);


extern void SocketDNSDeadServer_mark_failure (T tracker, const char *address);


extern void SocketDNSDeadServer_mark_alive (T tracker, const char *address);


extern int SocketDNSDeadServer_prune (T tracker);


extern void SocketDNSDeadServer_clear (T tracker);


extern void SocketDNSDeadServer_set_threshold (T tracker, int threshold);


extern int SocketDNSDeadServer_get_threshold (T tracker);


extern void
SocketDNSDeadServer_stats (T tracker, SocketDNS_DeadServerStats *stats);


#undef T

#endif
