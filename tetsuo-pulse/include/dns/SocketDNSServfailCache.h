/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNSSERVFAILCACHE_INCLUDED
#define SOCKETDNSSERVFAILCACHE_INCLUDED


#include "core/Arena.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>


#define DNS_SERVFAIL_MAX_NAME 255


#define DNS_SERVFAIL_MAX_NS 64


#define DNS_SERVFAIL_DEFAULT_MAX 500


#define DNS_SERVFAIL_MAX_TTL 300


#define DNS_SERVFAIL_QCLASS_IN 1

#define T SocketDNSServfailCache_T
typedef struct T *T;


typedef enum
{

  DNS_SERVFAIL_MISS = 0,


  DNS_SERVFAIL_HIT = 1
} SocketDNS_ServfailCacheResult;


typedef struct
{
  uint32_t ttl_remaining;


  uint32_t original_ttl;


  int64_t insert_time_ms;
} SocketDNS_ServfailCacheEntry;


typedef struct
{
  uint64_t hits;
  uint64_t misses;
  uint64_t insertions;
  uint64_t evictions;
  uint64_t expirations;
  size_t current_size;
  size_t max_entries;
  double hit_rate;
} SocketDNS_ServfailCacheStats;


extern T SocketDNSServfailCache_new (Arena_T arena);


extern void SocketDNSServfailCache_free (T *cache);


extern SocketDNS_ServfailCacheResult
SocketDNSServfailCache_lookup (T cache,
                               const char *qname,
                               uint16_t qtype,
                               uint16_t qclass,
                               const char *nameserver,
                               SocketDNS_ServfailCacheEntry *entry);


extern int SocketDNSServfailCache_insert (T cache,
                                          const char *qname,
                                          uint16_t qtype,
                                          uint16_t qclass,
                                          const char *nameserver,
                                          uint32_t ttl);


extern int SocketDNSServfailCache_remove (T cache,
                                          const char *qname,
                                          uint16_t qtype,
                                          uint16_t qclass,
                                          const char *nameserver);


extern int
SocketDNSServfailCache_remove_nameserver (T cache, const char *nameserver);


extern void SocketDNSServfailCache_clear (T cache);


extern void
SocketDNSServfailCache_set_max_entries (T cache, size_t max_entries);


extern void
SocketDNSServfailCache_stats (T cache, SocketDNS_ServfailCacheStats *stats);


extern const char *
SocketDNSServfailCache_result_name (SocketDNS_ServfailCacheResult result);


#undef T

#endif
