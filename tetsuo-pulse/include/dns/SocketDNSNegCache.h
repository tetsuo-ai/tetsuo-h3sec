/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNSNEGCACHE_INCLUDED
#define SOCKETDNSNEGCACHE_INCLUDED


#include "core/Arena.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>


#define DNS_NEGCACHE_MAX_NAME 255


#define DNS_NEGCACHE_MAX_SOA_RDATA 512


#define DNS_NEGCACHE_MAX_SOA_NAME 255


#define DNS_NEGCACHE_DEFAULT_MAX 1000


#define DNS_NEGCACHE_DEFAULT_MAX_TTL 3600


#define DNS_NEGCACHE_MIN_TTL 0


#define DNS_NEGCACHE_QTYPE_ANY 0


#define DNS_NEGCACHE_QCLASS_IN 1

#define T SocketDNSNegCache_T
typedef struct T *T;


typedef enum
{

  DNS_NEG_NXDOMAIN = 0,


  DNS_NEG_NODATA = 1
} SocketDNS_NegCacheType;


typedef enum
{

  DNS_NEG_MISS = 0,


  DNS_NEG_HIT_NXDOMAIN = 1,


  DNS_NEG_HIT_NODATA = 2
} SocketDNS_NegCacheResult;


typedef struct
{
  char name[DNS_NEGCACHE_MAX_SOA_NAME + 1];


  unsigned char rdata[DNS_NEGCACHE_MAX_SOA_RDATA];


  size_t rdlen;


  uint32_t original_ttl;


  int has_soa;
} SocketDNS_CachedSOA;


typedef struct
{
  SocketDNS_NegCacheType type;


  uint32_t ttl_remaining;


  uint32_t original_ttl;


  int64_t insert_time_ms;


  SocketDNS_CachedSOA soa;
} SocketDNS_NegCacheEntry;


typedef struct
{
  uint64_t hits;
  uint64_t misses;
  uint64_t nxdomain_hits;
  uint64_t nodata_hits;
  uint64_t insertions;
  uint64_t evictions;
  uint64_t expirations;
  size_t current_size;
  size_t max_entries;
  uint32_t max_ttl;
  double hit_rate;
} SocketDNS_NegCacheStats;


extern T SocketDNSNegCache_new (Arena_T arena);


extern void SocketDNSNegCache_free (T *cache);


extern SocketDNS_NegCacheResult
SocketDNSNegCache_lookup (T cache,
                          const char *qname,
                          uint16_t qtype,
                          uint16_t qclass,
                          SocketDNS_NegCacheEntry *entry);


extern int SocketDNSNegCache_insert_nxdomain (T cache,
                                              const char *qname,
                                              uint16_t qclass,
                                              uint32_t ttl);


extern int SocketDNSNegCache_insert_nodata (
    T cache, const char *qname, uint16_t qtype, uint16_t qclass, uint32_t ttl);


extern int
SocketDNSNegCache_insert_nxdomain_with_soa (T cache,
                                            const char *qname,
                                            uint16_t qclass,
                                            uint32_t ttl,
                                            const SocketDNS_CachedSOA *soa);


extern int
SocketDNSNegCache_insert_nodata_with_soa (T cache,
                                          const char *qname,
                                          uint16_t qtype,
                                          uint16_t qclass,
                                          uint32_t ttl,
                                          const SocketDNS_CachedSOA *soa);


extern int
SocketDNSNegCache_build_response (const SocketDNS_NegCacheEntry *entry,
                                  const char *qname,
                                  uint16_t qtype,
                                  uint16_t qclass,
                                  uint16_t query_id,
                                  unsigned char *buf,
                                  size_t buflen,
                                  size_t *written);


extern int SocketDNSNegCache_remove (T cache, const char *qname);


extern int SocketDNSNegCache_remove_nodata (T cache,
                                            const char *qname,
                                            uint16_t qtype,
                                            uint16_t qclass);


extern void SocketDNSNegCache_clear (T cache);


extern void SocketDNSNegCache_set_max_entries (T cache, size_t max_entries);


extern void SocketDNSNegCache_set_max_ttl (T cache, uint32_t max_ttl);


extern void SocketDNSNegCache_stats (T cache, SocketDNS_NegCacheStats *stats);


extern const char *SocketDNSNegCache_type_name (SocketDNS_NegCacheType type);


extern const char *
SocketDNSNegCache_result_name (SocketDNS_NegCacheResult result);


#undef T

#endif
