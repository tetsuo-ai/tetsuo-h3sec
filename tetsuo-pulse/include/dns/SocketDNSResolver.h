/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNSRESOLVER_INCLUDED
#define SOCKETDNSRESOLVER_INCLUDED


#include "core/Arena.h"
#include "core/Except.h"
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>


#define RESOLVER_FLAG_IPV4 (1 << 0)


#define RESOLVER_FLAG_IPV6 (1 << 1)


#define RESOLVER_FLAG_BOTH (RESOLVER_FLAG_IPV4 | RESOLVER_FLAG_IPV6)


#define RESOLVER_FLAG_NO_CACHE (1 << 2)


#define RESOLVER_FLAG_TCP (1 << 3)


#define RESOLVER_OK 0


#define RESOLVER_ERROR_TIMEOUT -1


#define RESOLVER_ERROR_CANCELLED -2


#define RESOLVER_ERROR_NXDOMAIN -3


#define RESOLVER_ERROR_SERVFAIL -4


#define RESOLVER_ERROR_REFUSED -5


#define RESOLVER_ERROR_NO_NS -6


#define RESOLVER_ERROR_NETWORK -7


#define RESOLVER_ERROR_CNAME_LOOP -8


#define RESOLVER_ERROR_INVALID -9


#define RESOLVER_ERROR_NOMEM -10


#define RESOLVER_ERROR_VALIDATION_QNAME -11


#define RESOLVER_ERROR_VALIDATION_QTYPE -12


#define RESOLVER_ERROR_VALIDATION_QCLASS -13


#define RESOLVER_ERROR_VALIDATION_BAILIWICK -14


#define DNS_TTL_MAX 604800


#define RESOLVER_DEFAULT_TIMEOUT_MS 5000


#define RESOLVER_DEFAULT_MAX_RETRIES 3


#define RESOLVER_DEFAULT_CACHE_TTL 300


#define RESOLVER_DEFAULT_CACHE_MAX 1000


#define RESOLVER_MAX_CNAME_DEPTH 8


#define RESOLVER_MAX_ADDRESSES 32


extern const Except_T SocketDNSResolver_Failed;

#define T SocketDNSResolver_T
typedef struct T *T;


typedef struct SocketDNSResolver_Query *SocketDNSResolver_Query_T;


typedef struct
{
  int family;
  union
  {
    struct in_addr v4;
    struct in6_addr v6;
  } addr;
  uint32_t ttl;
} SocketDNSResolver_Address;


typedef struct
{
  SocketDNSResolver_Address *addresses;
  size_t count;
  uint32_t min_ttl;
} SocketDNSResolver_Result;


typedef void (*SocketDNSResolver_Callback) (
    SocketDNSResolver_Query_T query,
    const SocketDNSResolver_Result *result,
    int error,
    void *userdata);


typedef struct
{
  uint64_t hits;
  uint64_t misses;
  uint64_t evictions;
  uint64_t insertions;
  size_t current_size;
  size_t max_entries;
  int ttl_seconds;
  double hit_rate;
} SocketDNSResolver_CacheStats;


extern T SocketDNSResolver_new (Arena_T arena);


extern void SocketDNSResolver_free (T *resolver);


extern int SocketDNSResolver_load_resolv_conf (T resolver);


extern int
SocketDNSResolver_add_nameserver (T resolver, const char *address, int port);


extern void SocketDNSResolver_clear_nameservers (T resolver);


extern int SocketDNSResolver_nameserver_count (T resolver);


extern void SocketDNSResolver_set_timeout (T resolver, int timeout_ms);


extern void SocketDNSResolver_set_retries (T resolver, int max_retries);


extern SocketDNSResolver_Query_T
SocketDNSResolver_resolve (T resolver,
                           const char *hostname,
                           int flags,
                           SocketDNSResolver_Callback callback,
                           void *userdata);


extern int SocketDNSResolver_resolve_sync (T resolver,
                                           const char *hostname,
                                           int flags,
                                           int timeout_ms,
                                           SocketDNSResolver_Result *result);


extern int
SocketDNSResolver_cancel (T resolver, SocketDNSResolver_Query_T query);


extern const char *
SocketDNSResolver_query_hostname (SocketDNSResolver_Query_T query);


extern int SocketDNSResolver_fd_v4 (T resolver);


extern int SocketDNSResolver_fd_v6 (T resolver);


extern int SocketDNSResolver_process (T resolver, int timeout_ms);


extern int SocketDNSResolver_pending_count (T resolver);


extern void SocketDNSResolver_cache_clear (T resolver);


extern void SocketDNSResolver_cache_set_ttl (T resolver, int ttl_seconds);


extern void SocketDNSResolver_cache_set_max (T resolver, size_t max_entries);


extern void
SocketDNSResolver_cache_stats (T resolver, SocketDNSResolver_CacheStats *stats);


extern int SocketDNSResolver_cache_lookup (T resolver,
                                           const char *hostname,
                                           SocketDNSResolver_Result *result);


extern void SocketDNSResolver_result_free (SocketDNSResolver_Result *result);


extern const char *SocketDNSResolver_strerror (int error);


#undef T

#endif
