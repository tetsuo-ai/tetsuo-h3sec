/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNS_INCLUDED
#define SOCKETDNS_INCLUDED

#include "core/Except.h"
#include <netdb.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>


#define T SocketDNS_T


typedef struct T *T;


typedef struct SocketDNS_Request_T SocketDNS_Request_T;


typedef SocketDNS_Request_T *Request_T;


extern const Except_T SocketDNS_Failed;


typedef void (*SocketDNS_Callback) (SocketDNS_Request_T *req,
                                    struct addrinfo *result,
                                    int error,
                                    void *data);


extern T SocketDNS_new (void);


extern void SocketDNS_free (T *dns);


extern Request_T SocketDNS_resolve (
    T dns, const char *host, int port, SocketDNS_Callback callback, void *data);


extern void SocketDNS_cancel (T dns, Request_T req);


extern size_t SocketDNS_getmaxpending (T dns);


extern size_t SocketDNS_getpendingcount (T dns);


extern void SocketDNS_setmaxpending (T dns, size_t max_pending);


extern int SocketDNS_gettimeout (T dns);


extern void SocketDNS_settimeout (T dns, int timeout_ms);


extern int SocketDNS_pollfd (T dns);


extern int SocketDNS_check (T dns);


extern struct addrinfo *SocketDNS_getresult (T dns, Request_T req);


extern int SocketDNS_geterror (T dns, Request_T req);


extern void SocketDNS_request_settimeout (T dns, Request_T req, int timeout_ms);


extern Request_T
SocketDNS_create_completed_request (T dns, struct addrinfo *result, int port);


extern struct addrinfo *SocketDNS_resolve_sync (T dns,
                                                const char *host,
                                                int port,
                                                const struct addrinfo *hints,
                                                int timeout_ms);


typedef struct SocketDNS_CacheStats
{
  uint64_t hits;
  uint64_t misses;
  uint64_t evictions;
  uint64_t insertions;
  uint64_t current_size;
  uint64_t max_entries;
  double hit_rate;
  int32_t ttl_seconds;
  int32_t _reserved;
} SocketDNS_CacheStats;


extern void SocketDNS_cache_clear (T dns);


extern int SocketDNS_cache_remove (T dns, const char *hostname);


extern void SocketDNS_cache_set_ttl (T dns, int ttl_seconds);


extern void SocketDNS_cache_set_max_entries (T dns, size_t max_entries);


extern void SocketDNS_cache_stats (T dns, SocketDNS_CacheStats *stats);


extern void SocketDNS_prefer_ipv6 (T dns, int prefer_ipv6);


extern int SocketDNS_get_prefer_ipv6 (T dns);


extern int
SocketDNS_set_nameservers (T dns, const char **servers, size_t count);


extern int
SocketDNS_set_search_domains (T dns, const char **domains, size_t count);

#undef T
#undef Request_T


#endif
