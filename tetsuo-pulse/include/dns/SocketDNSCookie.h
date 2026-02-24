/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNSCOOKIE_INCLUDED
#define SOCKETDNSCOOKIE_INCLUDED


#include "core/Arena.h"
#include "core/Except.h"
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>


#define DNS_COOKIE_OPTION_CODE 10


#define DNS_CLIENT_COOKIE_SIZE 8


#define DNS_SERVER_COOKIE_MIN_SIZE 8


#define DNS_SERVER_COOKIE_MAX_SIZE 32


#define DNS_COOKIE_OPTION_MIN_LEN 8


#define DNS_COOKIE_OPTION_MAX_LEN 40


#define DNS_COOKIE_SECRET_LIFETIME_DEFAULT 86400


#define DNS_COOKIE_SECRET_LIFETIME_MAX 3110400


#define DNS_COOKIE_CACHE_DEFAULT_SIZE 64


#define DNS_COOKIE_CACHE_MAX_SIZE 1024


#define DNS_COOKIE_SERVER_TTL_DEFAULT 3600


extern const Except_T SocketDNSCookie_Failed;


#define T SocketDNSCookie_T
typedef struct T *T;


typedef struct
{
  uint8_t client_cookie[DNS_CLIENT_COOKIE_SIZE];
  uint8_t server_cookie[DNS_SERVER_COOKIE_MAX_SIZE];
  size_t server_cookie_len;
} SocketDNSCookie_Cookie;


typedef struct
{
  struct sockaddr_storage server_addr;
  socklen_t addr_len;
  uint8_t client_cookie[DNS_CLIENT_COOKIE_SIZE];
  uint8_t server_cookie[DNS_SERVER_COOKIE_MAX_SIZE];
  size_t server_cookie_len;
  time_t received_at;
  time_t expires_at;
} SocketDNSCookie_Entry;


typedef struct
{
  uint64_t client_cookies_generated;
  uint64_t server_cookies_cached;
  uint64_t cache_hits;
  uint64_t cache_misses;
  uint64_t cache_evictions;
  uint64_t badcookie_responses;
  uint64_t secret_rotations;
  size_t current_entries;
  size_t max_entries;
  time_t secret_expires_at;
} SocketDNSCookie_Stats;


extern T SocketDNSCookie_new (Arena_T arena);


extern void SocketDNSCookie_free (T *cache);


extern void SocketDNSCookie_set_secret_lifetime (T cache, int lifetime_seconds);


extern void SocketDNSCookie_set_cache_size (T cache, size_t max_entries);


extern void SocketDNSCookie_set_server_ttl (T cache, int ttl_seconds);


extern int SocketDNSCookie_rotate_secret (T cache);


extern int SocketDNSCookie_generate (T cache,
                                     const struct sockaddr *server_addr,
                                     socklen_t addr_len,
                                     const struct sockaddr *client_addr,
                                     socklen_t client_len,
                                     SocketDNSCookie_Cookie *cookie);


extern int SocketDNSCookie_parse (const unsigned char *data,
                                  size_t len,
                                  SocketDNSCookie_Cookie *cookie);


extern int SocketDNSCookie_encode (const SocketDNSCookie_Cookie *cookie,
                                   unsigned char *buf,
                                   size_t buflen);


extern int SocketDNSCookie_cache_store (T cache,
                                        const struct sockaddr *server_addr,
                                        socklen_t addr_len,
                                        const uint8_t *client_cookie,
                                        const uint8_t *server_cookie,
                                        size_t server_len);


extern int SocketDNSCookie_cache_lookup (T cache,
                                         const struct sockaddr *server_addr,
                                         socklen_t addr_len,
                                         SocketDNSCookie_Entry *entry);


extern int SocketDNSCookie_cache_invalidate (T cache,
                                             const struct sockaddr *server_addr,
                                             socklen_t addr_len);


extern void SocketDNSCookie_cache_clear (T cache);


extern int SocketDNSCookie_cache_expire (T cache);


extern int SocketDNSCookie_validate (const SocketDNSCookie_Cookie *sent_cookie,
                                     const SocketDNSCookie_Cookie *response);


extern int SocketDNSCookie_is_badcookie (uint16_t rcode);


extern void SocketDNSCookie_stats (T cache, SocketDNSCookie_Stats *stats);


extern void SocketDNSCookie_stats_reset (T cache);


extern int SocketDNSCookie_equal (const SocketDNSCookie_Cookie *a,
                                  const SocketDNSCookie_Cookie *b);


extern int SocketDNSCookie_to_hex (const SocketDNSCookie_Cookie *cookie,
                                   char *buf,
                                   size_t buflen);


#undef T

#endif
