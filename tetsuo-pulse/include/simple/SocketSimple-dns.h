/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_DNS_INCLUDED
#define SOCKETSIMPLE_DNS_INCLUDED


#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif


  typedef struct
  {
    char **addresses;

    int count;
    int family;
  } SocketSimple_DNSResult;


  extern int Socket_simple_dns_resolve (const char *hostname,
                                        SocketSimple_DNSResult *result);


  extern int Socket_simple_dns_resolve_timeout (const char *hostname,
                                                SocketSimple_DNSResult *result,
                                                int timeout_ms);


  extern int
  Socket_simple_dns_lookup (const char *hostname, char *buf, size_t len);


  extern int
  Socket_simple_dns_lookup4 (const char *hostname, char *buf, size_t len);


  extern int
  Socket_simple_dns_lookup6 (const char *hostname, char *buf, size_t len);


  extern int
  Socket_simple_dns_reverse (const char *ip, char *hostname, size_t len);


  extern void Socket_simple_dns_result_free (SocketSimple_DNSResult *result);


  typedef struct SocketSimple_DNS *SocketSimple_DNS_T;


  typedef struct SocketSimple_DNSRequest *SocketSimple_DNSRequest_T;


  typedef void (*SocketSimple_DNSCallback) (SocketSimple_DNSResult *result,
                                            int error,
                                            void *userdata);


  extern SocketSimple_DNS_T Socket_simple_dns_new (void);


  extern void Socket_simple_dns_free (SocketSimple_DNS_T *dns);


  extern void
  Socket_simple_dns_set_timeout (SocketSimple_DNS_T dns, int timeout_ms);


  extern int Socket_simple_dns_get_timeout (SocketSimple_DNS_T dns);


  extern void Socket_simple_dns_set_max_pending (SocketSimple_DNS_T dns,
                                                 size_t max_pending);


  extern void
  Socket_simple_dns_prefer_ipv6 (SocketSimple_DNS_T dns, int prefer_ipv6);


  extern int Socket_simple_dns_resolve_async (SocketSimple_DNS_T dns,
                                              const char *hostname,
                                              SocketSimple_DNSCallback callback,
                                              void *userdata);


  extern SocketSimple_DNSRequest_T
  Socket_simple_dns_resolve_start (SocketSimple_DNS_T dns,
                                   const char *hostname);


  extern int Socket_simple_dns_pollfd (SocketSimple_DNS_T dns);


  extern int Socket_simple_dns_check (SocketSimple_DNS_T dns);


  extern int Socket_simple_dns_request_done (SocketSimple_DNSRequest_T req);


  extern int Socket_simple_dns_request_result (SocketSimple_DNSRequest_T req,
                                               SocketSimple_DNSResult *result);


  extern int Socket_simple_dns_request_error (SocketSimple_DNSRequest_T req);


  extern void Socket_simple_dns_request_cancel (SocketSimple_DNS_T dns,
                                                SocketSimple_DNSRequest_T req);


  extern void Socket_simple_dns_request_free (SocketSimple_DNSRequest_T *req);


  extern void Socket_simple_dns_cache_clear (SocketSimple_DNS_T dns);


  extern void
  Socket_simple_dns_cache_set_ttl (SocketSimple_DNS_T dns, int ttl_seconds);

#ifdef __cplusplus
}
#endif

#endif
