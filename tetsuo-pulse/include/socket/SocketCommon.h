/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETCOMMON_INCLUDED
#define SOCKETCOMMON_INCLUDED

#include <pthread.h>
#include <stdbool.h>


#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>

#include "core/Arena.h"
#include "core/Except.h"
#include "core/SocketConfig.h"


extern const Except_T Socket_Failed;


extern const Except_T SocketDgram_Failed;


extern const Except_T SocketCommon_Failed;


void SocketCommon_setup_hints (struct addrinfo *hints, int socktype, int flags);


int SocketCommon_resolve_address (const char *host,
                                  int port,
                                  const struct addrinfo *hints,
                                  struct addrinfo **res,
                                  Except_T exception_type,
                                  int socket_family,
                                  int use_exceptions);


void SocketCommon_validate_port (int port, Except_T exception_type);


void SocketCommon_validate_hostname (const char *host, Except_T exception_type);


const char *SocketCommon_normalize_wildcard_host (const char *host);


int SocketCommon_cache_endpoint (Arena_T arena,
                                 const struct sockaddr *addr,
                                 socklen_t addrlen,
                                 char **addr_out,
                                 int *port_out);


int SocketCommon_setcloexec (int fd, int enable);


int SocketCommon_has_cloexec (int fd);


int SocketCommon_getoption_int (
    int fd, int level, int optname, int *value, Except_T exception_type);


int SocketCommon_getoption_timeval (int fd,
                                    int level,
                                    int optname,
                                    struct timeval *tv,
                                    Except_T exception_type);


int SocketCommon_reverse_lookup (const struct sockaddr *addr,
                                 socklen_t addrlen,
                                 char *host,
                                 socklen_t hostlen,
                                 char *serv,
                                 socklen_t servlen,
                                 int flags,
                                 Except_T exception_type);


int SocketCommon_parse_ip (const char *ip_str, int *family);


int SocketCommon_cidr_match (const char *ip_str, const char *cidr_str);


#define SocketBase_T SocketBase_T
typedef struct SocketBase_T *SocketBase_T;


extern SocketBase_T SocketCommon_new_base (int domain, int type, int protocol);


extern void SocketCommon_free_base (SocketBase_T *base_ptr);


extern void SocketCommon_set_option_int (
    SocketBase_T base, int level, int optname, int value, Except_T exc_type);


extern void SocketCommon_set_ttl (SocketBase_T base,
                                  int family,
                                  int ttl,
                                  Except_T exc_type);


extern void SocketCommon_join_multicast (SocketBase_T base,
                                         const char *group,
                                         const char *interface,
                                         Except_T exc_type);


extern void SocketCommon_leave_multicast (SocketBase_T base,
                                          const char *group,
                                          const char *interface,
                                          Except_T exc_type);


extern void
SocketCommon_set_nonblock (SocketBase_T base, bool enable, Except_T exc_type);


extern size_t
SocketCommon_calculate_total_iov_len (const struct iovec *iov, int iovcnt);


extern void
SocketCommon_validate_iov_bases (const struct iovec *iov, int iovcnt);


extern void
SocketCommon_advance_iov (struct iovec *iov, int iovcnt, size_t bytes);


extern struct iovec *SocketCommon_find_active_iov (struct iovec *iov,
                                                   int iovcnt,
                                                   int *active_iovcnt);


extern void SocketCommon_sync_iov_progress (struct iovec *original,
                                            const struct iovec *copy,
                                            int iovcnt);


extern struct iovec *SocketCommon_alloc_iov_copy (const struct iovec *iov,
                                                  int iovcnt,
                                                  Except_T exc_type);


extern void
SocketCommon_set_cloexec_fd (int fd, bool enable, Except_T exc_type);


extern int SocketCommon_try_bind_address (SocketBase_T base,
                                          const struct sockaddr *addr,
                                          socklen_t addrlen,
                                          Except_T exc_type);


extern int SocketCommon_try_bind_resolved_addresses (SocketBase_T base,
                                                     struct addrinfo *res,
                                                     int family,
                                                     Except_T exc_type);


extern int SocketCommon_handle_bind_error (int err,
                                           const char *addr_str,
                                           Except_T exc_type);


extern void SocketCommon_format_bind_error (const char *host, int port);


extern void SocketCommon_update_local_endpoint (SocketBase_T base);


extern int SocketCommon_get_socket_family (SocketBase_T base);


extern void
SocketCommon_validate_host_not_null (const char *host, Except_T exception_type);


extern struct addrinfo *SocketCommon_copy_addrinfo (const struct addrinfo *src);


extern void SocketCommon_free_addrinfo (struct addrinfo *ai);


extern SocketTimeouts_T socket_default_timeouts;


extern pthread_mutex_t socket_default_timeouts_mutex;


extern void SocketCommon_timeouts_getdefaults (SocketTimeouts_T *timeouts);


extern void
SocketCommon_timeouts_setdefaults (const SocketTimeouts_T *timeouts);


static inline int
SocketCommon_check_bound_ipv4 (const struct sockaddr_storage *addr)
{
  const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
  return sin->sin_port != 0;
}


static inline int
SocketCommon_check_bound_ipv6 (const struct sockaddr_storage *addr)
{
  const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
  return sin6->sin6_port != 0;
}


static inline int
SocketCommon_check_bound_unix (const struct sockaddr_storage *addr)
{
  (void)addr;
  return 1;
}


static inline int
SocketCommon_check_bound_by_family (const struct sockaddr_storage *addr)
{
  if (addr->ss_family == AF_INET)
    return SocketCommon_check_bound_ipv4 (addr);
  else if (addr->ss_family == AF_INET6)
    return SocketCommon_check_bound_ipv6 (addr);
  else if (addr->ss_family == AF_UNIX)
    return SocketCommon_check_bound_unix (addr);
  return 0;
}


struct SocketLiveCount
{
  int count;
  pthread_mutex_t mutex;
};


#define SOCKETLIVECOUNT_STATIC_INIT \
  {                                 \
    0, PTHREAD_MUTEX_INITIALIZER    \
  }


static inline void
SocketLiveCount_increment (struct SocketLiveCount *tracker)
{
  pthread_mutex_lock (&tracker->mutex);
  tracker->count++;
  pthread_mutex_unlock (&tracker->mutex);
}


static inline void
SocketLiveCount_decrement (struct SocketLiveCount *tracker)
{
  pthread_mutex_lock (&tracker->mutex);
  if (tracker->count > 0)
    tracker->count--;
  pthread_mutex_unlock (&tracker->mutex);
}


static inline int
SocketLiveCount_get (struct SocketLiveCount *tracker)
{
  int count;
  pthread_mutex_lock (&tracker->mutex);
  count = tracker->count;
  pthread_mutex_unlock (&tracker->mutex);
  return count;
}


typedef struct SocketDNS_T *SocketDNS_T;


extern SocketDNS_T SocketCommon_get_dns_resolver (void);


extern void SocketCommon_set_dns_timeout (int timeout_ms);


extern int SocketCommon_get_dns_timeout (void);


extern int SocketCommon_wait_for_fd (int fd, short events, int timeout_ms);


extern struct addrinfo *
SocketCommon_resolver_to_addrinfo (const void *result, int port);


extern void SocketCommon_free_resolver_addrinfo (struct addrinfo *ai);


extern void SocketCommon_shutdown_globals (void);

#endif
