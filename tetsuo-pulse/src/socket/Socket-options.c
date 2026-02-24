/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <assert.h>
#include <errno.h>
#include <fcntl.h>

#include <netinet/tcp.h>
#include <pthread.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "core/SocketConfig.h"
#include "core/SocketUtil.h"
#include "socket/Socket-private.h"
#include "socket/Socket.h"
#include "socket/SocketCommon.h"

#define T Socket_T


SOCKET_DECLARE_MODULE_EXCEPTION (SocketOptions);


#define RAISE_MODULE_ERROR(e) SOCKET_RAISE_MODULE_ERROR (SocketOptions, e)
#define RAISE_FMT(e, fmt, ...) \
  SOCKET_RAISE_FMT (SocketOptions, e, fmt, ##__VA_ARGS__)
#define RAISE_MSG(e, fmt, ...) \
  SOCKET_RAISE_MSG (SocketOptions, e, fmt, ##__VA_ARGS__)


static int socket_get_tcp_int_quiet (int fd, int optname, int *out);
static int socket_get_tcp_uint_quiet (int fd, int optname, unsigned int *out);
static int
socket_get_tcp_string_quiet (int fd, int optname, char *buf, size_t buflen);
static int socket_getbuf_size (T socket, int optname);
static void
socket_setbuf_size (T socket, int optname, int size, const char *buf_type);


extern int socketcommon_sanitize_timeout (int timeout_ms);


void
Socket_setnonblocking (T socket)
{
  assert (socket);
  SocketCommon_set_nonblock (socket->base, true, Socket_Failed);
}


void
Socket_setreuseaddr (T socket)
{
  assert (socket);
  SocketCommon_setreuseaddr (socket->base, Socket_Failed);
}


void
Socket_setreuseport (T socket)
{
  assert (socket);
  SocketCommon_setreuseport (socket->base, Socket_Failed);
}


void
Socket_setcloexec (T socket, int enable)
{
  assert (socket);
  int val = (enable != 0) ? 1 : 0;
  SocketCommon_setcloexec_with_error (socket->base, val, Socket_Failed);
}


void
Socket_settimeout (T socket, int timeout_sec)
{
  assert (socket);
  SocketCommon_settimeout (socket->base, timeout_sec, Socket_Failed);
}


int
Socket_gettimeout (T socket)
{
  struct timeval tv;

  assert (socket);

  SocketCommon_getoption_timeval (SocketBase_fd (socket->base),
                                  SOCKET_SOL_SOCKET,
                                  SOCKET_SO_RCVTIMEO,
                                  &tv,
                                  Socket_Failed);

  return (int)tv.tv_sec;
}


void
Socket_timeouts_get (const T socket, SocketTimeouts_T *timeouts)
{
  assert (socket);
  assert (timeouts);

  *timeouts = socket->base->timeouts;
}


void
Socket_timeouts_set (T socket, const SocketTimeouts_T *timeouts)
{
  assert (socket);

  if (timeouts == NULL)
    {
      pthread_mutex_lock (&socket_default_timeouts_mutex);
      socket->base->timeouts = socket_default_timeouts;
      pthread_mutex_unlock (&socket_default_timeouts_mutex);
      return;
    }

  socket->base->timeouts.connect_timeout_ms
      = socketcommon_sanitize_timeout (timeouts->connect_timeout_ms);
  socket->base->timeouts.dns_timeout_ms
      = socketcommon_sanitize_timeout (timeouts->dns_timeout_ms);
  socket->base->timeouts.operation_timeout_ms
      = socketcommon_sanitize_timeout (timeouts->operation_timeout_ms);
}


void
Socket_timeouts_getdefaults (SocketTimeouts_T *timeouts)
{
  SocketCommon_timeouts_getdefaults (timeouts);
}


void
Socket_timeouts_setdefaults (const SocketTimeouts_T *timeouts)
{
  SocketCommon_timeouts_setdefaults (timeouts);
}


void
Socket_timeouts_set_extended (T socket,
                              const SocketTimeouts_Extended_T *extended)
{
  assert (socket);
  assert (extended);

  if (extended->dns_timeout_ms != 0)
    socket->base->timeouts.dns_timeout_ms
        = socketcommon_sanitize_timeout (extended->dns_timeout_ms);

  if (extended->connect_timeout_ms != 0)
    socket->base->timeouts.connect_timeout_ms
        = socketcommon_sanitize_timeout (extended->connect_timeout_ms);

  if (extended->operation_timeout_ms != 0)
    socket->base->timeouts.operation_timeout_ms
        = socketcommon_sanitize_timeout (extended->operation_timeout_ms);
  else if (extended->tls_timeout_ms != 0)
    socket->base->timeouts.operation_timeout_ms
        = socketcommon_sanitize_timeout (extended->tls_timeout_ms);
}


void
Socket_timeouts_get_extended (const T socket,
                              SocketTimeouts_Extended_T *extended)
{
  assert (socket);
  assert (extended);

  extended->dns_timeout_ms = socket->base->timeouts.dns_timeout_ms;
  extended->connect_timeout_ms = socket->base->timeouts.connect_timeout_ms;
  extended->tls_timeout_ms = socket->base->timeouts.operation_timeout_ms;
  extended->request_timeout_ms = 0;
  extended->operation_timeout_ms = socket->base->timeouts.operation_timeout_ms;
}

void
Socket_shutdown (T socket, int how)
{
  assert (socket);

  if (how != SOCKET_SHUT_RD && how != SOCKET_SHUT_WR && how != SOCKET_SHUT_RDWR)
    RAISE_MSG (Socket_Failed,
               "Invalid shutdown mode %d: must be SHUT_RD (0), SHUT_WR (1), or "
               "SHUT_RDWR (2)",
               how);

  if (shutdown (SocketBase_fd (socket->base), how) < 0)
    RAISE_FMT (Socket_Failed,
               "shutdown failed on fd %d (how=%d): %s",
               SocketBase_fd (socket->base),
               how,
               Socket_safe_strerror (errno));
}


static int
socket_get_option_quiet (
    int fd, int level, int optname, void *optval, socklen_t *optlen)
{
  assert (fd >= 0);
  assert (optval);
  assert (optlen);

  return getsockopt (fd, level, optname, optval, optlen) == 0 ? 0 : -1;
}


static int
socket_get_tcp_int_quiet (int fd, int optname, int *out)
{
  socklen_t len = sizeof (*out);
  *out = 0;
  return socket_get_option_quiet (fd, SOCKET_IPPROTO_TCP, optname, out, &len);
}


static int
socket_get_tcp_uint_quiet (int fd, int optname, unsigned int *out)
{
  socklen_t len = sizeof (*out);
  *out = 0;
  return socket_get_option_quiet (fd, SOCKET_IPPROTO_TCP, optname, out, &len);
}


static int
socket_get_tcp_string_quiet (int fd, int optname, char *buf, size_t buflen)
{
  assert (fd >= 0);
  assert (buf);
  assert (buflen > 0);
  socklen_t len = (socklen_t)buflen;
  if (socket_get_option_quiet (fd, SOCKET_IPPROTO_TCP, optname, buf, &len) < 0)
    return -1;
  if (len > (socklen_t)buflen)
    {
      errno = EMSGSIZE;
      return -1;
    }
  buf[buflen - 1] = '\0';
  return 0;
}


void
Socket_setkeepalive (T socket, int idle, int interval, int count)
{
  assert (socket);
  if (idle <= 0 || interval <= 0 || count <= 0)
    RAISE_MSG (Socket_Failed,
               "Invalid keepalive parameters (idle=%d, interval=%d, "
               "count=%d): all must be > 0",
               idle,
               interval,
               count);
  if (idle > SOCKET_KEEPALIVE_MAX_IDLE
      || interval > SOCKET_KEEPALIVE_MAX_INTERVAL
      || count > SOCKET_KEEPALIVE_MAX_COUNT)
    {
      RAISE_MSG (Socket_Failed,
                 "Unreasonable keepalive parameters (idle=%d, interval=%d, "
                 "count=%d): values too large (max idle=%d, interval=%d, "
                 "count=%d)",
                 idle,
                 interval,
                 count,
                 SOCKET_KEEPALIVE_MAX_IDLE,
                 SOCKET_KEEPALIVE_MAX_INTERVAL,
                 SOCKET_KEEPALIVE_MAX_COUNT);
    }
  SocketCommon_set_option_int (
      socket->base, SOCKET_SOL_SOCKET, SOCKET_SO_KEEPALIVE, 1, Socket_Failed);
#ifdef TCP_KEEPIDLE
  SocketCommon_set_option_int (socket->base,
                               SOCKET_IPPROTO_TCP,
                               SOCKET_TCP_KEEPIDLE,
                               idle,
                               Socket_Failed);
#endif
#ifdef TCP_KEEPINTVL
  SocketCommon_set_option_int (socket->base,
                               SOCKET_IPPROTO_TCP,
                               SOCKET_TCP_KEEPINTVL,
                               interval,
                               Socket_Failed);
#endif
#ifdef TCP_KEEPCNT
  SocketCommon_set_option_int (socket->base,
                               SOCKET_IPPROTO_TCP,
                               SOCKET_TCP_KEEPCNT,
                               count,
                               Socket_Failed);
#endif
}

void
Socket_getkeepalive (T socket, int *idle, int *interval, int *count)
{
  int keepalive_enabled = 0;
  int fd;

  assert (socket);
  assert (idle);
  assert (interval);
  assert (count);

  fd = SocketBase_fd (socket->base);

  SocketCommon_getoption_int (fd,
                              SOCKET_SOL_SOCKET,
                              SOCKET_SO_KEEPALIVE,
                              &keepalive_enabled,
                              Socket_Failed);

  *idle = 0;
  *interval = 0;
  *count = 0;

  if (!keepalive_enabled)
    return;

#ifdef TCP_KEEPIDLE
  SocketCommon_getoption_int (
      fd, SOCKET_IPPROTO_TCP, SOCKET_TCP_KEEPIDLE, idle, Socket_Failed);
#endif

#ifdef TCP_KEEPINTVL
  SocketCommon_getoption_int (
      fd, SOCKET_IPPROTO_TCP, SOCKET_TCP_KEEPINTVL, interval, Socket_Failed);
#endif

#ifdef TCP_KEEPCNT
  SocketCommon_getoption_int (
      fd, SOCKET_IPPROTO_TCP, SOCKET_TCP_KEEPCNT, count, Socket_Failed);
#endif
}


void
Socket_setnodelay (T socket, int nodelay)
{
  assert (socket);
  int val = (nodelay != 0) ? 1 : 0;
  SocketCommon_set_option_int (
      socket->base, SOCKET_IPPROTO_TCP, SOCKET_TCP_NODELAY, val, Socket_Failed);
}


int
Socket_getnodelay (T socket)
{
  int nodelay = 0;

  assert (socket);

  SocketCommon_getoption_int (SocketBase_fd (socket->base),
                              SOCKET_IPPROTO_TCP,
                              SOCKET_TCP_NODELAY,
                              &nodelay,
                              Socket_Failed);

  return nodelay;
}

void
Socket_setcongestion (T socket, const char *algorithm)
{
  assert (socket);

#if SOCKET_HAS_TCP_CONGESTION
  if (algorithm == NULL || *algorithm == '\0')
    {
      RAISE_MSG (Socket_Failed,
                 "Invalid congestion algorithm: null or empty string");
    }
  size_t alen = strnlen (algorithm, SOCKET_MAX_CONGESTION_ALGO_LEN + 1);
  if (alen > SOCKET_MAX_CONGESTION_ALGO_LEN)
    {
      RAISE_MSG (Socket_Failed,
                 "Congestion algorithm name too long (maximum %d characters)",
                 SOCKET_MAX_CONGESTION_ALGO_LEN);
    }
  if (setsockopt (SocketBase_fd (socket->base),
                  SOCKET_IPPROTO_TCP,
                  SOCKET_TCP_CONGESTION,
                  algorithm,
                  (socklen_t)(alen + 1))
      < 0)
    RAISE_FMT (Socket_Failed,
               "Failed to set TCP_CONGESTION (algorithm=%.*s)",
               (int)alen,
               algorithm);
#else
  RAISE_MSG (Socket_Failed, "TCP_CONGESTION not supported on this platform");
#endif
}

int
Socket_getcongestion (T socket, char *algorithm, size_t len)
{
  assert (socket);
  assert (algorithm);
  assert (len > 0);

#if SOCKET_HAS_TCP_CONGESTION
  int fd = SocketBase_fd (socket->base);
  return socket_get_tcp_string_quiet (
      fd, SOCKET_TCP_CONGESTION, algorithm, len);
#else
  return -1;
#endif
}

void
Socket_setrcvbuf (T socket, int size)
{
  socket_setbuf_size (socket, SOCKET_SO_RCVBUF, size, "receive");
}

void
Socket_setsndbuf (T socket, int size)
{
  socket_setbuf_size (socket, SOCKET_SO_SNDBUF, size, "send");
}

int
Socket_getrcvbuf (T socket)
{
  return socket_getbuf_size (socket, SOCKET_SO_RCVBUF);
}

int
Socket_getsndbuf (T socket)
{
  return socket_getbuf_size (socket, SOCKET_SO_SNDBUF);
}


static int
socket_getbuf_size (T socket, int optname)
{
  assert (socket);
  int fd = SocketBase_fd (socket->base);
  int bufsize = 0;
  SocketCommon_getoption_int (
      fd, SOCKET_SOL_SOCKET, optname, &bufsize, Socket_Failed);
  return bufsize;
}


static void
socket_setbuf_size (T socket, int optname, int size, const char *buf_type)
{
  assert (socket);
  assert (size > 0);
  if (!SOCKET_VALID_BUFFER_SIZE ((size_t)size))
    {
      RAISE_FMT (Socket_Failed,
                 "Invalid %s buffer size %d (min=%zu, max=%zu)",
                 buf_type,
                 size,
                 (size_t)SOCKET_MIN_BUFFER_SIZE,
                 (size_t)SOCKET_MAX_BUFFER_SIZE);
    }
  SocketCommon_set_option_int (
      socket->base, SOCKET_SOL_SOCKET, optname, size, Socket_Failed);
}

void
Socket_setfastopen (T socket, int enable)
{
  assert (socket);
  int val = (enable != 0) ? 1 : 0;
#if SOCKET_HAS_TCP_FASTOPEN
  SocketCommon_set_option_int (socket->base,
                               SOCKET_IPPROTO_TCP,
                               SOCKET_TCP_FASTOPEN,
                               val,
                               Socket_Failed);
#else
  RAISE_MSG (Socket_Failed, "TCP_FASTOPEN not supported on this platform");
#endif
}

int
Socket_getfastopen (T socket)
{
  assert (socket);

#if SOCKET_HAS_TCP_FASTOPEN
  int fd = SocketBase_fd (socket->base);
  int opt;
  if (socket_get_tcp_int_quiet (fd, SOCKET_TCP_FASTOPEN, &opt) < 0)
    return -1;
  return opt;
#else
  return -1;
#endif
}

void
Socket_setusertimeout (T socket, unsigned int timeout_ms)
{
  assert (socket);
  assert (timeout_ms > 0);
  if (timeout_ms > INT_MAX)
    {
      RAISE_MSG (Socket_Failed,
                 "User timeout value %u exceeds maximum supported %d",
                 timeout_ms,
                 INT_MAX);
    }

#if SOCKET_HAS_TCP_USER_TIMEOUT
  SocketCommon_set_option_int (socket->base,
                               SOCKET_IPPROTO_TCP,
                               SOCKET_TCP_USER_TIMEOUT,
                               (int)timeout_ms,
                               Socket_Failed);
#else
  RAISE_MSG (Socket_Failed, "TCP_USER_TIMEOUT not supported on this platform");
#endif
}

unsigned int
Socket_getusertimeout (T socket)
{
  assert (socket);

#if SOCKET_HAS_TCP_USER_TIMEOUT
  int fd = SocketBase_fd (socket->base);
  unsigned int timeout_ms;
  if (socket_get_tcp_uint_quiet (fd, SOCKET_TCP_USER_TIMEOUT, &timeout_ms) < 0)
    return 0;
  return timeout_ms;
#else
  return 0;
#endif
}


#if SOCKET_HAS_TCP_DEFER_ACCEPT
static void
set_deferaccept_linux (int fd, int timeout_sec)
{
  if (setsockopt (fd,
                  SOCKET_IPPROTO_TCP,
                  SOCKET_TCP_DEFER_ACCEPT,
                  &timeout_sec,
                  sizeof (timeout_sec))
      < 0)
    RAISE_FMT (Socket_Failed,
               "Failed to set TCP_DEFER_ACCEPT (timeout_sec=%d)",
               timeout_sec);
}
#endif


#if SOCKET_HAS_SO_ACCEPTFILTER
static void
set_acceptfilter_bsd (int fd, int enable)
{
  struct accept_filter_arg afa;
  memset (&afa, 0, sizeof (afa));

  if (enable)
    {
      strncpy (afa.af_name, "dataready", sizeof (afa.af_name) - 1);
      if (setsockopt (fd, SOL_SOCKET, SO_ACCEPTFILTER, &afa, sizeof (afa)) < 0)
        RAISE_FMT (Socket_Failed, "Failed to set SO_ACCEPTFILTER dataready");
    }
  else
    {
      if (setsockopt (fd, SOL_SOCKET, SO_ACCEPTFILTER, &afa, sizeof (afa)) < 0
          && errno != EINVAL)
        RAISE_FMT (Socket_Failed, "Failed to clear SO_ACCEPTFILTER");
    }
}
#endif

void
Socket_setdeferaccept (T socket, int timeout_sec)
{
  assert (socket);

  if (timeout_sec < 0)
    RAISE_MSG (Socket_Failed,
               "Invalid defer accept timeout: %d (must be >= 0)",
               timeout_sec);
  if (timeout_sec > SOCKET_MAX_DEFER_ACCEPT_SEC)
    {
      RAISE_MSG (Socket_Failed,
                 "Defer accept timeout too large: %d (maximum %d seconds)",
                 timeout_sec,
                 SOCKET_MAX_DEFER_ACCEPT_SEC);
    }

#if SOCKET_HAS_TCP_DEFER_ACCEPT
  set_deferaccept_linux (SocketBase_fd (socket->base), timeout_sec);
#elif SOCKET_HAS_SO_ACCEPTFILTER
  set_acceptfilter_bsd (SocketBase_fd (socket->base), timeout_sec > 0);
#else
  RAISE_MSG (Socket_Failed,
             "TCP_DEFER_ACCEPT/SO_ACCEPTFILTER not supported on this platform");
#endif
}


#if SOCKET_HAS_TCP_DEFER_ACCEPT
static int
get_deferaccept_linux (int fd)
{
  int timeout_sec = 0;

  SocketCommon_getoption_int (fd,
                              SOCKET_IPPROTO_TCP,
                              SOCKET_TCP_DEFER_ACCEPT,
                              &timeout_sec,
                              Socket_Failed);

  return timeout_sec;
}
#endif


#if SOCKET_HAS_SO_ACCEPTFILTER
static int
get_acceptfilter_bsd (int fd)
{
  struct accept_filter_arg afa;
  socklen_t optlen = sizeof (afa);

  memset (&afa, 0, sizeof (afa));

  if (getsockopt (fd, SOL_SOCKET, SO_ACCEPTFILTER, &afa, &optlen) < 0)
    {
      if (errno == EINVAL)
        return 0;
      RAISE_FMT (Socket_Failed, "Failed to get SO_ACCEPTFILTER");
    }

  return (afa.af_name[0] != '\0') ? 1 : 0;
}
#endif

int
Socket_getdeferaccept (T socket)
{
  assert (socket);

#if SOCKET_HAS_TCP_DEFER_ACCEPT
  return get_deferaccept_linux (SocketBase_fd (socket->base));
#elif SOCKET_HAS_SO_ACCEPTFILTER
  return get_acceptfilter_bsd (SocketBase_fd (socket->base));
#else
  RAISE_MSG (Socket_Failed,
             "TCP_DEFER_ACCEPT/SO_ACCEPTFILTER not supported on this platform");
  return 0;
#endif
}

#undef T
