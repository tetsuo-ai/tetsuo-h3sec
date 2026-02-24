/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETCOMMON_PRIVATE_INCLUDED
#define SOCKETCOMMON_PRIVATE_INCLUDED


#include "core/Arena.h"
#include "core/SocketConfig.h"
#include "core/SocketUtil.h"
#include "socket/Socket.h"
#include "socket/SocketCommon.h"
#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <sys/socket.h>


struct SocketBase_T
{
  int fd;
  Arena_T arena;
  int domain;
  int type;
  int protocol;
  pthread_mutex_t mutex;


  struct sockaddr_storage local_addr;
  socklen_t local_addrlen;
  char *localaddr;

  int localport;

  struct sockaddr_storage remote_addr;
  socklen_t remote_addrlen;
  char *remoteaddr;

  int remoteport;

  SocketTimeouts_T timeouts;


  SocketStats_T stats;
};


extern int SocketBase_fd (SocketBase_T base);


extern Arena_T SocketBase_arena (SocketBase_T base);


extern int SocketBase_domain (SocketBase_T base);


static inline char *
SocketBase_remoteaddr (SocketBase_T base)
{
  return base ? base->remoteaddr : NULL;
}


static inline int
SocketBase_remoteport (SocketBase_T base)
{
  return base ? base->remoteport : 0;
}


static inline char *
SocketBase_localaddr (SocketBase_T base)
{
  return base ? base->localaddr : NULL;
}


static inline int
SocketBase_localport (SocketBase_T base)
{
  return base ? base->localport : 0;
}


static inline SocketTimeouts_T *
SocketBase_timeouts (SocketBase_T base)
{
  return base ? &base->timeouts : NULL;
}


extern void
SocketBase_set_timeouts (SocketBase_T base, const SocketTimeouts_T *timeouts);


extern int
SocketCommon_create_fd (int domain, int type, int protocol, Except_T exc_type);


extern void SocketCommon_init_base (SocketBase_T base,
                                    int fd,
                                    int domain,
                                    int type,
                                    int protocol,
                                    Except_T exc_type);


extern int SocketCommon_get_family (SocketBase_T base,
                                    bool raise_on_fail,
                                    Except_T exc_type);


extern void SocketCommon_setreuseaddr (SocketBase_T base, Except_T exc_type);


extern void SocketCommon_setreuseport (SocketBase_T base, Except_T exc_type);


extern void
SocketCommon_settimeout (SocketBase_T base, int timeout_sec, Except_T exc_type);


extern void SocketCommon_setcloexec_with_error (SocketBase_T base,
                                                int enable,
                                                Except_T exc_type);


extern void SocketCommon_disable_sigpipe (int fd);


extern struct addrinfo *SocketCommon_copy_addrinfo (const struct addrinfo *src);


extern const char *socketcommon_get_safe_host (const char *host);


extern int socketcommon_validate_hostname_internal (const char *host,
                                                    int use_exceptions,
                                                    Except_T exception_type,
                                                    size_t *out_len);


extern bool socketcommon_is_ip_address (const char *host);


extern void
socketcommon_convert_port_to_string (int port, char *port_str, size_t bufsize);


extern const Except_T Socket_Failed;


extern const Except_T SocketDgram_Failed;


extern const Except_T SocketCommon_Failed;


extern int socketcommon_sanitize_timeout (int timeout_ms);


static inline int
socket_poll_eintr_retry (struct pollfd *pfd, int timeout_ms)
{
  int result;
  while ((result = poll (pfd, 1, timeout_ms)) < 0 && errno == EINTR)
    ;
  return result;
}


static inline int
socket_check_so_error (int fd)
{
  int error = 0;
  socklen_t error_len = sizeof (error);

  if (getsockopt (fd, SOCKET_SOL_SOCKET, SO_ERROR, &error, &error_len) < 0)
    return -1;

  if (error != 0)
    {
      errno = error;
      return -1;
    }

  return 0;
}


#define SOCKET_INIT_POLLFD(pfd, fd_val, ev) \
  do                                        \
    {                                       \
      (pfd).fd = (fd_val);                  \
      (pfd).events = (short)(ev);           \
      (pfd).revents = 0;                    \
    }                                       \
  while (0)


static inline void
socket_clear_nonblock (int fd)
{
  int flags = fcntl (fd, F_GETFL);
  if (flags >= 0)
    fcntl (fd, F_SETFL, flags & ~O_NONBLOCK);
}


static inline void
socket_common_restore_blocking_mode (int fd,
                                     int original_flags,
                                     const char *component)
{
  if (fcntl (fd, F_SETFL, original_flags) < 0)
    {
      SocketLog_emitf (SOCKET_LOG_WARN,
                       component,
                       "Failed to restore blocking mode (fd=%d, errno=%d): %s",
                       fd,
                       errno,
                       Socket_safe_strerror (errno));
    }
}

#endif
