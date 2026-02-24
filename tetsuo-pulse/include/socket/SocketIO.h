/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETIO_INCLUDED
#define SOCKETIO_INCLUDED

#include "socket/Socket.h"
#include <errno.h>
#include <stddef.h>
#include <sys/uio.h>

#if SOCKET_HAS_TLS
#include <openssl/ssl.h>
#endif

#define T Socket_T


extern ssize_t
socket_send_internal (T socket, const void *buf, size_t len, int flags);


extern ssize_t
socket_recv_internal (T socket, void *buf, size_t len, int flags);


extern ssize_t socket_sendv_internal (T socket,
                                      const struct iovec *iov,
                                      int iovcnt,
                                      int flags);


extern ssize_t
socket_recvv_internal (T socket, struct iovec *iov, int iovcnt, int flags);


extern int socket_is_tls_enabled (const T socket);


extern int socket_tls_want_read (const T socket);


extern int socket_tls_want_write (const T socket);

#if SOCKET_HAS_TLS


extern int socket_handle_ssl_error (T socket, SSL *ssl, int ssl_result);


extern SSL *socket_get_ssl (T socket);


extern SSL *socket_validate_tls_ready (T socket);
#endif


static inline int
socketio_is_wouldblock (void)
{
  return errno == EAGAIN || errno == EWOULDBLOCK;
}


static inline int
socketio_is_connection_closed_send (void)
{
  return errno == EPIPE || errno == ECONNRESET;
}


static inline int
socketio_is_connection_closed_recv (void)
{
  return errno == ECONNRESET;
}

#undef T
#endif
