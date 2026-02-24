/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDGRAM_INCLUDED
#define SOCKETDGRAM_INCLUDED

#include "core/Except.h"
#include "socket/SocketCommon.h"
#include <stddef.h>
#include <sys/socket.h>


#define T SocketDgram_T


typedef struct T *T;


extern const Except_T SocketDgram_Failed;


extern T SocketDgram_new (int domain, int protocol);


extern void SocketDgram_free (T *socket);


extern void SocketDgram_bind (T socket, const char *host, int port);


extern void SocketDgram_connect (T socket, const char *host, int port);


extern ssize_t SocketDgram_sendto (
    T socket, const void *buf, size_t len, const char *host, int port);


extern ssize_t SocketDgram_recvfrom (
    T socket, void *buf, size_t len, char *host, size_t host_len, int *port);


extern ssize_t SocketDgram_send (T socket, const void *buf, size_t len);


extern ssize_t SocketDgram_recv (T socket, void *buf, size_t len);


extern ssize_t SocketDgram_sendall (T socket, const void *buf, size_t len);


extern ssize_t SocketDgram_recvall (T socket, void *buf, size_t len);


extern ssize_t
SocketDgram_sendv (T socket, const struct iovec *iov, int iovcnt);


extern ssize_t SocketDgram_recvv (T socket, struct iovec *iov, int iovcnt);


extern ssize_t
SocketDgram_sendvall (T socket, const struct iovec *iov, int iovcnt);


extern ssize_t SocketDgram_recvvall (T socket, struct iovec *iov, int iovcnt);


extern void SocketDgram_setnonblocking (T socket);


extern void SocketDgram_setreuseaddr (T socket);


extern void SocketDgram_setreuseport (T socket);


extern void SocketDgram_setbroadcast (T socket, int enable);


extern void
SocketDgram_joinmulticast (T socket, const char *group, const char *interface);


extern void
SocketDgram_leavemulticast (T socket, const char *group, const char *interface);


extern void SocketDgram_setttl (T socket, int ttl);


extern void SocketDgram_settimeout (T socket, int timeout_sec);


extern int SocketDgram_gettimeout (T socket);


extern int SocketDgram_getbroadcast (T socket);


extern int SocketDgram_getttl (T socket);


extern int SocketDgram_getrcvbuf (T socket);


extern int SocketDgram_getsndbuf (T socket);


extern int SocketDgram_isconnected (T socket);


extern int SocketDgram_isbound (T socket);


extern int SocketDgram_fd (const T socket);


extern const char *SocketDgram_getlocaladdr (const T socket);


extern int SocketDgram_getlocalport (const T socket);


extern void SocketDgram_setcloexec (T socket, int enable);


extern int SocketDgram_debug_live_count (void);


extern T SocketDgram_bind_udp4 (const char *host, int port);


extern T SocketDgram_bind_udp6 (const char *host, int port);


extern T SocketDgram_bind_udp (const char *host, int port);


#undef T
#endif
