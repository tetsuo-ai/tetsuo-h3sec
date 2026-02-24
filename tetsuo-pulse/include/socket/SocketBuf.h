/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETBUF_INCLUDED
#define SOCKETBUF_INCLUDED

#include "core/Arena.h"
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>


#include "core/Except.h"

#define T SocketBuf_T


typedef struct T *T;


extern const Except_T SocketBuf_Failed;


#define SOCKETBUF_INITIAL_CAPACITY 4096


extern T SocketBuf_new (Arena_T arena, size_t capacity);


extern void SocketBuf_release (T *buf);


extern size_t SocketBuf_write (T buf, const void *data, size_t len);


extern size_t SocketBuf_read (T buf, void *data, size_t len);


extern size_t SocketBuf_peek (T buf, void *data, size_t len);


extern void SocketBuf_consume (T buf, size_t len);


extern size_t SocketBuf_available (const T buf);


extern size_t SocketBuf_space (const T buf);


extern int SocketBuf_empty (const T buf);


extern int SocketBuf_full (const T buf);


extern void SocketBuf_clear (T buf);


extern void SocketBuf_secureclear (T buf);


extern void SocketBuf_reserve (T buf, size_t min_space);


extern bool SocketBuf_check_invariants (const T buf);


extern const void *SocketBuf_readptr (T buf, size_t *len);


extern void *SocketBuf_writeptr (T buf, size_t *len);


extern void SocketBuf_written (T buf, size_t len);


extern void SocketBuf_compact (T buf);


extern int SocketBuf_ensure (T buf, size_t min_space);


extern ssize_t SocketBuf_find (T buf, const void *needle, size_t needle_len);


extern ssize_t SocketBuf_readline (T buf, char *line, size_t max_len);

#include <sys/uio.h>


extern ssize_t SocketBuf_readv (T buf, const struct iovec *iov, int iovcnt);


extern ssize_t SocketBuf_writev (T buf, const struct iovec *iov, int iovcnt);


#ifndef SOCKET_INCLUDED
struct Socket_T;
typedef struct Socket_T *Socket_T;
#endif

#ifndef SOCKETASYNC_INCLUDED
struct SocketAsync_T;
typedef struct SocketAsync_T *SocketAsync_T;
#endif


typedef void (*SocketBuf_AsyncCallback) (T buf,
                                         ssize_t bytes,
                                         int err,
                                         void *user_data);


extern void SocketBuf_set_async (T buf, SocketAsync_T async);


extern SocketAsync_T SocketBuf_get_async (const T buf);


extern void SocketBuf_set_socket (T buf, Socket_T socket);


extern Socket_T SocketBuf_get_socket (const T buf);


extern unsigned SocketBuf_flush_async (T buf,
                                       SocketBuf_AsyncCallback cb,
                                       void *user_data,
                                       int flags);


extern unsigned SocketBuf_fill_async (T buf,
                                      size_t max_fill,
                                      SocketBuf_AsyncCallback cb,
                                      void *user_data,
                                      int flags);


extern int SocketBuf_async_available (const T buf);

#undef T
#endif
