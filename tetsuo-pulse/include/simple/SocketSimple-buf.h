/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_BUF_INCLUDED
#define SOCKETSIMPLE_BUF_INCLUDED


#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C"
{
#endif


  typedef struct SocketSimple_Buf *SocketSimple_Buf_T;


  extern SocketSimple_Buf_T Socket_simple_buf_new (size_t capacity);


  extern void Socket_simple_buf_free (SocketSimple_Buf_T *buf);


  extern ssize_t Socket_simple_buf_write (SocketSimple_Buf_T buf,
                                          const void *data,
                                          size_t len);


  extern void *Socket_simple_buf_writeptr (SocketSimple_Buf_T buf, size_t *len);


  extern int Socket_simple_buf_commit (SocketSimple_Buf_T buf, size_t len);


  extern ssize_t
  Socket_simple_buf_read (SocketSimple_Buf_T buf, void *data, size_t len);


  extern ssize_t
  Socket_simple_buf_peek (SocketSimple_Buf_T buf, void *data, size_t len);


  extern const void *
  Socket_simple_buf_readptr (SocketSimple_Buf_T buf, size_t *len);


  extern int Socket_simple_buf_consume (SocketSimple_Buf_T buf, size_t len);


  extern ssize_t Socket_simple_buf_readline (SocketSimple_Buf_T buf,
                                             char *line,
                                             size_t maxlen);


  extern size_t Socket_simple_buf_available (SocketSimple_Buf_T buf);


  extern size_t Socket_simple_buf_space (SocketSimple_Buf_T buf);


  extern size_t Socket_simple_buf_capacity (SocketSimple_Buf_T buf);


  extern int Socket_simple_buf_empty (SocketSimple_Buf_T buf);


  extern int Socket_simple_buf_full (SocketSimple_Buf_T buf);


  extern void Socket_simple_buf_clear (SocketSimple_Buf_T buf);


  extern void Socket_simple_buf_clear_secure (SocketSimple_Buf_T buf);


  extern int
  Socket_simple_buf_reserve (SocketSimple_Buf_T buf, size_t min_space);


  extern int Socket_simple_buf_compact (SocketSimple_Buf_T buf);


  extern ssize_t Socket_simple_buf_find (SocketSimple_Buf_T buf,
                                         const void *needle,
                                         size_t needle_len);

#include <sys/uio.h>


  extern ssize_t Socket_simple_buf_readv (SocketSimple_Buf_T buf,
                                          const struct iovec *iov,
                                          int iovcnt);


  extern ssize_t Socket_simple_buf_writev (SocketSimple_Buf_T buf,
                                           const struct iovec *iov,
                                           int iovcnt);

#ifdef __cplusplus
}
#endif

#endif
