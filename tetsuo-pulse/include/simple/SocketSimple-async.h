/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_ASYNC_INCLUDED
#define SOCKETSIMPLE_ASYNC_INCLUDED


#include "SocketSimple-tcp.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif


  typedef struct SocketSimple_Async *SocketSimple_Async_T;


  typedef void (*SocketSimple_AsyncCallback) (SocketSimple_Socket_T socket,
                                              ssize_t bytes,
                                              int err,
                                              void *user_data);


  typedef enum
  {
    SOCKET_SIMPLE_ASYNC_NONE = 0x00,
    SOCKET_SIMPLE_ASYNC_PRIORITY = 0x01
  } SocketSimple_AsyncFlags;


  extern SocketSimple_Async_T Socket_simple_async_new (void);


  extern void Socket_simple_async_free (SocketSimple_Async_T *async);


  extern unsigned Socket_simple_async_send (SocketSimple_Async_T async,
                                            SocketSimple_Socket_T socket,
                                            const void *buf,
                                            size_t len,
                                            SocketSimple_AsyncCallback cb,
                                            void *user_data,
                                            SocketSimple_AsyncFlags flags);


  extern unsigned Socket_simple_async_recv (SocketSimple_Async_T async,
                                            SocketSimple_Socket_T socket,
                                            void *buf,
                                            size_t len,
                                            SocketSimple_AsyncCallback cb,
                                            void *user_data,
                                            SocketSimple_AsyncFlags flags);


  extern unsigned
  Socket_simple_async_send_timeout (SocketSimple_Async_T async,
                                    SocketSimple_Socket_T socket,
                                    const void *buf,
                                    size_t len,
                                    SocketSimple_AsyncCallback cb,
                                    void *user_data,
                                    SocketSimple_AsyncFlags flags,
                                    int64_t timeout_ms);


  extern unsigned
  Socket_simple_async_recv_timeout (SocketSimple_Async_T async,
                                    SocketSimple_Socket_T socket,
                                    void *buf,
                                    size_t len,
                                    SocketSimple_AsyncCallback cb,
                                    void *user_data,
                                    SocketSimple_AsyncFlags flags,
                                    int64_t timeout_ms);


  extern int
  Socket_simple_async_process (SocketSimple_Async_T async, int timeout_ms);


  extern int
  Socket_simple_async_cancel (SocketSimple_Async_T async, unsigned request_id);


  extern int Socket_simple_async_cancel_all (SocketSimple_Async_T async);


  extern int Socket_simple_async_get_progress (SocketSimple_Async_T async,
                                               unsigned request_id,
                                               size_t *completed,
                                               size_t *total);


  extern unsigned Socket_simple_async_send_continue (SocketSimple_Async_T async,
                                                     unsigned request_id);


  extern unsigned Socket_simple_async_recv_continue (SocketSimple_Async_T async,
                                                     unsigned request_id);


  extern void Socket_simple_async_set_timeout (SocketSimple_Async_T async,
                                               int64_t timeout_ms);


  extern int64_t Socket_simple_async_get_timeout (SocketSimple_Async_T async);


  extern int Socket_simple_async_expire_stale (SocketSimple_Async_T async);


  extern int Socket_simple_async_is_available (SocketSimple_Async_T async);


  extern const char *
  Socket_simple_async_backend_name (SocketSimple_Async_T async);

#ifdef __cplusplus
}
#endif

#endif
