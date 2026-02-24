/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETASYNC_INCLUDED
#define SOCKETASYNC_INCLUDED

#include "core/Except.h"
#include "socket/Socket.h"


#define T SocketAsync_T


typedef struct T *T;


extern const Except_T SocketAsync_Failed;


typedef void (*SocketAsync_Callback) (Socket_T socket,
                                      ssize_t bytes,
                                      int err,
                                      void *user_data);


typedef enum
{


  ASYNC_FLAG_NONE = 0,


  ASYNC_FLAG_ZERO_COPY = 1 << 0,


  ASYNC_FLAG_URGENT = 1 << 1,


  ASYNC_FLAG_NOSYNC = 1 << 2,


  ASYNC_FLAG_FIXED_BUFFER = 1 << 3
} SocketAsync_Flags;


typedef struct SocketAsync_Config
{
  int enable_sqpoll;


  unsigned sqpoll_idle_ms;


  int sqpoll_cpu;


  unsigned ring_size;

} SocketAsync_Config;


#define SOCKETASYNC_CONFIG_DEFAULT \
  {                                \
    0, 1000, -1, 256               \
  }


extern T SocketAsync_new (Arena_T arena);


extern T
SocketAsync_new_with_config (Arena_T arena, const SocketAsync_Config *config);


extern int SocketAsync_is_sqpoll_active (const T async);


extern void SocketAsync_free (T *async);


extern unsigned SocketAsync_send (T async,
                                  Socket_T socket,
                                  const void *buf,
                                  size_t len,
                                  SocketAsync_Callback cb,
                                  void *user_data,
                                  SocketAsync_Flags flags);


extern unsigned SocketAsync_recv (T async,
                                  Socket_T socket,
                                  void *buf,
                                  size_t len,
                                  SocketAsync_Callback cb,
                                  void *user_data,
                                  SocketAsync_Flags flags);


extern int SocketAsync_cancel (T async, unsigned request_id);


extern int SocketAsync_process_completions (T async, int timeout_ms);


extern int SocketAsync_is_available (const T async);


extern const char *SocketAsync_backend_name (const T async);


typedef struct SocketAsync_Op
{
  Socket_T socket;
  int is_send;
  const void *send_buf;
  void *recv_buf;
  size_t len;
  SocketAsync_Callback cb;
  void *user_data;
  SocketAsync_Flags flags;
  unsigned request_id;
} SocketAsync_Op;


extern int
SocketAsync_submit_batch (T async, SocketAsync_Op *ops, size_t count);


extern int SocketAsync_flush (T async);


extern unsigned SocketAsync_pending_count (const T async);


extern int SocketAsync_cancel_all (T async);


typedef enum
{
  ASYNC_BACKEND_AUTO = 0,
  ASYNC_BACKEND_IO_URING,
  ASYNC_BACKEND_KQUEUE,
  ASYNC_BACKEND_POLL,
  ASYNC_BACKEND_NONE
} SocketAsync_Backend;


extern int SocketAsync_backend_available (SocketAsync_Backend backend);


extern int SocketAsync_set_backend (SocketAsync_Backend backend);


extern int SocketAsync_get_progress (T async,
                                     unsigned request_id,
                                     size_t *completed,
                                     size_t *total);


extern unsigned SocketAsync_send_continue (T async, unsigned request_id);


extern unsigned SocketAsync_recv_continue (T async, unsigned request_id);


extern void SocketAsync_set_timeout (T async, int64_t timeout_ms);


extern int64_t SocketAsync_get_timeout (T async);


extern int SocketAsync_expire_stale (T async);


extern unsigned SocketAsync_send_timeout (T async,
                                          Socket_T socket,
                                          const void *buf,
                                          size_t len,
                                          SocketAsync_Callback cb,
                                          void *user_data,
                                          SocketAsync_Flags flags,
                                          int64_t timeout_ms);


extern unsigned SocketAsync_recv_timeout (T async,
                                          Socket_T socket,
                                          void *buf,
                                          size_t len,
                                          SocketAsync_Callback cb,
                                          void *user_data,
                                          SocketAsync_Flags flags,
                                          int64_t timeout_ms);


extern int SocketAsync_register_buffers (T async,
                                         void **bufs,
                                         size_t *lens,
                                         unsigned count);


extern int SocketAsync_unregister_buffers (T async);


extern unsigned SocketAsync_registered_buffer_count (const T async);


extern unsigned SocketAsync_send_fixed (T async,
                                        Socket_T socket,
                                        unsigned buf_index,
                                        size_t offset,
                                        size_t len,
                                        SocketAsync_Callback cb,
                                        void *user_data,
                                        SocketAsync_Flags flags);


extern unsigned SocketAsync_recv_fixed (T async,
                                        Socket_T socket,
                                        unsigned buf_index,
                                        size_t offset,
                                        size_t len,
                                        SocketAsync_Callback cb,
                                        void *user_data,
                                        SocketAsync_Flags flags);


extern int SocketAsync_register_files (T async, int *fds, unsigned count);


extern int SocketAsync_unregister_files (T async);


extern int
SocketAsync_update_registered_fd (T async, unsigned index, int new_fd);


extern int SocketAsync_get_fixed_fd_index (const T async, int fd);


extern unsigned SocketAsync_registered_file_count (const T async);


typedef struct SocketAsync_IOUringInfo
{
  int major;
  int minor;
  int patch;
  int supported;
  int full_support;
  int compiled;
} SocketAsync_IOUringInfo;


extern int SocketAsync_io_uring_available (SocketAsync_IOUringInfo *info);


extern int SocketAsync_get_notification_fd (const T async);

#undef T


#endif
