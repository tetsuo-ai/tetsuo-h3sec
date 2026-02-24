/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETASYNC_PRIVATE_H_INCLUDED
#define SOCKETASYNC_PRIVATE_H_INCLUDED

#include "core/Arena.h"
#include "core/SocketConfig.h"
#include "socket/Socket.h"
#include "socket/SocketAsync.h"


struct AsyncRequest
{
  unsigned request_id;


  Socket_T socket;


  SocketAsync_Callback cb;


  void *user_data;


  enum AsyncRequestType
  {


    REQ_SEND,


    REQ_RECV
  } type;


  const void *send_buf;


  void *recv_buf;


  size_t len;


  size_t completed;


  int64_t submitted_at;


  int64_t deadline_ms;


  SocketAsync_Flags flags;


  struct AsyncRequest *next;
};


struct SocketAsync_T
{
  Arena_T arena;


  struct AsyncRequest *requests[SOCKET_HASH_TABLE_SIZE];


  unsigned next_request_id;


  pthread_mutex_t mutex;


#if SOCKET_HAS_IO_URING


  struct io_uring *ring;


  int io_uring_fd;


  unsigned pending_sqe_count;


  int sqpoll_active;


  unsigned ring_size;


  struct iovec *registered_bufs;


  unsigned registered_buf_count;


  int *registered_fds;


  unsigned registered_fd_count;
#elif defined(__APPLE__) || defined(__FreeBSD__)


  int kqueue_fd;
#else


  int fallback_mode;
#endif


  int available;


  const char *backend_name;


  int64_t request_timeout_ms;
};


#endif
