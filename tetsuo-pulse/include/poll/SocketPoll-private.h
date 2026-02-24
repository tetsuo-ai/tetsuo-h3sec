/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETPOLL_PRIVATE_INCLUDED
#define SOCKETPOLL_PRIVATE_INCLUDED


#include <pthread.h>

#include "core/Arena.h"
#include "core/SocketConfig.h"
#include "core/SocketTimer-private.h"
#include "core/SocketUtil.h"
#include "poll/SocketPoll.h"
#include "poll/SocketPoll_backend.h"
#include "socket/Socket.h"
#include "socket/SocketAsync.h"


#define T SocketPoll_T


#define SOCKET_DATA_HASH_SIZE SOCKET_HASH_TABLE_SIZE


typedef struct SocketData
{
  Socket_T socket;
  void *data;
  struct SocketData *next;
} SocketData;


typedef struct FdSocketEntry
{
  int fd;
  Socket_T socket;
  struct FdSocketEntry *next;
} FdSocketEntry;


struct T
{
  PollBackend_T backend;
  int maxevents;
  int default_timeout_ms;
  int registered_count;
  int max_registered;
  SocketEvent_T *socketevents;
  Arena_T arena;
  SocketData *socket_data_map[SOCKET_DATA_HASH_SIZE];
  FdSocketEntry *fd_to_socket_map[SOCKET_DATA_HASH_SIZE];
  pthread_mutex_t mutex;
  SocketAsync_T async;
  SocketTimer_heap_T *timer_heap;
  unsigned hash_seed;
};


#define HASH_CHAIN_REMOVE(head, entry_type, key_field, key_value, next_field) \
  do                                                                          \
    {                                                                         \
      entry_type **_pp = (head);                                              \
      while (*_pp)                                                            \
        {                                                                     \
          if ((*_pp)->key_field == (key_value))                               \
            {                                                                 \
              *_pp = (*_pp)->next_field;                                      \
              break;                                                          \
            }                                                                 \
          _pp = &(*_pp)->next_field;                                          \
        }                                                                     \
    }                                                                         \
  while (0)


#define RAISE_POLL_ERROR(e) SOCKET_RAISE_MODULE_ERROR (SocketPoll, e)


extern SocketTimer_heap_T *socketpoll_get_timer_heap (T poll);

#undef T


#endif
