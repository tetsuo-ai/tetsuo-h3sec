/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETPOLL_INCLUDED
#define SOCKETPOLL_INCLUDED

#include "core/Except.h"
#include "core/SocketTimer.h"
#include "socket/Socket.h"


struct SocketAsync_T;
typedef struct SocketAsync_T *SocketAsync_T;


#define T SocketPoll_T
typedef struct T *T;


extern const Except_T SocketPoll_Failed;


typedef enum
{
  POLL_READ = 1 << 0,
  POLL_WRITE = 1 << 1,
  POLL_ERROR = 1 << 2,
  POLL_HANGUP = 1 << 3
} SocketPoll_Events;


typedef struct SocketEvent
{
  Socket_T socket;
  void *data;
  unsigned events;
} SocketEvent_T;


#define SOCKET_POLL_TIMEOUT_USE_DEFAULT (-2)


extern T SocketPoll_new (int maxevents);


extern void SocketPoll_free (T *poll);


extern void
SocketPoll_add (T poll, Socket_T socket, unsigned events, void *data);


extern void
SocketPoll_mod (T poll, Socket_T socket, unsigned events, void *data);


extern void SocketPoll_del (T poll, Socket_T socket);


extern int SocketPoll_getdefaulttimeout (T poll);


extern void SocketPoll_setdefaulttimeout (T poll, int timeout);


extern int SocketPoll_wait (T poll, SocketEvent_T **events, int timeout);


extern SocketAsync_T SocketPoll_get_async (T poll);


extern int SocketPoll_getmaxregistered (T poll);


extern void SocketPoll_setmaxregistered (T poll, int max);


extern int SocketPoll_getregisteredcount (T poll);


extern const char *SocketPoll_get_backend_name (T poll);


extern int
SocketPoll_get_registered_sockets (T poll, Socket_T *sockets, int max);


extern void SocketPoll_modify_events (T poll,
                                      Socket_T socket,
                                      unsigned add_events,
                                      unsigned remove_events);

#undef T

#endif
