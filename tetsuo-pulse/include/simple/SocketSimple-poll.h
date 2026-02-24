/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_POLL_INCLUDED
#define SOCKETSIMPLE_POLL_INCLUDED


#include "SocketSimple-tcp.h"

#ifdef __cplusplus
extern "C"
{
#endif


  typedef struct SocketSimple_Poll *SocketSimple_Poll_T;


#define SOCKET_SIMPLE_POLL_DEFAULT_MAX_EVENTS 64


#define SOCKET_POLL_TIMEOUT_USE_DEFAULT (-2)


  typedef enum
  {
    SOCKET_SIMPLE_POLL_READ = 0x01,
    SOCKET_SIMPLE_POLL_WRITE = 0x02,
    SOCKET_SIMPLE_POLL_ERROR = 0x04,
    SOCKET_SIMPLE_POLL_HANGUP = 0x08
  } SocketSimple_PollEvents;


  typedef struct SocketSimple_PollEvent
  {
    SocketSimple_Socket_T sock;
    int events;
    void *data;
  } SocketSimple_PollEvent;


  extern SocketSimple_Poll_T Socket_simple_poll_new (int max_events);


  extern void Socket_simple_poll_free (SocketSimple_Poll_T *poll);


  extern int Socket_simple_poll_add (SocketSimple_Poll_T poll,
                                     SocketSimple_Socket_T sock,
                                     int events,
                                     void *data);


  extern int Socket_simple_poll_mod (SocketSimple_Poll_T poll,
                                     SocketSimple_Socket_T sock,
                                     int events,
                                     void *data);


  extern int
  Socket_simple_poll_del (SocketSimple_Poll_T poll, SocketSimple_Socket_T sock);


  extern int Socket_simple_poll_modify_events (SocketSimple_Poll_T poll,
                                               SocketSimple_Socket_T sock,
                                               int add_events,
                                               int remove_events);


  extern int Socket_simple_poll_wait (SocketSimple_Poll_T poll,
                                      SocketSimple_PollEvent *events,
                                      int max_events,
                                      int timeout_ms);


  extern const char *Socket_simple_poll_backend (SocketSimple_Poll_T poll);


  extern int Socket_simple_poll_count (SocketSimple_Poll_T poll);


  extern int Socket_simple_poll_max (SocketSimple_Poll_T poll);


  extern int
  Socket_simple_poll_set_timeout (SocketSimple_Poll_T poll, int timeout_ms);

#ifdef __cplusplus
}
#endif

#endif
