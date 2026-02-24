/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETPOLL_BACKEND_INCLUDED
#define SOCKETPOLL_BACKEND_INCLUDED


#include "core/Arena.h"
#include "poll/SocketPoll.h"
#include "socket/Socket.h"


typedef struct PollBackend_T *PollBackend_T;


#ifndef VALIDATE_MAXEVENTS
#define VALIDATE_MAXEVENTS(maxevents, event_type)               \
  do                                                            \
    {                                                           \
      if ((maxevents) <= 0)                                     \
        {                                                       \
          errno = EINVAL;                                       \
          return NULL;                                          \
        }                                                       \
      if ((size_t)(maxevents) > SIZE_MAX / sizeof (event_type)) \
        {                                                       \
          errno = EOVERFLOW;                                    \
          return NULL;                                          \
        }                                                       \
    }                                                           \
  while (0)
#endif


#define TIMEOUT_MS_TO_TIMESPEC(timeout_ms, ts)                        \
  do                                                                  \
    {                                                                 \
      (ts)->tv_sec = (timeout_ms) / SOCKET_MS_PER_SECOND;             \
      (ts)->tv_nsec                                                   \
          = ((timeout_ms) % SOCKET_MS_PER_SECOND) * SOCKET_NS_PER_MS; \
    }                                                                 \
  while (0)


#define HANDLE_POLL_ERROR(backend) \
  ((backend)->last_nev = 0, (errno == EINTR) ? 0 : -1)


#define VALIDATE_FD(fd)  \
  do                     \
    {                    \
      if ((fd) < 0)      \
        {                \
          errno = EBADF; \
          return -1;     \
        }                \
    }                    \
  while (0)


extern PollBackend_T backend_new (Arena_T arena, int maxevents);


extern void backend_free (PollBackend_T backend);


extern int backend_add (PollBackend_T backend, int fd, unsigned events);


extern int backend_mod (PollBackend_T backend, int fd, unsigned events);


extern int backend_del (PollBackend_T backend, int fd);


extern int backend_wait (PollBackend_T backend, int timeout_ms);


extern int backend_get_event (const PollBackend_T backend,
                              int index,
                              int *fd_out,
                              unsigned *events_out);


extern const char *backend_name (void);


#endif
