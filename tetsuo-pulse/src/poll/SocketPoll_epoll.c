/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <assert.h>
#include <errno.h>
#include <sys/epoll.h>

#include "core/Arena.h"
#include "core/SocketConfig.h"
#include "core/SocketUtil.h"
#include "poll/SocketPoll_backend.h"
#include "socket/Socket.h"


#define T PollBackend_T
typedef struct T *T;
struct T
{
  int epfd;
  struct epoll_event *events;
  int maxevents;
  int last_nev;
};
#undef T


static const struct
{
  unsigned epoll_flag;
  unsigned poll_flag;
} epoll_event_map[] = { { EPOLLIN, POLL_READ },
                        { EPOLLOUT, POLL_WRITE },
                        { EPOLLERR, POLL_ERROR },
                        { EPOLLHUP, POLL_HANGUP },
                        { 0, 0 } };


static const struct
{
  unsigned poll_event;
  unsigned epoll_flag;
} poll_to_epoll_map[]
    = { { POLL_READ, EPOLLIN }, { POLL_WRITE, EPOLLOUT }, { 0, 0 } };


static unsigned
translate_to_epoll (unsigned events)
{
  unsigned epoll_events = EPOLLET;

  for (size_t i = 0; poll_to_epoll_map[i].poll_event != 0; ++i)
    {
      if (events & poll_to_epoll_map[i].poll_event)
        {
          epoll_events |= poll_to_epoll_map[i].epoll_flag;
        }
    }

  return epoll_events;
}


static unsigned
translate_from_epoll (unsigned epoll_events)
{
  unsigned events = 0;

  for (size_t i = 0; epoll_event_map[i].epoll_flag != 0; ++i)
    {
      if (epoll_events & epoll_event_map[i].epoll_flag)
        {
          events |= epoll_event_map[i].poll_flag;
        }
    }

  return events;
}


static int
epoll_ctl_helper (const PollBackend_T backend, int fd, unsigned events, int op)
{
  struct epoll_event ev = { 0 };

  ev.events = translate_to_epoll (events);
  ev.data.fd = fd;

  return epoll_ctl (backend->epfd, op, fd, &ev) < 0 ? -1 : 0;
}


PollBackend_T
backend_new (Arena_T arena, int maxevents)
{
  PollBackend_T backend;

  assert (arena != NULL);

  VALIDATE_MAXEVENTS (maxevents, struct epoll_event);

  backend = CALLOC (arena, 1, sizeof (*backend));
  if (!backend)
    return NULL;

  backend->epfd = epoll_create1 (0);
  if (backend->epfd < 0)
    {
      return NULL;
    }

  backend->events
      = CALLOC (arena, (size_t)maxevents, sizeof (struct epoll_event));
  if (!backend->events)
    {
      SAFE_CLOSE (backend->epfd);
      return NULL;
    }

  backend->maxevents = maxevents;
  backend->last_nev = 0;
  return backend;
}


void
backend_free (PollBackend_T backend)
{
  assert (backend);

  SAFE_CLOSE (backend->epfd);
}


int
backend_add (PollBackend_T backend, int fd, unsigned events)
{
  assert (backend);
  VALIDATE_FD (fd);

  return epoll_ctl_helper (backend, fd, events, EPOLL_CTL_ADD);
}


int
backend_mod (PollBackend_T backend, int fd, unsigned events)
{
  assert (backend);
  VALIDATE_FD (fd);

  return epoll_ctl_helper (backend, fd, events, EPOLL_CTL_MOD);
}


int
backend_del (PollBackend_T backend, int fd)
{
  assert (backend);
  VALIDATE_FD (fd);

  if (epoll_ctl (backend->epfd, EPOLL_CTL_DEL, fd, NULL) < 0)
    {
      if (errno == ENOENT || errno == EBADF)
        return 0;
      return -1;
    }

  return 0;
}


int
backend_wait (PollBackend_T backend, int timeout_ms)
{
  int nev;
  int64_t deadline_ms = 0;
  int remaining_ms = timeout_ms;

  assert (backend);


  if (timeout_ms > 0)
    deadline_ms = Socket_get_monotonic_ms () + timeout_ms;

  while (1)
    {
      nev = epoll_wait (
          backend->epfd, backend->events, backend->maxevents, remaining_ms);

      if (nev >= 0)
        {
          backend->last_nev = nev;
          return nev;
        }


      if (errno != EINTR)
        return HANDLE_POLL_ERROR (backend);


      if (timeout_ms == 0)
        {
          backend->last_nev = 0;
          return 0;
        }
      else if (timeout_ms < 0)
        {
          remaining_ms = -1;
        }
      else
        {
          int64_t now_ms = Socket_get_monotonic_ms ();
          if (now_ms >= deadline_ms)
            {
              backend->last_nev = 0;
              return 0;
            }
          remaining_ms = (int)(deadline_ms - now_ms);
        }
    }
}


int
backend_get_event (const PollBackend_T backend,
                   int index,
                   int *fd_out,
                   unsigned *events_out)
{
  assert (backend);

  if (index < 0 || index >= backend->last_nev || index >= backend->maxevents)
    return -1;

  *fd_out = backend->events[index].data.fd;
  *events_out = translate_from_epoll (backend->events[index].events);
  return 0;
}


const char *
backend_name (void)
{
  return "epoll";
}
