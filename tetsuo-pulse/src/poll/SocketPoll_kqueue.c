/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) \
    || defined(__OpenBSD__) || defined(__DragonFly__)

#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include "core/Arena.h"
#include "core/SocketConfig.h"
#include "poll/SocketPoll_backend.h"


#define T PollBackend_T
struct T
{
  int kq;
  struct kevent *events;
  int maxevents;
  int last_nev;
};
#undef T


static const struct
{
  unsigned poll_event;
  int filter;
} kqueue_event_map[]
    = { { POLL_READ, EVFILT_READ }, { POLL_WRITE, EVFILT_WRITE }, { 0, 0 } };


PollBackend_T
backend_new (Arena_T arena, int maxevents)
{
  PollBackend_T backend;

  assert (arena != NULL);


  VALIDATE_MAXEVENTS (maxevents, struct kevent);

  backend = CALLOC (arena, 1, sizeof (*backend));
  if (!backend)
    return NULL;

  backend->kq = kqueue ();
  if (backend->kq < 0)
    {
      return NULL;
    }

  backend->events = CALLOC (arena, (size_t)maxevents, sizeof (struct kevent));
  if (!backend->events)
    {
      SAFE_CLOSE (backend->kq);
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

  SAFE_CLOSE (backend->kq);
}


static int
setup_event_filters (PollBackend_T backend,
                     int fd,
                     unsigned events,
                     unsigned short action)
{
  struct kevent ev[2];
  int nev = 0;
  unsigned short flags = action | (action == EV_ADD ? EV_CLEAR : 0);


  for (size_t i = 0; kqueue_event_map[i].poll_event != 0; ++i)
    {
      if (events & kqueue_event_map[i].poll_event)
        {
          EV_SET (&ev[nev], fd, kqueue_event_map[i].filter, flags, 0, 0, NULL);
          ++nev;


          if (nev >= (int)(sizeof (ev) / sizeof (ev[0])))
            break;
        }
    }

  if (nev == 0)
    return 0;

  if (kevent (backend->kq, ev, nev, NULL, 0, NULL) < 0)
    return -1;

  return 0;
}


int
backend_add (PollBackend_T backend, int fd, unsigned events)
{
  assert (backend);
  VALIDATE_FD (fd);

  return setup_event_filters (backend, fd, events, EV_ADD);
}


int
backend_mod (PollBackend_T backend, int fd, unsigned events)
{
  assert (backend);
  VALIDATE_FD (fd);


  (void)setup_event_filters (backend, fd, POLL_READ | POLL_WRITE, EV_DELETE);

  return setup_event_filters (backend, fd, events, EV_ADD);
}


int
backend_del (PollBackend_T backend, int fd)
{
  assert (backend);
  VALIDATE_FD (fd);


  (void)setup_event_filters (backend, fd, POLL_READ | POLL_WRITE, EV_DELETE);

  return 0;
}


int
backend_wait (PollBackend_T backend, int timeout_ms)
{
  struct timespec ts;
  struct timespec *timeout_ptr = NULL;
  int nev;

  assert (backend);


  if (timeout_ms >= 0)
    {
      TIMEOUT_MS_TO_TIMESPEC (timeout_ms, &ts);
      timeout_ptr = &ts;
    }


  nev = kevent (
      backend->kq, NULL, 0, backend->events, backend->maxevents, timeout_ptr);

  if (nev < 0)
    return HANDLE_POLL_ERROR (backend);

  backend->last_nev = nev;
  return nev;
}


int
backend_get_event (const PollBackend_T backend,
                   int index,
                   int *fd_out,
                   unsigned *events_out)
{
  struct kevent *kev;
  unsigned events = 0;

  assert (backend);
  assert (fd_out);
  assert (events_out);


  if (index < 0 || index >= backend->last_nev)
    return -1;

  kev = &backend->events[index];


  if (kev->ident > (uintptr_t)INT_MAX)
    return -1;
  *fd_out = (int)kev->ident;


  for (size_t i = 0; kqueue_event_map[i].poll_event != 0; ++i)
    {
      if (kqueue_event_map[i].filter == (int)kev->filter)
        {
          events |= kqueue_event_map[i].poll_event;
          break;
        }
    }


  if (kev->flags & EV_ERROR)
    events |= POLL_ERROR;

  if (kev->flags & EV_EOF)
    {
      events |= POLL_HANGUP;
    }

  *events_out = events;
  return 0;
}


const char *
backend_name (void)
{
  return "kqueue";
}

#endif
