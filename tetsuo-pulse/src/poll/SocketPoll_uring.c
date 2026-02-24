/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <liburing.h>

#include "core/Arena.h"
#include "core/SocketConfig.h"
#include "core/SocketUtil.h"
#include "poll/SocketPoll_backend.h"
#include "socket/Socket.h"


#ifndef SOCKET_IO_URING_POLL_ENTRIES
#define SOCKET_IO_URING_POLL_ENTRIES 256
#endif


#define T PollBackend_T
typedef struct T *T;


struct ready_event
{
  int fd;
  unsigned events;
};

struct T
{
  struct io_uring ring;
  int maxevents;
  int last_nev;
  struct ready_event *events;
};
#undef T


static const struct
{
  unsigned poll_event;
  unsigned uring_flag;
} poll_to_uring_map[]
    = { { POLL_READ, POLLIN }, { POLL_WRITE, POLLOUT }, { 0, 0 } };


static const struct
{
  unsigned uring_flag;
  unsigned poll_flag;
} uring_event_map[] = { { POLLIN, POLL_READ },
                        { POLLOUT, POLL_WRITE },
                        { POLLERR, POLL_ERROR },
                        { POLLHUP, POLL_HANGUP },
                        { 0, 0 } };


static struct __kernel_timespec
ms_to_kernel_timespec (unsigned long ms)
{
  struct __kernel_timespec ts;
  ts.tv_sec = ms / SOCKET_MS_PER_SECOND;
  ts.tv_nsec = (ms % SOCKET_MS_PER_SECOND) * SOCKET_NS_PER_MS;
  return ts;
}


static unsigned
translate_to_uring (unsigned events)
{
  unsigned uring_events = 0;

  for (size_t i = 0; poll_to_uring_map[i].poll_event != 0; ++i)
    {
      if (events & poll_to_uring_map[i].poll_event)
        uring_events |= poll_to_uring_map[i].uring_flag;
    }

  return uring_events;
}


static unsigned
translate_from_uring (unsigned uring_events)
{
  unsigned events = 0;

  for (size_t i = 0; uring_event_map[i].uring_flag != 0; ++i)
    {
      if (uring_events & uring_event_map[i].uring_flag)
        events |= uring_event_map[i].poll_flag;
    }

  return events;
}


PollBackend_T
backend_new (Arena_T arena, int maxevents)
{
  PollBackend_T backend;
  int ret;

  assert (arena != NULL);

  VALIDATE_MAXEVENTS (maxevents, struct ready_event);

  backend = CALLOC (arena, 1, sizeof (*backend));
  if (!backend)
    return NULL;

  ret = io_uring_queue_init (SOCKET_IO_URING_POLL_ENTRIES, &backend->ring, 0);
  if (ret < 0)
    {
      errno = -ret;
      return NULL;
    }

  backend->events
      = CALLOC (arena, (size_t)maxevents, sizeof (struct ready_event));
  if (!backend->events)
    {
      io_uring_queue_exit (&backend->ring);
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

  io_uring_queue_exit (&backend->ring);
}


static inline void
set_sqe_fd (struct io_uring_sqe *sqe, int fd)
{
  io_uring_sqe_set_data64 (sqe, (uint64_t)(uintptr_t)fd);
}


static int
submit_poll_add (PollBackend_T backend, int fd, unsigned poll_mask)
{
  struct io_uring_sqe *sqe;
  int ret;

  sqe = io_uring_get_sqe (&backend->ring);
  if (!sqe)
    {
      errno = EAGAIN;
      return -1;
    }

  io_uring_prep_poll_add (sqe, fd, poll_mask);

#ifdef IORING_POLL_ADD_MULTI

  sqe->len |= IORING_POLL_ADD_MULTI;
#endif


  set_sqe_fd (sqe, fd);

  ret = io_uring_submit (&backend->ring);
  if (ret < 0)
    {
      errno = -ret;
      return -1;
    }

  return 0;
}


int
backend_add (PollBackend_T backend, int fd, unsigned events)
{
  unsigned poll_mask;

  assert (backend);
  VALIDATE_FD (fd);

  poll_mask = translate_to_uring (events);
  return submit_poll_add (backend, fd, poll_mask);
}


int
backend_mod (PollBackend_T backend, int fd, unsigned events)
{
  struct io_uring_sqe *sqe;
  struct io_uring_cqe *cqe;
  unsigned poll_mask;
  int ret;

  assert (backend);
  VALIDATE_FD (fd);


  sqe = io_uring_get_sqe (&backend->ring);
  if (!sqe)
    {
      errno = EAGAIN;
      return -1;
    }

  io_uring_prep_poll_remove (sqe, (__u64)(uintptr_t)fd);
  set_sqe_fd (sqe, 0);

  ret = io_uring_submit (&backend->ring);
  if (ret < 0)
    {
      errno = -ret;
      return -1;
    }


  ret = io_uring_wait_cqe (&backend->ring, &cqe);
  if (ret == 0)
    io_uring_cqe_seen (&backend->ring, cqe);


  poll_mask = translate_to_uring (events);
  return submit_poll_add (backend, fd, poll_mask);
}


int
backend_del (PollBackend_T backend, int fd)
{
  struct io_uring_sqe *sqe;
  struct io_uring_cqe *cqe;
  int ret;

  assert (backend);
  VALIDATE_FD (fd);

  sqe = io_uring_get_sqe (&backend->ring);
  if (!sqe)
    return 0;

  io_uring_prep_poll_remove (sqe, (__u64)(uintptr_t)fd);
  set_sqe_fd (sqe, 0);

  ret = io_uring_submit (&backend->ring);
  if (ret < 0)
    {
      if (-ret == ENOENT || -ret == EBADF)
        return 0;
      errno = -ret;
      return -1;
    }


  if (io_uring_peek_cqe (&backend->ring, &cqe) == 0)
    io_uring_cqe_seen (&backend->ring, cqe);

  return 0;
}


static int
calculate_remaining_timeout (int timeout_ms,
                             int64_t deadline_ms,
                             int64_t now_ms)
{
  if (timeout_ms == 0)
    return 0;

  if (timeout_ms < 0)
    return -1;


  if (now_ms >= deadline_ms)
    return 0;

  return (int)(deadline_ms - now_ms);
}


static int
wait_for_cqe (PollBackend_T backend,
              int timeout_ms,
              struct io_uring_cqe **cqe_out)
{
  struct __kernel_timespec ts;
  struct __kernel_timespec *ts_ptr = NULL;
  int64_t deadline_ms = 0;
  int remaining_ms = timeout_ms;
  int ret;


  if (timeout_ms > 0)
    deadline_ms = Socket_get_monotonic_ms () + timeout_ms;

  while (1)
    {
      if (remaining_ms >= 0)
        {
          ts = ms_to_kernel_timespec ((unsigned long)remaining_ms);
          ts_ptr = &ts;
        }
      else
        {
          ts_ptr = NULL;
        }


      ret = io_uring_wait_cqe_timeout (&backend->ring, cqe_out, ts_ptr);

      if (ret == 0)
        return 0;

      if (ret == -ETIME)
        {
          backend->last_nev = 0;
          return 0;
        }

      if (ret != -EINTR)
        {
          errno = -ret;
          return HANDLE_POLL_ERROR (backend);
        }


      remaining_ms = calculate_remaining_timeout (
          timeout_ms, deadline_ms, Socket_get_monotonic_ms ());

      if (remaining_ms == 0)
        {
          backend->last_nev = 0;
          return 0;
        }
    }
}


static int
extract_fd_from_cqe (const struct io_uring_cqe *cqe)
{
  int fd;

  fd = (int)(uintptr_t)cqe->user_data;


  if (fd <= 0)
    return 0;


  if ((uintptr_t)fd > (uintptr_t)INT_MAX)
    return 0;

  return fd;
}


static void
store_cqe_event (PollBackend_T backend,
                 const struct io_uring_cqe *cqe,
                 int fd,
                 int event_index)
{
  if (cqe->res < 0)
    {
      backend->events[event_index].fd = fd;
      backend->events[event_index].events = POLL_ERROR;
    }
  else
    {
      unsigned events_mask = (unsigned)cqe->res;
      backend->events[event_index].fd = fd;
      backend->events[event_index].events = translate_from_uring (events_mask);
    }
}

#ifndef IORING_POLL_ADD_MULTI


static void
resubmit_poll_for_fd (PollBackend_T backend, int fd, int cqe_res)
{
  struct io_uring_sqe *sqe;
  unsigned poll_mask;

  sqe = io_uring_get_sqe (&backend->ring);
  if (!sqe)
    return;

  poll_mask = (cqe_res > 0) ? (unsigned)cqe_res : POLLIN;
  io_uring_prep_poll_add (sqe, fd, poll_mask);
  set_sqe_fd (sqe, fd);
}
#endif


static int
process_cqes (PollBackend_T backend)
{
  struct io_uring_cqe *cqe;
  unsigned head;
  unsigned consumed = 0;
  int nev = 0;

  io_uring_for_each_cqe (&backend->ring, head, cqe)
  {
    int fd;

    if (nev >= backend->maxevents)
      break;

    consumed++;

    fd = extract_fd_from_cqe (cqe);
    if (fd == 0)
      continue;

    store_cqe_event (backend, cqe, fd, nev);
    nev++;

#ifndef IORING_POLL_ADD_MULTI
    resubmit_poll_for_fd (backend, fd, cqe->res);
#endif
  }

  io_uring_cq_advance (&backend->ring, consumed);

#ifndef IORING_POLL_ADD_MULTI
  if (nev > 0)
    io_uring_submit (&backend->ring);
#endif

  return nev;
}


int
backend_wait (PollBackend_T backend, int timeout_ms)
{
  struct io_uring_cqe *cqe;
  int ret;
  int nev;

  assert (backend);


  ret = wait_for_cqe (backend, timeout_ms, &cqe);
  if (ret != 0)
    return ret;


  nev = process_cqes (backend);

  backend->last_nev = nev;
  return nev;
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

  *fd_out = backend->events[index].fd;
  *events_out = backend->events[index].events;
  return 0;
}


const char *
backend_name (void)
{
  return "io_uring";
}
