/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "core/Arena.h"
#include "core/SocketConfig.h"
#include "core/SocketSecurity.h"
#include "poll/SocketPoll_backend.h"


#define FD_INDEX_INVALID (-1)


struct ready_event
{
  int fd;
  unsigned events;
};


#define T PollBackend_T
struct T
{
  struct pollfd *fds;
  int *fd_to_index;
  struct ready_event *ready_events;
  int nfds;
  int capacity;
  int maxevents;
  int last_wait_count;
  int last_nev;
  int max_fd;
  int max_fd_limit;
};
#undef T


static void
init_fd_mapping_range (int *mapping, const int start, const int end)
{
  for (int i = start; i < end; i++)
    mapping[i] = FD_INDEX_INVALID;
}


static int *
allocate_fd_mapping (const int size)
{
  size_t total_bytes;
  if (size <= 0)
    {
      errno = EINVAL;
      return NULL;
    }
  if (!SocketSecurity_check_multiply ((size_t)size, sizeof (int), &total_bytes))
    {
      errno = EOVERFLOW;
      return NULL;
    }
  int *mapping = calloc ((size_t)size, sizeof (int));
  if (!mapping)
    {
      return NULL;
    }
  init_fd_mapping_range (mapping, 0, size);
  return mapping;
}


static int
compute_max_fd_limit (int initial_max_fd)
{
  SocketSecurityLimits limits;
  int limit;

  SocketSecurity_get_limits (&limits);
  limit = (int)(limits.max_allocation / sizeof (int));

  if (limit > INT_MAX)
    limit = INT_MAX;

  if (limit < initial_max_fd)
    limit = initial_max_fd;

  return limit;
}


static int
init_backend_fds (PollBackend_T backend)
{
  size_t total_bytes;
  if (backend->capacity <= 0)
    {
      errno = EINVAL;
      backend->fds = NULL;
      return -1;
    }
  if (!SocketSecurity_check_multiply (
          (size_t)backend->capacity, sizeof (struct pollfd), &total_bytes))
    {
      errno = EOVERFLOW;
      backend->fds = NULL;
      return -1;
    }
  backend->fds = calloc ((size_t)backend->capacity, sizeof (struct pollfd));
  return backend->fds ? 0 : -1;
}


static int
init_backend_fd_mapping (PollBackend_T backend)
{
  backend->fd_to_index = allocate_fd_mapping (backend->max_fd);
  return backend->fd_to_index ? 0 : -1;
}


static int
init_backend_ready_events (PollBackend_T backend)
{
  size_t total_bytes;
  if (backend->maxevents <= 0)
    {
      errno = EINVAL;
      backend->ready_events = NULL;
      return -1;
    }
  if (!SocketSecurity_check_multiply ((size_t)backend->maxevents,
                                      sizeof (struct ready_event),
                                      &total_bytes))
    {
      errno = EOVERFLOW;
      backend->ready_events = NULL;
      return -1;
    }
  backend->ready_events
      = calloc ((size_t)backend->maxevents, sizeof (struct ready_event));
  return backend->ready_events ? 0 : -1;
}


static void
init_backend_state (PollBackend_T backend, int maxevents)
{
  backend->nfds = 0;
  backend->maxevents = maxevents;
  backend->last_nev = 0;
  backend->last_wait_count = 0;
}

PollBackend_T
backend_new (Arena_T arena, const int maxevents)
{
  PollBackend_T backend;

  assert (arena != NULL);
  assert (maxevents > 0);

  backend = CALLOC (arena, 1, sizeof (*backend));
  if (!backend)
    return NULL;

  backend->capacity = POLL_INITIAL_FDS;
  backend->max_fd = POLL_INITIAL_FD_MAP_SIZE;
  backend->max_fd_limit = compute_max_fd_limit (backend->max_fd);

  init_backend_state (backend, maxevents);

  if (init_backend_fds (backend) < 0)
    return NULL;

  if (init_backend_fd_mapping (backend) < 0)
    {
      free (backend->fds);
      return NULL;
    }

  if (init_backend_ready_events (backend) < 0)
    {
      free (backend->fds);
      free (backend->fd_to_index);
      return NULL;
    }

  return backend;
}

void
backend_free (PollBackend_T backend)
{
  assert (backend);

  if (backend->fds)
    free (backend->fds);

  if (backend->fd_to_index)
    free (backend->fd_to_index);

  if (backend->ready_events)
    free (backend->ready_events);
}


static int
find_fd_index (const PollBackend_T backend, const int fd)
{
  if (fd < 0 || fd >= backend->max_fd)
    return FD_INDEX_INVALID;

  return backend->fd_to_index[fd];
}


static int
ensure_fd_mapping (PollBackend_T backend, const int fd)
{
  int new_max;
  int *new_mapping;

  if (fd < backend->max_fd)
    return 0;

  size_t sum;
  if (!SocketSecurity_check_add (
          (size_t)fd, (size_t)POLL_FD_MAP_EXPAND_INCREMENT, &sum)
      || sum > INT_MAX)
    {
      errno = EOVERFLOW;
      return -1;
    }
  new_max = (int)sum;

  if (new_max > backend->max_fd_limit)
    {
      errno = ENOMEM;
      return -1;
    }

  size_t total_bytes;
  if (!SocketSecurity_check_multiply (
          (size_t)new_max, sizeof (int), &total_bytes))
    {
      errno = EOVERFLOW;
      return -1;
    }
  new_mapping = realloc (backend->fd_to_index, total_bytes);
  if (!new_mapping)
    {
      return -1;
    }

  init_fd_mapping_range (new_mapping, backend->max_fd, new_max);
  backend->fd_to_index = new_mapping;
  backend->max_fd = new_max;

  return 0;
}


static int
ensure_capacity (PollBackend_T backend)
{
  int new_capacity;
  struct pollfd *new_fds;

  if (backend->nfds < backend->capacity)
    return 0;

  size_t product;
  if (!SocketSecurity_check_multiply ((size_t)backend->capacity, 2, &product)
      || product > INT_MAX)
    {
      errno = EOVERFLOW;
      return -1;
    }
  new_capacity = (int)product;

  size_t total_bytes;
  if (!SocketSecurity_check_multiply (
          (size_t)new_capacity, sizeof (struct pollfd), &total_bytes))
    {
      errno = EOVERFLOW;
      return -1;
    }
  new_fds = realloc (backend->fds, total_bytes);
  if (!new_fds)
    {
      return -1;
    }

  backend->fds = new_fds;
  backend->capacity = new_capacity;
  return 0;
}


static unsigned
translate_to_poll_events (const unsigned events)
{
  unsigned poll_events = 0;

  if (events & POLL_READ)
    poll_events |= POLLIN;

  if (events & POLL_WRITE)
    poll_events |= POLLOUT;

  return poll_events;
}


static unsigned
translate_from_poll_events (const short revents)
{
  unsigned events = 0;

  if (revents & POLLIN)
    events |= POLL_READ;

  if (revents & POLLOUT)
    events |= POLL_WRITE;

  if (revents & POLLERR)
    events |= POLL_ERROR;

  if (revents & POLLHUP)
    events |= POLL_HANGUP;

  return events;
}


static int
add_fd_to_array (PollBackend_T backend, int fd, unsigned events)
{
  int index = backend->nfds;

  backend->fds[index].fd = fd;
  backend->fds[index].events = translate_to_poll_events (events);
  backend->fds[index].revents = 0;

  return index;
}


static void
update_fd_mapping (PollBackend_T backend, int fd, int index)
{
  backend->fd_to_index[fd] = index;
}

int
backend_add (PollBackend_T backend, const int fd, const unsigned events)
{
  int index;

  assert (backend);
  VALIDATE_FD (fd);

  if (find_fd_index (backend, fd) != FD_INDEX_INVALID)
    {
      errno = EEXIST;
      return -1;
    }

  if (ensure_capacity (backend) < 0)
    return -1;

  if (ensure_fd_mapping (backend, fd) < 0)
    return -1;

  index = add_fd_to_array (backend, fd, events);
  update_fd_mapping (backend, fd, index);
  backend->nfds++;

  return 0;
}

int
backend_mod (PollBackend_T backend, const int fd, const unsigned events)
{
  int index;

  assert (backend);
  VALIDATE_FD (fd);

  index = find_fd_index (backend, fd);
  if (index < 0)
    {
      errno = ENOENT;
      return -1;
    }

  backend->fds[index].events = translate_to_poll_events (events);
  backend->fds[index].revents = 0;

  return 0;
}


static void
swap_remove_from_array (PollBackend_T backend, int index)
{
  int last_index = backend->nfds - 1;
  int last_fd;

  if (index != last_index)
    {
      backend->fds[index] = backend->fds[last_index];
      last_fd = backend->fds[index].fd;

      if (last_fd >= 0 && last_fd < backend->max_fd)
        backend->fd_to_index[last_fd] = index;
    }
}


static void
remove_fd_from_mapping (PollBackend_T backend, int fd)
{
  if (fd >= 0 && fd < backend->max_fd)
    backend->fd_to_index[fd] = FD_INDEX_INVALID;
}

int
backend_del (PollBackend_T backend, const int fd)
{
  int index;

  assert (backend);

  if (fd < 0)
    return 0;

  index = find_fd_index (backend, fd);
  if (index == FD_INDEX_INVALID)
    return 0;

  swap_remove_from_array (backend, index);
  remove_fd_from_mapping (backend, fd);
  backend->nfds--;

  return 0;
}


static void
reset_backend_wait_state (PollBackend_T backend, int nev)
{
  backend->last_nev = nev;
  backend->last_wait_count = nev;
}


static int
compact_ready_events (PollBackend_T backend, int result)
{
  int ready_count = 0;

  for (int i = 0; i < backend->nfds && ready_count < result; i++)
    {
      if (backend->fds[i].revents != 0)
        {
          backend->ready_events[ready_count].fd = backend->fds[i].fd;
          backend->ready_events[ready_count].events
              = translate_from_poll_events (backend->fds[i].revents);
          ready_count++;
        }
    }

  return ready_count;
}


static int
handle_poll_success (PollBackend_T backend, int result)
{
  int ready_count = compact_ready_events (backend, result);
  reset_backend_wait_state (backend, ready_count);
  return ready_count;
}


static void
do_sleep_timeout (int timeout_ms)
{
  struct timespec ts;

  if (timeout_ms > 0)
    {
      TIMEOUT_MS_TO_TIMESPEC (timeout_ms, &ts);
      nanosleep (&ts, NULL);
    }
}

int
backend_wait (PollBackend_T backend, const int timeout_ms)
{
  int result;

  assert (backend);

  if (backend->nfds == 0)
    {
      do_sleep_timeout (timeout_ms);
      backend->last_nev = 0;
      return 0;
    }

  result = poll (backend->fds, backend->nfds, timeout_ms);

  if (result < 0)
    {
      reset_backend_wait_state (backend, 0);
      return HANDLE_POLL_ERROR (backend);
    }

  return handle_poll_success (backend, result);
}

int
backend_get_event (const PollBackend_T backend,
                   const int index,
                   int *fd_out,
                   unsigned *events_out)
{
  assert (backend);
  assert (fd_out);
  assert (events_out);

  if (index < 0 || index >= backend->last_nev)
    return -1;

  *fd_out = backend->ready_events[index].fd;
  *events_out = backend->ready_events[index].events;
  return 0;
}

const char *
backend_name (void)
{
  return "poll";
}
