/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "core/SocketMetrics.h"
#include "poll/SocketPoll-private.h"
#include "poll/SocketPoll_backend.h"


#undef SOCKET_LOG_COMPONENT
#define SOCKET_LOG_COMPONENT "SocketPoll"
#include "core/SocketConfig.h"
#include "core/SocketSecurity.h"
#include "core/SocketCrypto.h"


#include "core/SocketTimer-private.h"

#if SOCKET_HAS_TLS
#include "socket/Socket-private.h"
#include "socket/SocketIO.h"
#endif

#define T SocketPoll_T

const Except_T SocketPoll_Failed
    = { &SocketPoll_Failed, "SocketPoll operation failed" };


SOCKET_DECLARE_MODULE_EXCEPTION (SocketPoll);


#define LOCKED_INT_GETTER(poll, field)     \
  ({                                       \
    int _value;                            \
    pthread_mutex_lock (&(poll)->mutex);   \
    _value = (poll)->field;                \
    pthread_mutex_unlock (&(poll)->mutex); \
    _value;                                \
  })

static void cleanup_poll_partial (T poll);


#define ALLOCATE_HASH_ENTRY(poll, type, desc)                     \
  ({                                                              \
    type *volatile _entry = NULL;                                 \
    TRY _entry = CALLOC ((poll)->arena, 1, sizeof (type));        \
    EXCEPT (Arena_Failed)                                         \
    {                                                             \
      SOCKET_ERROR_MSG (SOCKET_ENOMEM ": Cannot allocate " desc); \
      RAISE_POLL_ERROR (SocketPoll_Failed);                       \
    }                                                             \
    END_TRY;                                                      \
    (type *)_entry;                                               \
  })


static inline unsigned
poll_fd_hash (const T poll, int fd)
{
  unsigned key = (unsigned)fd ^ poll->hash_seed;
  return socket_util_hash_uint (key, SOCKET_DATA_HASH_SIZE);
}


#define HASH_TABLE_INSERT(table, hash, entry, next_field) \
  do                                                      \
    {                                                     \
      (entry)->next_field = (table)[hash];                \
      (table)[hash] = (entry);                            \
    }                                                     \
  while (0)


static void
insert_socket_data_entry (T poll, unsigned hash, SocketData *entry)
{
  HASH_TABLE_INSERT (poll->socket_data_map, hash, entry, next);
}


static void
insert_fd_socket_entry (T poll, unsigned fd_hash, FdSocketEntry *entry)
{
  HASH_TABLE_INSERT (poll->fd_to_socket_map, fd_hash, entry, next);
}


static SocketData *
find_socket_data_entry (const T poll,
                        const unsigned hash,
                        const Socket_T socket)
{
  SocketData *entry = poll->socket_data_map[hash];

  while (entry)
    {
      if (entry->socket == socket)
        return entry;
      entry = entry->next;
    }

  return NULL;
}


static void *
socket_data_lookup_unlocked (const T poll, const Socket_T socket)
{
  int fd;
  unsigned hash;
  SocketData *entry;

  if (!poll || !socket)
    return NULL;

  fd = Socket_fd (socket);
  if (fd < 0)
    return NULL;

  hash = poll_fd_hash (poll, fd);
  entry = find_socket_data_entry (poll, hash, socket);

  return entry ? entry->data : NULL;
}


static void
remove_socket_data_entry (T poll, unsigned hash, Socket_T socket)
{
  HASH_CHAIN_REMOVE (
      &poll->socket_data_map[hash], SocketData, socket, socket, next);
}


static void
remove_fd_socket_entry (T poll, unsigned fd_hash, int fd)
{
  HASH_CHAIN_REMOVE (
      &poll->fd_to_socket_map[fd_hash], FdSocketEntry, fd, fd, next);
}


static void
socket_data_add_unlocked (T poll, Socket_T socket, void *data)
{
  int fd = Socket_fd (socket);
  unsigned hash = poll_fd_hash (poll, fd);
  SocketData *data_entry
      = ALLOCATE_HASH_ENTRY (poll, SocketData, "socket data mapping");
  FdSocketEntry *fd_entry
      = ALLOCATE_HASH_ENTRY (poll, FdSocketEntry, "fd to socket mapping");

  data_entry->socket = socket;
  data_entry->data = data;
  fd_entry->fd = fd;
  fd_entry->socket = socket;

  insert_socket_data_entry (poll, hash, data_entry);
  insert_fd_socket_entry (poll, hash, fd_entry);
}


static void
socket_data_remove_unlocked (T poll, Socket_T socket)
{
  int fd = Socket_fd (socket);
  unsigned hash = poll_fd_hash (poll, fd);


  if (find_socket_data_entry (poll, hash, socket) != NULL)
    {
      if (poll->registered_count > 0)
        poll->registered_count--;
    }

  remove_socket_data_entry (poll, hash, socket);
  remove_fd_socket_entry (poll, hash, fd);
}


#define INIT_FAIL(msg)                      \
  do                                        \
    {                                       \
      SOCKET_ERROR_MSG (msg);               \
      cleanup_poll_partial (poll);          \
      RAISE_POLL_ERROR (SocketPoll_Failed); \
    }                                       \
  while (0)

#define INIT_FAIL_FMT(fmt, ...)              \
  do                                         \
    {                                        \
      SOCKET_ERROR_FMT (fmt, ##__VA_ARGS__); \
      cleanup_poll_partial (poll);           \
      RAISE_POLL_ERROR (SocketPoll_Failed);  \
    }                                        \
  while (0)


static void
cleanup_poll_partial (T poll)
{
  if (!poll)
    return;

  if (poll->backend)
    backend_free (poll->backend);

  if (poll->arena)
    Arena_dispose (&poll->arena);

  free (poll);
}


static T
allocate_poll_structure (void)
{
  T poll = calloc (1, sizeof (*poll));

  if (!poll)
    {
      SOCKET_ERROR_MSG (SOCKET_ENOMEM ": Cannot allocate poll structure");
      RAISE_POLL_ERROR (SocketPoll_Failed);
    }

  return poll;
}


static void
initialize_poll_backend (T poll, int maxevents)
{
  poll->backend = backend_new (poll->arena, maxevents);

  if (!poll->backend)
    INIT_FAIL_FMT ("Failed to create %s backend", backend_name ());
}


static void
initialize_poll_arena (T poll)
{
  poll->arena = Arena_new ();

  if (!poll->arena)
    INIT_FAIL (SOCKET_ENOMEM ": Cannot allocate poll arena");
}


static void
allocate_poll_event_arrays (T poll, int maxevents)
{
  if (maxevents <= 0 || maxevents > SOCKET_MAX_POLL_EVENTS)
    INIT_FAIL ("Invalid maxevents value");


  if ((size_t)maxevents > SIZE_MAX / sizeof (*poll->socketevents))
    INIT_FAIL ("Array size overflow");

  size_t total_size = (size_t)maxevents * sizeof (*poll->socketevents);
  if (!SocketSecurity_check_size (total_size))
    INIT_FAIL ("Event array total size exceeds security limit");

  poll->socketevents
      = CALLOC (poll->arena, (size_t)maxevents, sizeof (*poll->socketevents));

  if (!poll->socketevents)
    INIT_FAIL (SOCKET_ENOMEM ": Cannot allocate event arrays");
}


static void
initialize_poll_mutex (T poll)
{
  if (pthread_mutex_init (&poll->mutex, NULL) != 0)
    INIT_FAIL ("Failed to initialize poll mutex");
}


static void
initialize_poll_timer_heap (T poll)
{
  poll->timer_heap = SocketTimer_heap_new (poll->arena);

  if (!poll->timer_heap)
    INIT_FAIL (SOCKET_ENOMEM ": Cannot allocate timer heap");
}


static void
initialize_poll_async (T poll)
{
  int notify_fd;


  TRY poll->async = SocketAsync_new (poll->arena);
  EXCEPT (SocketAsync_Failed)
  {
    poll->async = NULL;
    RETURN;
  }
  END_TRY;


  notify_fd = SocketAsync_get_notification_fd (poll->async);
  if (notify_fd >= 0)
    {
      if (backend_add (poll->backend, notify_fd, POLL_READ) < 0)
        {
          SOCKET_LOG_WARN_MSG ("Failed to register io_uring eventfd with poll "
                               "(fd=%d): timers may be delayed",
                               notify_fd);
        }
    }
}


static void
initialize_poll_hash_seed (T poll)
{
  if (SocketCrypto_random_bytes (&poll->hash_seed, sizeof (unsigned)) == 0)
    return;


  poll->hash_seed = (unsigned)Socket_get_monotonic_ms () ^ (unsigned)getpid ();
}


static void
lookup_socket_and_data_by_fd (const T poll,
                              const int fd,
                              const unsigned fd_hash,
                              Socket_T *socket_out,
                              void **data_out)
{
  FdSocketEntry *fd_entry;
  SocketData *data_entry;
  Socket_T socket = NULL;


  fd_entry = poll->fd_to_socket_map[fd_hash];
  while (fd_entry)
    {
      if (fd_entry->fd == fd)
        {
          socket = fd_entry->socket;
          break;
        }
      fd_entry = fd_entry->next;
    }

  if (!socket)
    {
      *socket_out = NULL;
      *data_out = NULL;
      return;
    }


  data_entry = poll->socket_data_map[fd_hash];
  while (data_entry)
    {
      if (data_entry->socket == socket)
        {
          *socket_out = socket;
          *data_out = data_entry->data;
          return;
        }
      data_entry = data_entry->next;
    }


  *socket_out = socket;
  *data_out = NULL;
}


static int
translate_backend_events_to_socket_events (T poll, int nfds)
{
  int translated_count = 0;
  int nfds_local;
  int i;

  assert (poll);

  if (nfds <= 0 || !poll->socketevents)
    return 0;


  nfds_local = (nfds > poll->maxevents) ? poll->maxevents : nfds;

  pthread_mutex_lock (&poll->mutex);

  for (i = 0; i < nfds_local && translated_count < poll->maxevents; i++)
    {
      int fd;
      unsigned event_flags;
      unsigned fd_hash;
      Socket_T socket;
      void *data;


      if (backend_get_event (poll->backend, i, &fd, &event_flags) < 0)
        continue;


      fd_hash = poll_fd_hash (poll, fd);
      lookup_socket_and_data_by_fd (poll, fd, fd_hash, &socket, &data);

      if (!socket)
        continue;


      poll->socketevents[translated_count].socket = socket;
      poll->socketevents[translated_count].data = data;
      poll->socketevents[translated_count].events = event_flags;
      translated_count++;
    }

  pthread_mutex_unlock (&poll->mutex);

  return translated_count;
}

#if SOCKET_HAS_TLS


static void
socketpoll_update_tls_events (T poll, Socket_T socket)
{
  unsigned events = 0;
  void *user_data;

  assert (poll);
  assert (socket);


  if (!socket_is_tls_enabled (socket))
    return;


  if (!socket->tls_handshake_done)
    {
      if (socket_tls_want_read (socket))
        events |= POLL_READ;
      if (socket_tls_want_write (socket))
        events |= POLL_WRITE;

      if (events != 0)
        {
          pthread_mutex_lock (&poll->mutex);
          user_data = socket_data_lookup_unlocked (poll, socket);
          pthread_mutex_unlock (&poll->mutex);

          SocketPoll_mod (poll, socket, events, user_data);
        }
    }
}


static void
socketpoll_process_tls_handshakes (T poll, int nfds)
{
  int i;
  Socket_T socket;

  assert (poll);

  if (!poll->socketevents || nfds <= 0)
    return;

  for (i = 0; i < nfds; i++)
    {
      socket = poll->socketevents[i].socket;

      if (socket && !socket->tls_handshake_done)
        socketpoll_update_tls_events (poll, socket);
    }
}

#endif

T
SocketPoll_new (int maxevents)
{
  volatile T poll = NULL;

  assert (SOCKET_VALID_POLL_EVENTS (maxevents));

  if (maxevents > SOCKET_MAX_POLL_EVENTS)
    maxevents = SOCKET_MAX_POLL_EVENTS;

  TRY
  {
    poll = allocate_poll_structure ();
    ((T)poll)->maxevents = maxevents;
    ((T)poll)->default_timeout_ms = SOCKET_DEFAULT_POLL_TIMEOUT;
    ((T)poll)->registered_count = 0;
    ((T)poll)->max_registered = SOCKET_POLL_MAX_REGISTERED;
    initialize_poll_arena ((T)poll);
    initialize_poll_backend ((T)poll, maxevents);
    allocate_poll_event_arrays ((T)poll, maxevents);

    initialize_poll_mutex ((T)poll);
    initialize_poll_hash_seed ((T)poll);
    initialize_poll_timer_heap ((T)poll);
    initialize_poll_async ((T)poll);
  }
  EXCEPT (Arena_Failed)
  EXCEPT (SocketPoll_Failed)
  {
    cleanup_poll_partial ((T)poll);
    RAISE_POLL_ERROR (SocketPoll_Failed);
  }
  END_TRY;

  return (T)poll;
}

void
SocketPoll_free (T *poll)
{
  if (!poll || !*poll)
    return;

  if ((*poll)->backend)
    backend_free ((*poll)->backend);

  if ((*poll)->async)
    SocketAsync_free (&(*poll)->async);

  if ((*poll)->timer_heap)
    SocketTimer_heap_free (&(*poll)->timer_heap);

  pthread_mutex_destroy (&(*poll)->mutex);

  if ((*poll)->arena)
    Arena_dispose (&(*poll)->arena);

  free (*poll);
  *poll = NULL;
}


static int
validate_socket_fd_for_add (const Socket_T socket)
{
  int fd = Socket_fd (socket);

  if (fd < 0)
    {
      SOCKET_LOG_WARN_MSG ("Adding invalid socket fd=%d to poll; ignoring", fd);
      return -1;
    }

  return fd;
}


static void
check_registration_limit (T poll)
{
  if (poll->max_registered > 0
      && poll->registered_count >= poll->max_registered)
    {
      SOCKET_ERROR_FMT ("Registration limit exceeded (%d/%d)",
                        poll->registered_count,
                        poll->max_registered);
      RAISE_POLL_ERROR (SocketPoll_Failed);
    }
}


static void
check_socket_not_duplicate (T poll, unsigned hash, Socket_T socket)
{
  SocketData *entry = poll->socket_data_map[hash];
  int chain_length = 0;

  while (entry)
    {
      if (entry->socket == socket)
        {
          SOCKET_ERROR_MSG ("Socket already in poll set");
          RAISE_POLL_ERROR (SocketPoll_Failed);
        }
      chain_length++;
      entry = entry->next;
    }


#if SOCKET_MAX_HASH_CHAIN_LENGTH > 0
  if (chain_length >= SOCKET_MAX_HASH_CHAIN_LENGTH)
    {
      SOCKET_ERROR_FMT ("Hash chain length %d exceeds limit %d (possible DoS)",
                        chain_length,
                        SOCKET_MAX_HASH_CHAIN_LENGTH);
      RAISE_POLL_ERROR (SocketPoll_Failed);
    }
#endif
}


static void
add_socket_to_backend (T poll, int fd, unsigned events)
{
  if (backend_add (poll->backend, fd, events) < 0)
    {
      if (errno == EEXIST)
        SOCKET_ERROR_FMT ("Socket already in poll set (fd=%d)", fd);
      else
        SOCKET_ERROR_FMT ("Failed to add socket to poll (fd=%d)", fd);
      RAISE_POLL_ERROR (SocketPoll_Failed);
    }
}


static void
add_socket_to_data_map_with_rollback (T poll,
                                      Socket_T socket,
                                      void *data,
                                      int fd)
{
  TRY socket_data_add_unlocked (poll, socket, data);
  EXCEPT (SocketPoll_Failed)
  {
    backend_del (poll->backend, fd);
    RERAISE;
  }
  END_TRY;
}

void
SocketPoll_add (T poll, Socket_T socket, unsigned events, void *data)
{
  int fd;
  unsigned hash;

  assert (poll);
  assert (socket);

  fd = validate_socket_fd_for_add (socket);
  if (fd < 0)
    return;

  Socket_setnonblocking (socket);
  hash = poll_fd_hash (poll, fd);

  pthread_mutex_lock (&poll->mutex);
  TRY
  {
    check_registration_limit (poll);
    check_socket_not_duplicate (poll, hash, socket);
    add_socket_to_backend (poll, fd, events);
    add_socket_to_data_map_with_rollback (poll, socket, data, fd);
    poll->registered_count++;
  }
  FINALLY
  pthread_mutex_unlock (&poll->mutex);
  END_TRY;
}

void
SocketPoll_mod (T poll, Socket_T socket, unsigned events, void *data)
{
  int fd;
  unsigned hash;

  assert (poll);
  assert (socket);

  fd = Socket_fd (socket);
  hash = poll_fd_hash (poll, fd);

  pthread_mutex_lock (&poll->mutex);
  TRY
  {
    SocketData *entry = find_socket_data_entry (poll, hash, socket);
    if (!entry)
      {
        SOCKET_ERROR_FMT ("Socket not in poll set (fd=%d)", fd);
        RAISE_POLL_ERROR (SocketPoll_Failed);
      }

    if (backend_mod (poll->backend, fd, events) < 0)
      {
        if (errno == ENOENT)
          SOCKET_ERROR_FMT ("Socket not in poll set (fd=%d)", fd);
        else
          SOCKET_ERROR_FMT ("Failed to modify socket in poll (fd=%d)", fd);
        RAISE_POLL_ERROR (SocketPoll_Failed);
      }

    entry->data = data;
  }
  FINALLY
  pthread_mutex_unlock (&poll->mutex);
  END_TRY;
}


void
SocketPoll_del (T poll, Socket_T socket)
{
  assert (poll);
  assert (socket);

  int fd = Socket_fd (socket);
  if (fd < 0)
    return;

  pthread_mutex_lock (&poll->mutex);

  int backend_result = backend_del (poll->backend, fd);
  int saved_errno = errno;

  bool backend_ok = (backend_result >= 0 || saved_errno == ENOENT);

  if (!backend_ok)
    {
      pthread_mutex_unlock (&poll->mutex);
      errno = saved_errno;
      SOCKET_ERROR_FMT ("Failed to remove socket from backend (fd=%d)", fd);
      RAISE_POLL_ERROR (SocketPoll_Failed);
    }


  socket_data_remove_unlocked (poll, socket);

  pthread_mutex_unlock (&poll->mutex);

  if (backend_result < 0)
    {
      SOCKET_LOG_WARN_MSG ("Cleaned data map for fd=%d (backend ENOENT; "
                           "possible prior inconsistency)",
                           fd);
    }
}

int
SocketPoll_getdefaulttimeout (T poll)
{
  assert (poll);
  return LOCKED_INT_GETTER (poll, default_timeout_ms);
}

void
SocketPoll_setdefaulttimeout (T poll, int timeout)
{
  assert (poll);

  if (timeout < -1)
    timeout = 0;

  pthread_mutex_lock (&poll->mutex);
  poll->default_timeout_ms = timeout;
  pthread_mutex_unlock (&poll->mutex);
}


static int
compute_wait_timeout (const T poll, const int timeout)
{
  int resolved = (timeout == SOCKET_POLL_TIMEOUT_USE_DEFAULT)
                     ? poll->default_timeout_ms
                     : timeout;


  if (poll->timer_heap)
    {
      int64_t next_timer_ms = SocketTimer_heap_peek_delay (poll->timer_heap);

      if (next_timer_ms >= 0 && (resolved < 0 || next_timer_ms < resolved))
        {
          int64_t clamped = next_timer_ms;
          if (clamped > SOCKET_MAX_TIMER_TIMEOUT_MS)
            clamped = SOCKET_MAX_TIMER_TIMEOUT_MS;
          if (clamped > INT_MAX)
            clamped = INT_MAX;
          return (int)clamped;
        }
    }

  return resolved;
}


static void
process_async_completions_if_available (T poll)
{
  if (poll->async)
    SocketAsync_process_completions (poll->async, 0);
}


static int
wait_for_backend_events (T poll, int timeout)
{
  int nfds = backend_wait (poll->backend, timeout);
  SocketMetrics_counter_inc (SOCKET_CTR_POLL_WAKEUPS);
  return nfds;
}


static int
handle_backend_wait_error (int timeout)
{
  if (errno == EINTR)
    return 0;

  SOCKET_ERROR_FMT (
      "%s backend wait failed (timeout=%d)", backend_name (), timeout);
  RAISE_POLL_ERROR (SocketPoll_Failed);
  return -1;
}


static void
process_timers_if_available (T poll)
{
  if (poll->timer_heap)
    SocketTimer_process_expired (poll->timer_heap);
}


static void
emit_event_metrics (const int nfds, const int timeout)
{
  if (nfds > 0)
    SocketMetrics_counter_add (SOCKET_CTR_POLL_EVENTS_DISPATCHED,
                               (uint64_t)nfds);

  SocketEvent_emit_poll_wakeup (nfds, timeout);
}

int
SocketPoll_wait (T poll, SocketEvent_T **events, int timeout)
{
  int nfds;

  assert (poll);
  assert (events);

  timeout = compute_wait_timeout (poll, timeout);

  process_async_completions_if_available (poll);

  nfds = wait_for_backend_events (poll, timeout);

  if (nfds < 0)
    {
      *events = NULL;
      return handle_backend_wait_error (timeout);
    }

  process_async_completions_if_available (poll);
  process_timers_if_available (poll);

  if (nfds == 0)
    {
      *events = poll->socketevents;
      return 0;
    }

  nfds = translate_backend_events_to_socket_events (poll, nfds);
  emit_event_metrics (nfds, timeout);

#if SOCKET_HAS_TLS
  socketpoll_process_tls_handshakes (poll, nfds);
#endif

  *events = poll->socketevents;
  return nfds;
}

SocketAsync_T
SocketPoll_get_async (T poll)
{
  assert (poll);
  return poll->async;
}


SocketTimer_heap_T *
socketpoll_get_timer_heap (T poll)
{
  assert (poll);
  return poll->timer_heap;
}

int
SocketPoll_getmaxregistered (T poll)
{
  assert (poll);
  return LOCKED_INT_GETTER (poll, max_registered);
}

void
SocketPoll_setmaxregistered (T poll, int max)
{
  assert (poll);

  if (max < 0)
    max = 0;

  pthread_mutex_lock (&poll->mutex);


  if (max > 0 && poll->registered_count > max)
    {
      pthread_mutex_unlock (&poll->mutex);
      SOCKET_ERROR_FMT (
          "Cannot set max_registered (%d) below current count (%d)",
          max,
          poll->registered_count);
      RAISE_POLL_ERROR (SocketPoll_Failed);
    }

  poll->max_registered = max;
  pthread_mutex_unlock (&poll->mutex);
}

int
SocketPoll_getregisteredcount (T poll)
{
  assert (poll);
  return LOCKED_INT_GETTER (poll, registered_count);
}

const char *
SocketPoll_get_backend_name (T poll)
{
  (void)poll;
  return backend_name ();
}

int
SocketPoll_get_registered_sockets (T poll, Socket_T *sockets, int max)
{
  int count = 0;

  assert (poll);

  if (max <= 0)
    return 0;

  if (!sockets)
    {
      SOCKET_ERROR_MSG ("NULL sockets array with positive max");
      RAISE_POLL_ERROR (SocketPoll_Failed);
      return 0;
    }

  pthread_mutex_lock (&poll->mutex);


  for (unsigned i = 0; i < SOCKET_DATA_HASH_SIZE && count < max; i++)
    {
      FdSocketEntry *entry = poll->fd_to_socket_map[i];
      while (entry && count < max)
        {
          sockets[count++] = entry->socket;
          entry = entry->next;
        }
    }

  pthread_mutex_unlock (&poll->mutex);

  return count;
}

void
SocketPoll_modify_events (T poll,
                          Socket_T socket,
                          unsigned add_events,
                          unsigned remove_events)
{
  unsigned new_events;
  int fd;
  unsigned hash;

  assert (poll);
  assert (socket);

  fd = Socket_fd (socket);
  hash = poll_fd_hash (poll, fd);

  pthread_mutex_lock (&poll->mutex);


  if (!find_socket_data_entry (poll, hash, socket))
    {
      pthread_mutex_unlock (&poll->mutex);
      SOCKET_ERROR_FMT ("Socket fd=%d not registered in poll", fd);
      RAISE_POLL_ERROR (SocketPoll_Failed);
      return;
    }


  new_events = add_events & ~remove_events;


  if (backend_mod (poll->backend, fd, new_events) < 0)
    {
      int err = errno;
      pthread_mutex_unlock (&poll->mutex);
      SOCKET_ERROR_FMT ("backend_mod failed for fd=%d: %s", fd, strerror (err));
      RAISE_POLL_ERROR (SocketPoll_Failed);
      return;
    }

  pthread_mutex_unlock (&poll->mutex);
}

#undef T
