/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <assert.h>

#include <limits.h>
#include <stdlib.h>

#include "core/SocketMetrics.h"
#include "pool/SocketPool-private.h"


#define T SocketPool_T


#define SOCKET_POOL_DRAIN_BACKOFF_MIN_MS 1


#define SOCKET_POOL_DRAIN_BACKOFF_MAX_MS 100


#define SOCKET_POOL_DRAIN_BACKOFF_MULTIPLIER 2


#define SOCKET_POOL_DRAIN_TIMEOUT_INFINITE (-1)


static inline SocketPool_State
load_pool_state (const T pool)
{
  return (SocketPool_State)atomic_load_explicit (&pool->state,
                                                 memory_order_acquire);
}


static void
shutdown_socket_gracefully (Socket_T sock)
{
  TRY
  {
    Socket_shutdown (sock, SHUT_RDWR);
  }
  ELSE
  {
  }
  END_TRY;
}


static Socket_T *
allocate_closing_buffer (T pool, int *allocated_out)
{
  Socket_T *buf = pool->cleanup_buffer;
  *allocated_out = 0;

  if (!buf)
    {
      if (pool->maxconns > SIZE_MAX / sizeof (Socket_T))
        {
          SocketLog_emitf (SOCKET_LOG_ERROR,
                           SOCKET_LOG_COMPONENT,
                           "Integer overflow in force close buffer size");
          return NULL;
        }
      buf = malloc (pool->maxconns * sizeof (Socket_T));
      if (!buf)
        {
          SocketLog_emitf (SOCKET_LOG_ERROR,
                           SOCKET_LOG_COMPONENT,
                           "Failed to allocate buffer for force close");
          return NULL;
        }
      *allocated_out = 1;
    }

  return buf;
}


static size_t
collect_active_connections (T pool, Socket_T *buffer, size_t max_slots)
{
  size_t count = 0;
  size_t i;

  for (i = 0; i < pool->maxconns && count < max_slots && count < pool->count;
       i++)
    {
      struct Connection *conn = &pool->connections[i];
      if (conn->active && conn->socket)
        buffer[count++] = conn->socket;
    }

  return count;
}


static void
close_collected_connections (T pool, Socket_T *sockets, size_t count)
{
  size_t i;

  for (i = 0; i < count; i++)
    {
      Socket_T sock = sockets[i];
      if (sock)
        {
          shutdown_socket_gracefully (sock);
          SocketPool_remove (pool, sock);
          Socket_free (&sock);
          sockets[i] = NULL;
        }
    }
}


SocketPool_State
SocketPool_state (const T pool)
{
  assert (pool);
  return load_pool_state (pool);
}


SocketPool_Health
SocketPool_health (const T pool)
{
  assert (pool);

  switch (load_pool_state (pool))
    {
    case POOL_STATE_RUNNING:
      return POOL_HEALTH_HEALTHY;
    case POOL_STATE_DRAINING:
      return POOL_HEALTH_DRAINING;
    case POOL_STATE_STOPPED:
      return POOL_HEALTH_STOPPED;
    default:
      return POOL_HEALTH_STOPPED;
    }
}


int
SocketPool_is_draining (const T pool)
{
  assert (pool);
  return load_pool_state (pool) == POOL_STATE_DRAINING;
}


int
SocketPool_is_stopped (const T pool)
{
  assert (pool);
  return load_pool_state (pool) == POOL_STATE_STOPPED;
}


static void
transition_to_stopped (T pool, int timed_out)
{
  SocketPool_DrainCallback cb = pool->drain_cb;
  void *cb_data = pool->drain_cb_data;

  pool->drain_deadline_ms = 0;


  atomic_store_explicit (
      &pool->state, POOL_STATE_STOPPED, memory_order_release);

  SocketLog_emitf (SOCKET_LOG_INFO,
                   SOCKET_LOG_COMPONENT,
                   "Pool drain complete (timed_out=%d)",
                   timed_out);
  SocketMetrics_counter_inc (SOCKET_CTR_POOL_DRAIN_COMPLETED);


  POOL_UNLOCK (pool);

  if (cb)
    cb (pool, timed_out, cb_data);


  POOL_LOCK (pool);
}


static void
force_close_all_connections (T pool)
{
  Socket_T *to_close;
  int allocated = 0;
  size_t close_count;

  if (pool->count == 0)
    return;

  to_close = allocate_closing_buffer (pool, &allocated);
  if (!to_close)
    return;


  close_count = collect_active_connections (pool, to_close, pool->maxconns);


  POOL_UNLOCK (pool);


  close_collected_connections (pool, to_close, close_count);


  POOL_LOCK (pool);

  if (allocated)
    free (to_close);

  SocketLog_emitf (SOCKET_LOG_WARN,
                   SOCKET_LOG_COMPONENT,
                   "Forced close of %zu connections",
                   close_count);
}


void
SocketPool_drain (T pool, int timeout_ms)
{
  int64_t now_ms;
  size_t current_count;
  SocketPool_State current_state;

  assert (pool);

  POOL_LOCK (pool);


  current_state = load_pool_state (pool);
  if (current_state != POOL_STATE_RUNNING)
    {
      SocketLog_emitf (SOCKET_LOG_DEBUG,
                       SOCKET_LOG_COMPONENT,
                       "Pool drain called but state is %d (not RUNNING)",
                       (int)current_state);
      POOL_UNLOCK (pool);
      return;
    }

  now_ms = Socket_get_monotonic_ms ();
  current_count = pool->count;


  if (timeout_ms == SOCKET_POOL_DRAIN_TIMEOUT_INFINITE)
    pool->drain_deadline_ms = INT64_MAX;
  else if (timeout_ms <= 0)
    pool->drain_deadline_ms = now_ms;
  else
    pool->drain_deadline_ms = pool_safe_add_ms (now_ms, timeout_ms);


  atomic_store_explicit (
      &pool->state, POOL_STATE_DRAINING, memory_order_release);

  SocketLog_emitf (SOCKET_LOG_INFO,
                   SOCKET_LOG_COMPONENT,
                   "Pool drain initiated: %zu connections, timeout=%d ms",
                   current_count,
                   timeout_ms);
  SocketMetrics_counter_inc (SOCKET_CTR_POOL_DRAIN_STARTED);


  if (current_count == 0)
    {
      transition_to_stopped (pool, 0);
      POOL_UNLOCK (pool);
      return;
    }


  if (timeout_ms == 0)
    {
      force_close_all_connections (pool);
      transition_to_stopped (pool, 1);
      POOL_UNLOCK (pool);
      return;
    }

  POOL_UNLOCK (pool);
}


int
SocketPool_drain_poll (T pool)
{
  SocketPool_State state;
  size_t current_count;
  int64_t now_ms;

  assert (pool);

  POOL_LOCK (pool);

  state = load_pool_state (pool);
  current_count = pool->count;

  switch (state)
    {
    case POOL_STATE_STOPPED:
      POOL_UNLOCK (pool);
      return 0;

    case POOL_STATE_RUNNING:
      POOL_UNLOCK (pool);
      return (int)current_count;

    case POOL_STATE_DRAINING:
      break;
    }


  if (current_count == 0)
    {
      transition_to_stopped (pool, 0);
      POOL_UNLOCK (pool);
      return 0;
    }

  now_ms = Socket_get_monotonic_ms ();
  if (pool->drain_deadline_ms != INT64_MAX && now_ms >= pool->drain_deadline_ms)
    {
      SocketLog_emitf (SOCKET_LOG_WARN,
                       SOCKET_LOG_COMPONENT,
                       "Pool drain timeout expired, forcing close of %zu "
                       "connections",
                       current_count);
      force_close_all_connections (pool);
      transition_to_stopped (pool, 1);
      POOL_UNLOCK (pool);
      return -1;
    }

  POOL_UNLOCK (pool);
  return (int)current_count;
}


int64_t
SocketPool_drain_remaining_ms (const T pool)
{
  int64_t remaining;

  assert (pool);

  if (load_pool_state (pool) != POOL_STATE_DRAINING)
    return -1;

  if (pool->drain_deadline_ms == INT64_MAX)
    return INT64_MAX;

  remaining = pool->drain_deadline_ms - Socket_get_monotonic_ms ();
  return remaining > 0 ? remaining : 0;
}


void
SocketPool_drain_force (T pool)
{
  SocketPool_State state;

  assert (pool);

  POOL_LOCK (pool);

  state = load_pool_state (pool);

  if (state == POOL_STATE_STOPPED)
    {
      POOL_UNLOCK (pool);
      return;
    }

  if (state == POOL_STATE_RUNNING)
    {
      atomic_store_explicit (
          &pool->state, POOL_STATE_DRAINING, memory_order_release);
      pool->drain_deadline_ms = 0;
    }

  SocketLog_emitf (SOCKET_LOG_WARN,
                   SOCKET_LOG_COMPONENT,
                   "Pool drain forced: %zu connections to close",
                   pool->count);

  if (pool->count > 0)
    force_close_all_connections (pool);

  transition_to_stopped (pool, 1);
  POOL_UNLOCK (pool);
}


int
SocketPool_drain_wait (T pool, int timeout_ms)
{
  int backoff_ms = SOCKET_POOL_DRAIN_BACKOFF_MIN_MS;
  int result;
  struct timespec ts;

  assert (pool);


  SocketPool_drain (pool, timeout_ms);


  while ((result = SocketPool_drain_poll (pool)) > 0)
    {
      ts = socket_util_ms_to_timespec (backoff_ms);
      nanosleep (&ts, NULL);


      backoff_ms *= SOCKET_POOL_DRAIN_BACKOFF_MULTIPLIER;
      if (backoff_ms > SOCKET_POOL_DRAIN_BACKOFF_MAX_MS)
        backoff_ms = SOCKET_POOL_DRAIN_BACKOFF_MAX_MS;
    }


  return result;
}


void
SocketPool_set_drain_callback (T pool, SocketPool_DrainCallback cb, void *data)
{
  assert (pool);

  POOL_LOCK (pool);
  pool->drain_cb = cb;
  pool->drain_cb_data = data;
  POOL_UNLOCK (pool);
}


void
SocketPool_set_idle_timeout (T pool, time_t timeout_sec)
{
  assert (pool);

  POOL_LOCK (pool);
  pool->idle_timeout_sec = timeout_sec;
  POOL_UNLOCK (pool);
}


time_t
SocketPool_get_idle_timeout (const T pool)
{
  time_t timeout;

  assert (pool);

  POOL_LOCK (pool);
  timeout = pool->idle_timeout_sec;
  POOL_UNLOCK (pool);

  return timeout;
}


int64_t
SocketPool_idle_cleanup_due_ms (const T pool)
{
  int64_t remaining;

  assert (pool);

  POOL_LOCK (pool);

  if (pool->idle_timeout_sec == 0)
    {
      POOL_UNLOCK (pool);
      return -1;
    }

  remaining
      = pool_safe_add_ms (pool->last_cleanup_ms, pool->cleanup_interval_ms)
        - Socket_get_monotonic_ms ();

  POOL_UNLOCK (pool);

  return remaining > 0 ? remaining : 0;
}


size_t
SocketPool_run_idle_cleanup (T pool)
{
  int64_t now_ms;
  int64_t next_cleanup_ms;
  time_t idle_timeout;
  size_t count_before, count_after, cleaned_count;

  assert (pool);

  POOL_LOCK (pool);

  if (pool->idle_timeout_sec == 0)
    {
      POOL_UNLOCK (pool);
      return 0;
    }

  now_ms = Socket_get_monotonic_ms ();
  next_cleanup_ms
      = pool_safe_add_ms (pool->last_cleanup_ms, pool->cleanup_interval_ms);

  if (now_ms < next_cleanup_ms)
    {
      POOL_UNLOCK (pool);
      return 0;
    }

  pool->last_cleanup_ms = now_ms;
  idle_timeout = pool->idle_timeout_sec;

  POOL_UNLOCK (pool);


  count_before = SocketPool_count (pool);
  SocketPool_cleanup (pool, idle_timeout);
  count_after = SocketPool_count (pool);

  cleaned_count = count_before > count_after ? count_before - count_after : 0;

  if (cleaned_count > 0)
    {
      POOL_LOCK (pool);
      pool->stats_idle_cleanups += cleaned_count;
      POOL_UNLOCK (pool);

      SocketLog_emitf (SOCKET_LOG_DEBUG,
                       SOCKET_LOG_COMPONENT,
                       "Idle cleanup removed %zu connections",
                       cleaned_count);
    }

  return cleaned_count;
}

#undef T
