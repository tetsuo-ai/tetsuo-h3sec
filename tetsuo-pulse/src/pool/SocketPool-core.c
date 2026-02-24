/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "pool/SocketPool-private.h"
#include "pool/SocketPoolHealth.h"
#include "socket/SocketReconnect.h"


#define T SocketPool_T

const Except_T SocketPool_Failed
    = { &SocketPool_Failed, "SocketPool operation failed" };


#ifdef _WIN32
__declspec (thread) Except_T SocketPool_DetailedException;
#else
__thread Except_T SocketPool_DetailedException;
#endif


time_t
safe_time (void)
{
  time_t t = time (NULL);
  if (t == (time_t)-1)
    RAISE_POOL_MSG (SocketPool_Failed, "System time() call failed");
  return t;
}


unsigned
socketpool_hash (const Socket_T socket)
{
  int fd;

  assert (socket);
  fd = Socket_fd (socket);
  if (fd < 0)
    {
      SocketLog_emitf (
          SOCKET_LOG_WARN,
          SOCKET_LOG_COMPONENT,
          "Attempt to hash closed/invalid socket (fd=%d); returning 0",
          fd);
      return 0;
    }

  return socket_util_hash_fd (fd, SOCKET_HASH_SIZE);
}


void
insert_into_hash_table (T pool, Connection_T conn, Socket_T socket)
{
  unsigned hash = socketpool_hash (socket);
  conn->hash_next = pool->hash_table[hash];
  pool->hash_table[hash] = conn;
}


void
remove_from_hash_table (T pool, Connection_T conn, Socket_T socket)
{
  unsigned hash = socketpool_hash (socket);
  Connection_T *pp = &pool->hash_table[hash];

  while (*pp)
    {
      if (*pp == conn)
        {
          *pp = conn->hash_next;
          break;
        }
      pp = &(*pp)->hash_next;
    }
}


Connection_T
find_slot (T pool, const Socket_T socket)
{
  unsigned hash = socketpool_hash (socket);
  Connection_T conn = pool->hash_table[hash];

  while (conn)
    {
      if (conn->active && conn->socket == socket)
        return conn;
      conn = conn->hash_next;
    }
  return NULL;
}


static void *
pool_alloc (Arena_T arena, size_t count, size_t elem_size, const char *what)
{
  void *ptr;
  if (arena != NULL)
    {
      ptr = CALLOC (arena, count, elem_size);
    }
  else
    {
      if (count > 0 && elem_size > SIZE_MAX / count)
        RAISE_POOL_MSG (SocketPool_Failed,
                        "Integer overflow in allocation size for %s",
                        what);
      ptr = calloc (count, elem_size);
    }
  if (!ptr)
    RAISE_POOL_MSG (
        SocketPool_Failed, SOCKET_ENOMEM ": Cannot allocate %s", what);
  return ptr;
}


struct Connection *
SocketPool_connections_allocate_array (size_t maxconns)
{
  return pool_alloc (
      NULL, maxconns, sizeof (struct Connection), "connections array");
}


Connection_T *
SocketPool_connections_allocate_hash_table (Arena_T arena)
{
  return pool_alloc (
      arena, SOCKET_HASH_SIZE, sizeof (Connection_T), "hash table");
}


Socket_T *
SocketPool_cleanup_allocate_buffer (Arena_T arena, size_t maxconns)
{
  (void)arena;
  return pool_alloc (NULL, maxconns, sizeof (Socket_T), "cleanup buffer");
}


void
SocketPool_connections_initialize_slot (struct Connection *conn)
{
  conn->socket = NULL;
  conn->inbuf = NULL;
  conn->outbuf = NULL;
  conn->data = NULL;
  conn->last_activity = 0;
  conn->created_at = 0;
  conn->active = 0;
  conn->hash_next = NULL;
  conn->free_next = NULL;
  conn->active_next = NULL;
  conn->active_prev = NULL;
  conn->reconnect = NULL;
  conn->tracked_ip = NULL;
#if SOCKET_HAS_TLS
  conn->tls_ctx = NULL;
  conn->tls_handshake_complete = 0;
  conn->tls_session = NULL;
  conn->last_socket_fd = -1;
#endif
}


int
SocketPool_connections_alloc_buffers (Arena_T arena,
                                      size_t bufsize,
                                      Connection_T conn)
{
  conn->inbuf = SocketBuf_new (arena, bufsize);
  if (!conn->inbuf)
    return -1;

  conn->outbuf = SocketBuf_new (arena, bufsize);
  if (!conn->outbuf)
    {
      SocketBuf_release (&conn->inbuf);
      conn->inbuf = NULL;
      return -1;
    }
  return 0;
}


static T
allocate_pool_structure (Arena_T arena)
{
  T pool = ALLOC (arena, sizeof (*pool));
  if (!pool)
    RAISE_POOL_MSG (SocketPool_Failed,
                    SOCKET_ENOMEM ": Cannot allocate pool structure");
  return pool;
}


static void
initialize_pool_mutex (T pool)
{
  if (pthread_mutex_init (&pool->mutex, NULL) != 0)
    RAISE_POOL_MSG (SocketPool_Failed, "Failed to initialize pool mutex");
}


static void
build_free_list (T pool, size_t maxconns)
{
  pool->free_list = NULL;

  for (size_t i = maxconns; i > 0; --i)
    {
      struct Connection *conn = &pool->connections[i - 1];
      SocketPool_connections_initialize_slot (conn);
      conn->free_next = pool->free_list;
      pool->free_list = conn;
    }
}


static void
allocate_pool_components (Arena_T arena, size_t maxconns, T pool)
{
  pool->connections = SocketPool_connections_allocate_array (maxconns);
  pool->hash_table = SocketPool_connections_allocate_hash_table (arena);
  pool->cleanup_buffer = SocketPool_cleanup_allocate_buffer (arena, maxconns);
  pool->cleanup_buffer_capacity = maxconns;
}


static void
validate_pool_params (Arena_T arena, size_t maxconns, size_t bufsize)
{
  if (!arena)
    RAISE_POOL_MSG (SocketPool_Failed, "Invalid NULL arena for SocketPool_new");

  if (!SOCKET_VALID_CONNECTION_COUNT (maxconns))
    RAISE_POOL_MSG (SocketPool_Failed,
                    "Invalid maxconns %zu for SocketPool_new (must be 1-%zu)",
                    maxconns,
                    SOCKET_MAX_CONNECTIONS);

  if (!SOCKET_VALID_BUFFER_SIZE (bufsize))
    RAISE_POOL_MSG (
        SocketPool_Failed, "Invalid bufsize %zu for SocketPool_new", bufsize);
}


static T
construct_pool (Arena_T arena, size_t maxconns, size_t bufsize)
{
  T pool = allocate_pool_structure (arena);
  allocate_pool_components (arena, maxconns, pool);


  pool->maxconns = maxconns;
  pool->bufsize = bufsize;
  pool->count = 0;
  pool->arena = arena;
  pool->active_head = NULL;
  pool->active_tail = NULL;
  pool->dns = NULL;
  pool->async_ctx = NULL;
  pool->async_ctx_freelist = NULL;
  pool->async_pending_count = 0;


  pool->conn_limiter = NULL;
  pool->ip_tracker = NULL;


  atomic_init (&pool->state, POOL_STATE_RUNNING);
  pool->drain_deadline_ms = 0;
  pool->drain_cb = NULL;
  pool->drain_cb_data = NULL;


  pool->reconnect_enabled = 0;
  memset (&pool->reconnect_policy, 0, sizeof (pool->reconnect_policy));


  pool->idle_timeout_sec = SOCKET_POOL_DEFAULT_IDLE_TIMEOUT;
  pool->cleanup_interval_ms = SOCKET_POOL_DEFAULT_CLEANUP_INTERVAL_MS;


  pool->validation_cb = NULL;
  pool->validation_cb_data = NULL;
  pool->resize_cb = NULL;
  pool->resize_cb_data = NULL;
  pool->pre_resize_cb = NULL;
  pool->pre_resize_cb_data = NULL;
  pool->idle_cb = NULL;
  pool->idle_cb_data = NULL;


  pool->health = NULL;


  int64_t now_ms = Socket_get_monotonic_ms ();
  pool->last_cleanup_ms = now_ms;
  pool->stats_start_time_ms = now_ms;
  pool->stats_total_added = 0;
  pool->stats_total_removed = 0;
  pool->stats_total_reused = 0;
  pool->stats_health_checks = 0;
  pool->stats_health_failures = 0;
  pool->stats_validation_failures = 0;
  pool->stats_idle_cleanups = 0;

  initialize_pool_mutex (pool);
  build_free_list (pool, maxconns);
  return pool;
}


T
SocketPool_new (Arena_T arena, size_t maxconns, size_t bufsize)
{
  T pool;
  size_t safe_maxconns;
  size_t safe_bufsize;

  validate_pool_params (arena, maxconns, bufsize);

  safe_maxconns = socketpool_enforce_max_connections (maxconns);
  safe_bufsize = socketpool_enforce_buffer_size (bufsize);


  pool = construct_pool (arena, safe_maxconns, safe_bufsize);
  SocketPool_prewarm (pool, SOCKET_POOL_DEFAULT_PREWARM_PCT);

  return pool;
}


static void
free_tls_sessions (T pool)
{
#if SOCKET_HAS_TLS
  for (size_t i = 0; i < pool->maxconns; i++)
    {
      Connection_T conn = &pool->connections[i];
      if (conn->tls_session)
        {
          SSL_SESSION_free (conn->tls_session);
          conn->tls_session = NULL;
        }
    }
#else
  (void)pool;
#endif
}


static void
free_pending_async_contexts (T pool)
{
  struct AsyncConnectContext *ctx;


  assert (pool->dns == NULL);

  ctx = (struct AsyncConnectContext *)pool->async_ctx;
  while (ctx)
    {
      if (ctx->socket)
        Socket_free (&ctx->socket);
      ctx = ctx->next;
    }
  pool->async_ctx = NULL;
  pool->async_ctx_freelist = NULL;
  pool->async_pending_count = 0;
}


static void
free_dns_resolver (T pool)
{
  if (pool->dns)
    SocketDNS_free (&pool->dns);


  free_pending_async_contexts (pool);
}


static void
free_reconnect_contexts (T pool)
{
  for (size_t i = 0; i < pool->maxconns; i++)
    {
      Connection_T conn = &pool->connections[i];
      if (conn->reconnect)
        SocketReconnect_free (&conn->reconnect);
    }
}


static void
free_connections_array (T pool)
{
  if (pool->connections)
    {
      free (pool->connections);
      pool->connections = NULL;
    }
}


static void
free_cleanup_buffer (T pool)
{
  if (pool->cleanup_buffer)
    {
      free (pool->cleanup_buffer);
      pool->cleanup_buffer = NULL;
      pool->cleanup_buffer_capacity = 0;
    }
}


void
SocketPool_free (T *pool)
{
  if (!pool || !*pool)
    return;


  SocketPool_disable_health_checks (*pool);

  free_dns_resolver (*pool);
  free_reconnect_contexts (*pool);
  free_tls_sessions (*pool);
  free_cleanup_buffer (*pool);
  free_connections_array (*pool);
  pthread_mutex_destroy (&(*pool)->mutex);
  *pool = NULL;
}


static void
update_connection_socket (Connection_T conn, SocketReconnect_T conn_r)
{
  Socket_T new_socket = SocketReconnect_socket (conn_r);

  if (new_socket && new_socket != conn->socket)
    {
      conn->socket = new_socket;
      conn->last_activity = safe_time ();
      SocketLog_emitf (SOCKET_LOG_INFO,
                       SOCKET_LOG_COMPONENT,
                       "Connection reconnected successfully");
    }
}


static void
reconnect_state_callback (SocketReconnect_T conn_r,
                          SocketReconnect_State old_state,
                          SocketReconnect_State new_state,
                          void *userdata)
{
  Connection_T conn = (Connection_T)userdata;

  (void)old_state;

  if (!conn)
    return;

  if (new_state == RECONNECT_CONNECTED)
    update_connection_socket (conn, conn_r);
}


static void
free_existing_reconnect (Connection_T conn)
{
  if (conn->reconnect)
    SocketReconnect_free (&conn->reconnect);
}


static SocketReconnect_Policy_T *
get_reconnect_policy (T pool)
{
  return pool->reconnect_enabled ? &pool->reconnect_policy : NULL;
}


static void
create_reconnect_context (Connection_T conn,
                          const char *host,
                          int port,
                          const SocketReconnect_Policy_T *policy)
{
  conn->reconnect = SocketReconnect_new (
      host, port, policy, reconnect_state_callback, conn);
}


static void
log_reconnect_enabled (const char *host, int port)
{
  SocketLog_emitf (SOCKET_LOG_DEBUG,
                   "SocketPool",
                   "Enabled auto-reconnect for connection to %s:%d",
                   host,
                   port);
}


void
SocketPool_set_reconnect_policy (T pool, const SocketReconnect_Policy_T *policy)
{
  assert (pool);

  POOL_LOCK (pool);

  if (policy)
    {
      pool->reconnect_policy = *policy;
      pool->reconnect_enabled = 1;
    }
  else
    {
      pool->reconnect_enabled = 0;
    }

  POOL_UNLOCK (pool);
}


void
SocketPool_set_pre_resize_callback (T pool,
                                    SocketPool_PreResizeCallback cb,
                                    void *data)
{
  assert (pool);

  POOL_LOCK (pool);
  pool->pre_resize_cb = cb;
  pool->pre_resize_cb_data = data;
  POOL_UNLOCK (pool);
}


void
SocketPool_enable_reconnect (T pool,
                             Connection_T conn,
                             const char *host,
                             int port)
{
  assert (pool);
  assert (conn);
  assert (host);
  assert (port > 0 && port <= SOCKET_MAX_PORT);

  POOL_LOCK (pool);
  free_existing_reconnect (conn);
  const SocketReconnect_Policy_T *policy = get_reconnect_policy (pool);

  TRY
  {
    create_reconnect_context (conn, host, port, policy);
  }
  FINALLY
  {
    POOL_UNLOCK (pool);
  }
  END_TRY;

  log_reconnect_enabled (host, port);
}


void
SocketPool_disable_reconnect (T pool, Connection_T conn)
{
  assert (pool);
  assert (conn);

  POOL_LOCK (pool);
  free_existing_reconnect (conn);
  POOL_UNLOCK (pool);
}


static void
process_single_reconnect (Connection_T conn)
{
  SocketReconnect_process (conn->reconnect);
  SocketReconnect_tick (conn->reconnect);
}


void
SocketPool_process_reconnects (T pool)
{
  assert (pool);

  POOL_LOCK (pool);

  for (size_t i = 0; i < pool->maxconns; i++)
    {
      Connection_T conn = &pool->connections[i];
      if (conn->active && conn->reconnect)
        process_single_reconnect (conn);
    }

  POOL_UNLOCK (pool);
}


static int
get_connection_timeout (Connection_T conn)
{
  if (conn->active && conn->reconnect)
    return SocketReconnect_next_timeout_ms (conn->reconnect);
  return -1;
}


static int
update_min_timeout (int current_min, int new_timeout)
{
  if (new_timeout < 0)
    return current_min;
  if (current_min < 0)
    return new_timeout;
  return (new_timeout < current_min) ? new_timeout : current_min;
}


int
SocketPool_reconnect_timeout_ms (T pool)
{
  int min_timeout = -1;

  assert (pool);

  POOL_LOCK (pool);

  for (size_t i = 0; i < pool->maxconns; i++)
    {
      int timeout = get_connection_timeout (&pool->connections[i]);
      min_timeout = update_min_timeout (min_timeout, timeout);
    }

  POOL_UNLOCK (pool);

  return min_timeout;
}


SocketReconnect_T
Connection_reconnect (const Connection_T conn)
{
  if (!conn)
    return NULL;
  return conn->reconnect;
}


int
Connection_has_reconnect (const Connection_T conn)
{
  if (!conn)
    return 0;
  return conn->reconnect != NULL;
}


void
SocketPool_set_validation_callback (T pool,
                                    SocketPool_ValidationCallback cb,
                                    void *data)
{
  assert (pool);

  POOL_LOCK (pool);
  pool->validation_cb = cb;
  pool->validation_cb_data = data;
  POOL_UNLOCK (pool);
}


void
SocketPool_set_resize_callback (T pool,
                                SocketPool_ResizeCallback cb,
                                void *data)
{
  assert (pool);

  POOL_LOCK (pool);
  pool->resize_cb = cb;
  pool->resize_cb_data = data;
  POOL_UNLOCK (pool);
}


static uint64_t
safe_u64_add (uint64_t a, uint64_t b)
{
  if (a > UINT64_MAX - b)
    {
      static __thread int logged_saturation = 0;
      if (!logged_saturation)
        {
          logged_saturation = 1;
          SocketLog_emitf (SOCKET_LOG_WARN,
                           SOCKET_LOG_COMPONENT,
                           "Statistics counter saturated at UINT64_MAX "
                           "(long-running server or extremely high churn)");
        }
      return UINT64_MAX;
    }
  return a + b;
}


static double
calculate_reuse_rate (uint64_t added, uint64_t reused)
{
  uint64_t total = safe_u64_add (added, reused);
  if (total == 0)
    return 0.0;
  return (double)reused / (double)total;
}


static double
calculate_avg_connection_age (T pool, time_t now)
{
  size_t active_count = 0;
  double total_age = 0.0;

  for (size_t i = 0; i < pool->maxconns; i++)
    {
      struct Connection *conn = &pool->connections[i];
      if (conn->active && conn->created_at > 0)
        {
          total_age += difftime (now, conn->created_at);
          active_count++;
        }
    }

  if (active_count == 0)
    return 0.0;

  return total_age / (double)active_count;
}


static double
calculate_churn_rate (uint64_t added, uint64_t removed, double window_sec)
{
  if (window_sec <= 0.0)
    return 0.0;

  uint64_t total = safe_u64_add (added, removed);

  return (double)total / window_sec;
}


static size_t
count_idle_connections (T pool)
{
  return pool->count;
}


void
SocketPool_get_stats (T pool, SocketPool_Stats *stats)
{
  int64_t now_ms;
  time_t now;
  double window_sec;

  assert (pool);
  assert (stats);

  now_ms = Socket_get_monotonic_ms ();
  now = safe_time ();

  POOL_LOCK (pool);


  stats->total_added = pool->stats_total_added;
  stats->total_removed = pool->stats_total_removed;
  stats->total_reused = pool->stats_total_reused;
  stats->total_health_checks = pool->stats_health_checks;
  stats->total_health_failures = pool->stats_health_failures;
  stats->total_validation_failures = pool->stats_validation_failures;
  stats->total_idle_cleanups = pool->stats_idle_cleanups;


  stats->current_active = pool->count;
  stats->current_idle = count_idle_connections (pool);
  stats->max_connections = pool->maxconns;


  stats->reuse_rate = calculate_reuse_rate (pool->stats_total_added,
                                            pool->stats_total_reused);
  stats->avg_connection_age_sec = calculate_avg_connection_age (pool, now);


  window_sec = (double)(now_ms - pool->stats_start_time_ms) / 1000.0;
  stats->churn_rate_per_sec = calculate_churn_rate (
      pool->stats_total_added, pool->stats_total_removed, window_sec);

  POOL_UNLOCK (pool);
}


void
SocketPool_reset_stats (T pool)
{
  assert (pool);

  POOL_LOCK (pool);

  pool->stats_total_added = 0;
  pool->stats_total_removed = 0;
  pool->stats_total_reused = 0;
  pool->stats_health_checks = 0;
  pool->stats_health_failures = 0;
  pool->stats_validation_failures = 0;
  pool->stats_idle_cleanups = 0;
  pool->stats_start_time_ms = Socket_get_monotonic_ms ();

  POOL_UNLOCK (pool);
}


size_t
SocketPool_get_idle_count (T pool)
{
  size_t idle;

  assert (pool);

  POOL_LOCK (pool);
  idle = count_idle_connections (pool);
  POOL_UNLOCK (pool);

  return idle;
}


size_t
SocketPool_get_active_count (T pool)
{
  size_t active;

  assert (pool);

  POOL_LOCK (pool);
  active = pool->count;
  POOL_UNLOCK (pool);

  return active;
}


double
SocketPool_get_hit_rate (T pool)
{
  double rate;

  assert (pool);

  POOL_LOCK (pool);
  rate = calculate_reuse_rate (pool->stats_total_added,
                               pool->stats_total_reused);
  POOL_UNLOCK (pool);

  return rate;
}


size_t
SocketPool_shrink (T pool)
{
  size_t released = 0;
  Connection_T curr;

  assert (pool);

  POOL_LOCK (pool);


  curr = pool->free_list;
  while (curr)
    {
      released++;
      if (curr->inbuf)
        SocketBuf_clear (curr->inbuf);
      if (curr->outbuf)
        SocketBuf_clear (curr->outbuf);
      curr = curr->free_next;
    }

  POOL_UNLOCK (pool);

  return released;
}


void
SocketPool_set_idle_callback (T pool, SocketPool_IdleCallback cb, void *data)
{
  assert (pool);

  POOL_LOCK (pool);
  pool->idle_cb = cb;
  pool->idle_cb_data = data;
  POOL_UNLOCK (pool);
}

#undef T
