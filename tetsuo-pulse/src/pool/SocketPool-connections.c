/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <assert.h>
#include <errno.h>
#include <sys/socket.h>
#include <time.h>

#include "core/SocketMetrics.h"
#include "pool/SocketPool-private.h"
#include "socket/SocketCommon-private.h"


#if SOCKET_HAS_TLS
#include "socket/Socket-private.h"
#include "socket/SocketIO.h"
#include "tls/SocketTLS.h"
#endif

#define T SocketPool_T


static void
release_connection_resources (T pool, Connection_T conn, Socket_T socket);
static void SocketPool_connections_release_buffers (Connection_T conn);
static void
remove_known_connection (T pool, Connection_T conn, Socket_T socket);


Connection_T
find_free_slot (const T pool)
{
  return pool->free_list;
}


int
check_pool_full (const T pool)
{
  return pool->count >= pool->maxconns;
}


void
remove_from_free_list (T pool, Connection_T conn)
{
  pool->free_list = conn->free_next;
}


void
return_to_free_list (T pool, Connection_T conn)
{
  conn->free_next = pool->free_list;
  pool->free_list = conn;
}


void
add_to_active_list (T pool, Connection_T conn)
{
  conn->active_prev = pool->active_tail;
  conn->active_next = NULL;

  if (pool->active_tail)
    pool->active_tail->active_next = conn;
  else
    pool->active_head = conn;

  pool->active_tail = conn;
}


void
remove_from_active_list (T pool, Connection_T conn)
{
  if (conn->active_prev)
    conn->active_prev->active_next = conn->active_next;
  else
    pool->active_head = conn->active_next;

  if (conn->active_next)
    conn->active_next->active_prev = conn->active_prev;
  else
    pool->active_tail = conn->active_prev;

  conn->active_prev = NULL;
  conn->active_next = NULL;
}


int
prepare_free_slot (T pool, Connection_T conn)
{
  remove_from_free_list (pool, conn);


  if (conn->inbuf && conn->outbuf)
    {
      SocketPool_connections_release_buffers (conn);
      return 0;
    }

  if (SocketPool_connections_alloc_buffers (pool->arena, pool->bufsize, conn)
      != 0)
    {
      return_to_free_list (pool, conn);
      return -1;
    }

  return 0;
}


void
update_existing_slot (Connection_T conn, time_t now)
{
  conn->last_activity = now;
}


void
increment_pool_count (T pool)
{
  pool->count++;
}


void
decrement_pool_count (T pool)
{
  pool->count--;
}

#if SOCKET_HAS_TLS


static void
clear_stale_tls_session (Connection_T conn, int new_fd)
{
  if (conn->last_socket_fd != new_fd || conn->last_socket_fd < 0)
    {
      if (conn->tls_session)
        {
          SSL_SESSION_free (conn->tls_session);
          conn->tls_session = NULL;
        }
    }
  conn->last_socket_fd = new_fd;
}
#endif


void
initialize_connection (Connection_T conn, Socket_T socket, time_t now)
{
  conn->socket = socket;
  conn->data = NULL;
  conn->last_activity = now;
  conn->created_at = now;
  conn->active = 1;
#if SOCKET_HAS_TLS
  clear_stale_tls_session (conn, socket ? Socket_fd (socket) : -1);
  conn->tls_ctx = NULL;
  conn->tls_handshake_complete = 0;
#endif
}


void
SocketPool_connections_release_buffers (Connection_T conn)
{
  if (conn->inbuf)
    SocketBuf_secureclear (conn->inbuf);
  if (conn->outbuf)
    SocketBuf_secureclear (conn->outbuf);
}


static void
reset_slot_base_fields (Connection_T conn)
{
  conn->socket = NULL;
  conn->data = NULL;
  conn->last_activity = 0;
  conn->active = 0;
}


static void
reset_slot_tls_fields (Connection_T conn)
{
#if SOCKET_HAS_TLS
  conn->tls_ctx = NULL;
  conn->tls_handshake_complete = 0;


#else
  (void)conn;
#endif
}


void
SocketPool_connections_reset_slot (Connection_T conn)
{
  reset_slot_base_fields (conn);
  reset_slot_tls_fields (conn);
}

#if SOCKET_HAS_TLS


static int
session_is_expired (const SSL_SESSION *sess, time_t now)
{
  time_t sess_time;
  long sess_timeout;


#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
  sess_time = SSL_SESSION_get_time (sess);
  sess_timeout = SSL_SESSION_get_timeout (sess);
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif


  if (now < sess_time)
    return 0;


  return (now - sess_time) >= (time_t)sess_timeout;
}


static void
free_expired_session (Connection_T conn)
{
  SSL_SESSION_free (conn->tls_session);
  conn->tls_session = NULL;
}
#endif


void
validate_saved_session (Connection_T conn, time_t now)
{
#if SOCKET_HAS_TLS
  if (!conn->tls_session)
    return;

  if (session_is_expired (conn->tls_session, now))
    free_expired_session (conn);
#else
  (void)conn;
  (void)now;
#endif
}

#if SOCKET_HAS_TLS


static int
try_set_session (Connection_T conn, SSL *ssl)
{
  if (SSL_set_session (ssl, conn->tls_session) != 1)
    {
      SSL_SESSION_free (conn->tls_session);
      conn->tls_session = NULL;
      return 0;
    }
  return 1;
}


static void
setup_tls_session_resumption (Connection_T conn, Socket_T socket)
{
  SSL *ssl;

  if (!socket_is_tls_enabled (socket) || !conn->tls_session)
    return;

  ssl = (SSL *)socket->tls_ssl;
  if (ssl)
    try_set_session (conn, ssl);
}


static void
shutdown_tls_connection (Socket_T socket)
{
  TRY
  {
    SocketTLS_shutdown (socket);
  }
  ELSE
  {
  }
  END_TRY;
}


static void
save_tls_session (Connection_T conn, Socket_T socket)
{
  SSL *ssl = (SSL *)socket->tls_ssl;
  SSL_SESSION *sess;

  if (!ssl)
    return;


  if (conn->tls_session)
    {
      SSL_SESSION_free (conn->tls_session);
      conn->tls_session = NULL;
    }

  sess = SSL_get1_session (ssl);
  if (sess)
    conn->tls_session = sess;
}


static void
cleanup_tls_and_save_session (Connection_T conn, Socket_T socket)
{
  if (!socket_is_tls_enabled (socket))
    return;

  shutdown_tls_connection (socket);
  save_tls_session (conn, socket);
}
#endif


static Connection_T
handle_existing_slot (Connection_T conn, time_t now)
{
  SocketPool_connections_release_buffers (conn);
  update_existing_slot (conn, now);
  SocketMetrics_counter_inc (SOCKET_CTR_POOL_CONNECTIONS_REUSED);
  return conn;
}


static Connection_T
setup_new_connection (T pool, Connection_T conn, Socket_T socket, time_t now)
{
  initialize_connection (conn, socket, now);
  insert_into_hash_table (pool, conn, socket);
  add_to_active_list (pool, conn);
  increment_pool_count (pool);
  pool->stats_total_added++;
  SocketMetrics_counter_inc (SOCKET_CTR_POOL_CONNECTIONS_CREATED);
  return conn;
}


Connection_T
find_or_create_slot (T pool, Socket_T socket, time_t now)
{
  Connection_T conn = find_slot (pool, socket);

  if (conn)
    {
      pool->stats_total_reused++;
      return handle_existing_slot (conn, now);
    }

  conn = find_free_slot (pool);
  if (!conn || prepare_free_slot (pool, conn) != 0)
    return NULL;

  return setup_new_connection (pool, conn, socket, now);
}


static int
is_pool_accepting_unlocked (const T pool)
{
  return atomic_load_explicit (&pool->state, memory_order_acquire)
         == POOL_STATE_RUNNING;
}


static Connection_T
add_unlocked (T pool, Socket_T socket, time_t now)
{
  Connection_T conn;


  if (!is_pool_accepting_unlocked (pool))
    return NULL;

  if (check_pool_full (pool))
    return NULL;

  conn = find_or_create_slot (pool, socket, now);

#if SOCKET_HAS_TLS
  if (conn)
    setup_tls_session_resumption (conn, socket);
#endif

  return conn;
}


Connection_T
SocketPool_add (T pool, Socket_T socket)
{
  if (!pool || !socket)
    SOCKET_RAISE_MSG (SocketPool,
                      SocketPool_Failed,
                      "Invalid NULL pool or socket in SocketPool_add");

  time_t now = safe_time ();

  POOL_LOCK (pool);
  Connection_T conn = add_unlocked (pool, socket, now);
  POOL_UNLOCK (pool);

  return conn;
}


static Connection_T
get_unlocked (T pool, Socket_T socket, time_t now)
{
  Connection_T conn = find_slot (pool, socket);

  if (conn)
    {
      update_existing_slot (conn, now);
      validate_saved_session (conn, now);
    }

  return conn;
}


static int
run_validation_callback_unlocked (T pool, Connection_T conn)
{
  SocketPool_ValidationCallback cb = pool->validation_cb;
  void *cb_data = pool->validation_cb_data;
  Socket_T socket;

  if (!cb)
    return 1;


  socket = Connection_socket (conn);


  POOL_UNLOCK (pool);

  int valid = cb (conn, cb_data);

  POOL_LOCK (pool);


  Connection_T current_conn = find_slot (pool, socket);
  if (!current_conn || current_conn != conn)
    {
      if (!valid)
        SocketLog_emitf (SOCKET_LOG_DEBUG,
                         SOCKET_LOG_COMPONENT,
                         "Validation invalid but connection already removed");
      return 1;
    }

  if (valid)
    return 1;


  pool->stats_validation_failures++;
  SocketLog_emitf (SOCKET_LOG_DEBUG,
                   SOCKET_LOG_COMPONENT,
                   "Connection validation callback returned invalid - "
                   "removing");
  remove_known_connection (pool, conn, conn->socket);
  return 0;
}


Connection_T
SocketPool_get (T pool, Socket_T socket)
{
  if (!pool || !socket)
    SOCKET_RAISE_MSG (SocketPool,
                      SocketPool_Failed,
                      "Invalid NULL pool or socket in SocketPool_get");

  time_t now = safe_time ();

  POOL_LOCK (pool);
  Connection_T conn = get_unlocked (pool, socket, now);


  if (conn)
    {
      if (!run_validation_callback_unlocked (pool, conn))
        {
          POOL_UNLOCK (pool);
          return NULL;
        }
    }

  POOL_UNLOCK (pool);
  return conn;
}


static void
release_ip_tracking (T pool, Connection_T conn)
{
  if (conn->tracked_ip && pool->ip_tracker)
    {
      SocketIPTracker_release (pool->ip_tracker, conn->tracked_ip);
      conn->tracked_ip = NULL;
    }
}


static void
release_connection_resources (T pool, Connection_T conn, Socket_T socket)
{
#if SOCKET_HAS_TLS
  cleanup_tls_and_save_session (conn, socket);
#else
  (void)socket;
#endif

  release_ip_tracking (pool, conn);
  SocketPool_connections_release_buffers (conn);
  SocketPool_connections_reset_slot (conn);
}


static void
remove_known_connection (T pool, Connection_T conn, Socket_T socket)
{
  remove_from_hash_table (pool, conn, socket);
  remove_from_active_list (pool, conn);
  release_connection_resources (pool, conn, socket);
  return_to_free_list (pool, conn);
  decrement_pool_count (pool);
  pool->stats_total_removed++;
  SocketMetrics_counter_inc (SOCKET_CTR_POOL_CONNECTIONS_DESTROYED);
}


static void
remove_unlocked (T pool, Socket_T socket)
{
  Connection_T conn = find_slot (pool, socket);

  if (!conn)
    return;

  remove_known_connection (pool, conn, socket);
}


void
SocketPool_remove (T pool, Socket_T socket)
{
  if (!pool || !socket)
    SOCKET_RAISE_MSG (SocketPool,
                      SocketPool_Failed,
                      "Invalid NULL pool or socket in SocketPool_remove");

  POOL_LOCK (pool);
  remove_unlocked (pool, socket);
  POOL_UNLOCK (pool);
}


static int
is_idle_time_exceeded (time_t last_activity, time_t idle_timeout, time_t now)
{
  if (now < last_activity)
    return 0;


  return (now - last_activity) >= idle_timeout;
}


static int
is_connection_idle (const Connection_T conn, time_t idle_timeout, time_t now)
{
  if (!conn->active || !conn->socket)
    return 0;


  if (idle_timeout == 0)
    return 1;

  return is_idle_time_exceeded (conn->last_activity, idle_timeout, now);
}


static void
process_connection_for_cleanup (T pool,
                                Connection_T conn,
                                time_t idle_timeout,
                                time_t now,
                                size_t *close_count)
{
  validate_saved_session (conn, now);

  if (is_connection_idle (conn, idle_timeout, now))
    {
      if (*close_count >= pool->cleanup_buffer_capacity)
        return;
      pool->cleanup_buffer[(*close_count)++] = conn->socket;
    }
}


static size_t
collect_idle_sockets (T pool, time_t idle_timeout, time_t now)
{
  size_t close_count = 0;

  for (Connection_T conn = pool->active_head; conn != NULL;
       conn = conn->active_next)
    {
      if (close_count >= pool->cleanup_buffer_capacity)
        {
          SocketLog_emitf (
              SOCKET_LOG_WARN,
              SOCKET_LOG_COMPONENT,
              "Cleanup buffer capacity reached (%zu), deferring remaining idle "
              "connections",
              pool->cleanup_buffer_capacity);
          break;
        }

      process_connection_for_cleanup (
          pool, conn, idle_timeout, now, &close_count);
    }

  return close_count;
}


static void
close_collected_sockets (T pool, size_t close_count)
{
  for (size_t i = 0; i < close_count; i++)
    socketpool_close_socket_safe (pool, &pool->cleanup_buffer[i], "Cleanup");
}


void
SocketPool_cleanup (T pool, time_t idle_timeout)
{
  if (!pool || !pool->cleanup_buffer || pool->cleanup_buffer_capacity == 0)
    {
      SOCKET_LOG_ERROR_MSG (
          "Invalid pool or missing cleanup_buffer in SocketPool_cleanup");
      return;
    }

  time_t now = safe_time ();

  POOL_LOCK (pool);
  size_t close_count = collect_idle_sockets (pool, idle_timeout, now);
  POOL_UNLOCK (pool);

  close_collected_sockets (pool, close_count);
}


Socket_T
Connection_socket (const Connection_T conn)
{
  assert (conn);
  return conn->socket;
}


SocketBuf_T
Connection_inbuf (const Connection_T conn)
{
  assert (conn);
  return conn->inbuf;
}


SocketBuf_T
Connection_outbuf (const Connection_T conn)
{
  assert (conn);
  return conn->outbuf;
}


void *
Connection_data (const Connection_T conn)
{
  assert (conn);
  return conn->data;
}


void
Connection_setdata (Connection_T conn, void *data)
{
  assert (conn);
  conn->data = data;
}


time_t
Connection_lastactivity (const Connection_T conn)
{
  assert (conn);
  return conn->last_activity;
}


int
Connection_isactive (const Connection_T conn)
{
  assert (conn);
  return conn->active;
}


time_t
Connection_created_at (const Connection_T conn)
{
  assert (conn);
  return conn->created_at;
}


static SocketPool_ConnHealth
check_socket_health (const Connection_T conn)
{
  if (!conn->active || !conn->socket)
    return POOL_CONN_DISCONNECTED;

  const int fd = Socket_fd (conn->socket);
  if (fd < 0)
    return POOL_CONN_DISCONNECTED;

  if (socket_check_so_error (fd) < 0)
    {
      SocketLog_emitf (SOCKET_LOG_DEBUG,
                       SOCKET_LOG_COMPONENT,
                       "Connection health check: SO_ERROR=%d (%s)",
                       errno,
                       Socket_safe_strerror (errno));
      return POOL_CONN_ERROR;
    }

  if (!Socket_isconnected (conn->socket))
    return POOL_CONN_DISCONNECTED;

  return POOL_CONN_HEALTHY;
}


static int
check_connection_staleness (T pool, Connection_T conn, time_t now)
{
  time_t idle_timeout = pool->idle_timeout_sec;
  if (idle_timeout <= 0)
    return 0;

  return is_idle_time_exceeded (conn->last_activity, idle_timeout, now);
}


SocketPool_ConnHealth
SocketPool_check_connection (T pool, Connection_T conn)
{
  if (!pool || !conn)
    SOCKET_RAISE_MSG (
        SocketPool,
        SocketPool_Failed,
        "Invalid NULL pool or conn in SocketPool_check_connection");

  SocketPool_ConnHealth res = check_socket_health (conn);
  if (res != POOL_CONN_HEALTHY)
    return res;


  POOL_LOCK (pool);
  pool->stats_health_checks++;
  time_t now = safe_time ();
  int is_stale = check_connection_staleness (pool, conn, now);
  if (is_stale)
    pool->stats_health_failures++;
  POOL_UNLOCK (pool);

  return is_stale ? POOL_CONN_STALE : POOL_CONN_HEALTHY;
}

#undef T
