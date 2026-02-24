/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "core/SocketConfig.h"
#include "core/SocketSecurity.h"
#include "dns/SocketDNS.h"
#include "pool/SocketPool-private.h"
#include "socket/SocketCommon.h"


#define T SocketPool_T


static int consume_rate_and_track_ip (T pool, const char *client_ip);


static void
handle_syn_consume_failure (SocketSYNProtect_T protect,
                            const char *client_ip,
                            Socket_T *client)
{
  SocketSYNProtect_report_failure (protect, client_ip, ECONNREFUSED);
  Socket_free (client);
}


static int
try_consume_and_report (T pool,
                        SocketSYNProtect_T protect,
                        const char *client_ip,
                        int report_success)
{
  if (!consume_rate_and_track_ip (pool, client_ip))
    {
      SocketSYNProtect_report_failure (protect, client_ip, ECONNREFUSED);
      return 0;
    }

  if (report_success)
    SocketSYNProtect_report_success (protect, client_ip);

  return 1;
}


static size_t
collect_excess_connections (T pool,
                            size_t new_maxconns,
                            Socket_T *excess_sockets)
{
  size_t excess_count = 0;
  size_t target;

  if (pool->count <= new_maxconns)
    return 0;

  target = pool->count - new_maxconns;

  for (size_t i = 0; i < pool->maxconns && excess_count < target; i++)
    {
      struct Connection *conn = &pool->connections[i];
      if (conn->active && conn->socket)
        excess_sockets[excess_count++] = conn->socket;
    }

  return excess_count;
}


static int
ensure_cleanup_buffer_capacity (T pool, size_t required_capacity)
{
  Socket_T *new_buffer;
  size_t alloc_bytes;
  size_t old_capacity = pool->cleanup_buffer_capacity;

  if (required_capacity <= old_capacity)
    return 0;

  if (!SocketSecurity_check_multiply (
          required_capacity, sizeof (Socket_T), &alloc_bytes))
    {
      SOCKET_ERROR_MSG ("Overflow in cleanup buffer size calculation");
      return -1;
    }

  new_buffer = realloc (pool->cleanup_buffer, alloc_bytes);
  if (!new_buffer)
    {
      SOCKET_ERROR_MSG (SOCKET_ENOMEM ": Cannot grow cleanup buffer");
      return -1;
    }

  memset (new_buffer + old_capacity,
          0,
          sizeof (Socket_T) * (required_capacity - old_capacity));

  pool->cleanup_buffer = new_buffer;
  pool->cleanup_buffer_capacity = required_capacity;
  return 0;
}


static int
realloc_connections_array (T pool, size_t new_maxconns)
{
  struct Connection *new_connections;
  size_t alloc_size;


  if (new_maxconns > SIZE_MAX / sizeof (struct Connection))
    {
      SOCKET_ERROR_MSG ("Overflow in connections array size calculation");
      return -1;
    }

  alloc_size = new_maxconns * sizeof (struct Connection);
  new_connections = realloc (pool->connections, alloc_size);
  if (!new_connections)
    {
      SOCKET_ERROR_MSG (SOCKET_ENOMEM ": Cannot reallocate connections array");
      return -1;
    }

  pool->connections = new_connections;
  return 0;
}


static void
rehash_active_connections (T pool, size_t valid_count)
{
  memset (pool->hash_table, 0, sizeof (pool->hash_table[0]) * SOCKET_HASH_SIZE);

  for (size_t i = 0; i < valid_count; i++)
    {
      Connection_T conn = &pool->connections[i];
      if (conn->active && conn->socket)
        insert_into_hash_table (pool, conn, conn->socket);
    }
}


static void
rebuild_active_list (T pool, size_t valid_count)
{
  pool->active_head = NULL;
  pool->active_tail = NULL;

  for (size_t i = 0; i < valid_count; i++)
    {
      Connection_T conn = &pool->connections[i];
      if (conn->active)
        {
          conn->active_prev = NULL;
          conn->active_next = NULL;
          add_to_active_list (pool, conn);
        }
    }
}


static void
relink_free_slots (T pool, size_t maxconns)
{
  pool->free_list = NULL;

  for (size_t i = 0; i < maxconns; i++)
    {
      Connection_T conn = &pool->connections[i];
      if (!conn->active)
        {
          SocketPool_connections_initialize_slot (conn);
          conn->free_next = pool->free_list;
          pool->free_list = conn;
        }
    }
}


static void
initialize_new_slots (T pool, size_t old_maxconns, size_t new_maxconns)
{
  for (size_t i = old_maxconns; i < new_maxconns; i++)
    {
      struct Connection *conn = &pool->connections[i];
      SocketPool_connections_initialize_slot (conn);

      if (SocketPool_connections_alloc_buffers (
              pool->arena, pool->bufsize, conn)
          == 0)
        {
          conn->free_next = pool->free_list;
          pool->free_list = conn;
        }
    }
}


static void
close_excess_sockets (T pool, Socket_T *excess_sockets, size_t excess_count)
{
  volatile size_t i;
  for (i = 0; i < excess_count; i++)
    {
      if (excess_sockets[i])
        socketpool_close_socket_safe (pool, &excess_sockets[i], "Resize");
    }
}


static void
handle_shrink_excess (T pool, size_t new_maxconns)
{
  size_t excess_count;
  Socket_T *excess_sockets;
  size_t collected;

  excess_count = pool->count > new_maxconns ? (pool->count - new_maxconns) : 0;

  if (excess_count == 0)
    return;

  excess_sockets = calloc (excess_count, sizeof (Socket_T));
  if (!excess_sockets)
    {
      POOL_UNLOCK (pool);
      RAISE_POOL_MSG (SocketPool_Failed,
                      SOCKET_ENOMEM ": Cannot allocate excess buffer");
    }

  collected = collect_excess_connections (pool, new_maxconns, excess_sockets);


  if (collected != excess_count)
    {
      SocketLog_emitf (SOCKET_LOG_DEBUG,
                       SOCKET_LOG_COMPONENT,
                       "Shrink: expected %zu excess, found %zu (count=%zu)",
                       excess_count,
                       collected,
                       pool->count);
    }

  POOL_UNLOCK (pool);
  close_excess_sockets (pool, excess_sockets, collected);
  free (excess_sockets);
  POOL_LOCK (pool);
}

static void
invoke_pre_resize_cb (T pool,
                      SocketPool_PreResizeCallback pre_cb,
                      void *pre_cb_data,
                      size_t old_maxconns,
                      size_t new_maxconns)
{
  if (pre_cb == NULL)
    return;

  SocketLog_emitf (SOCKET_LOG_DEBUG,
                   SOCKET_LOG_COMPONENT,
                   "Pool pre-resize notification: %zu -> %zu connections",
                   old_maxconns,
                   new_maxconns);
  pre_cb (pool, old_maxconns, new_maxconns, pre_cb_data);
}

static void
invoke_post_resize_cb (T pool,
                       SocketPool_ResizeCallback cb,
                       void *cb_data,
                       size_t old_maxconns,
                       size_t new_maxconns)
{
  if (cb == NULL)
    return;

  SocketLog_emitf (SOCKET_LOG_DEBUG,
                   SOCKET_LOG_COMPONENT,
                   "Pool resized from %zu to %zu connections",
                   old_maxconns,
                   new_maxconns);
  cb (pool, old_maxconns, new_maxconns, cb_data);
}

static int
perform_resize_operations (T pool, size_t old_maxconns, size_t new_maxconns)
{
  size_t valid_count;

  if (new_maxconns < old_maxconns)
    handle_shrink_excess (pool, new_maxconns);

  if (ensure_cleanup_buffer_capacity (pool, new_maxconns) != 0)
    return -1;

  if (realloc_connections_array (pool, new_maxconns) != 0)
    return -1;

  valid_count = old_maxconns < new_maxconns ? old_maxconns : new_maxconns;
  rehash_active_connections (pool, valid_count);
  rebuild_active_list (pool, valid_count);

  if (new_maxconns > old_maxconns)
    initialize_new_slots (pool, old_maxconns, new_maxconns);
  else
    relink_free_slots (pool, new_maxconns);

  pool->maxconns = new_maxconns;
  return 0;
}


void
SocketPool_resize (T pool, size_t new_maxconns)
{
  size_t old_maxconns;
  SocketPool_ResizeCallback cb = NULL;
  void *cb_data = NULL;
  SocketPool_PreResizeCallback pre_cb = NULL;
  void *pre_cb_data = NULL;

  assert (pool);

  new_maxconns = socketpool_enforce_max_connections (new_maxconns);

  POOL_LOCK (pool);

  old_maxconns = pool->maxconns;

  if (new_maxconns == old_maxconns)
    {
      POOL_UNLOCK (pool);
      return;
    }

  pre_cb = pool->pre_resize_cb;
  pre_cb_data = pool->pre_resize_cb_data;

  invoke_pre_resize_cb (pool, pre_cb, pre_cb_data, old_maxconns, new_maxconns);

  if (perform_resize_operations (pool, old_maxconns, new_maxconns) != 0)
    {
      POOL_UNLOCK (pool);
      RAISE_POOL_ERROR (SocketPool_Failed);
    }

  cb = pool->resize_cb;
  cb_data = pool->resize_cb_data;

  POOL_UNLOCK (pool);

  invoke_post_resize_cb (pool, cb, cb_data, old_maxconns, new_maxconns);
}


void
SocketPool_prewarm (T pool, int percentage)
{
  size_t prewarm_count;
  size_t allocated = 0;
  size_t tmp;

  assert (pool);
  assert (percentage >= 0 && percentage <= 100);

  POOL_LOCK (pool);

  if (!SocketSecurity_check_multiply (pool->maxconns, (size_t)percentage, &tmp)
      || tmp / SOCKET_PERCENTAGE_DIVISOR > pool->maxconns - pool->count)
    {
      prewarm_count = 0;
      SOCKET_LOG_WARN_MSG (
          "Prewarm calculation overflow or exceeds available slots; skipping");
    }
  else
    {
      prewarm_count = tmp / SOCKET_PERCENTAGE_DIVISOR;
    }


  for (size_t i = 0; i < pool->maxconns && allocated < prewarm_count; i++)
    {
      struct Connection *c = &pool->connections[i];

      if (!c->active && !c->inbuf && !c->outbuf)
        {
          if (SocketPool_connections_alloc_buffers (
                  pool->arena, pool->bufsize, c)
              == 0)
            allocated++;
        }
    }

  POOL_UNLOCK (pool);
}


void
SocketPool_set_bufsize (T pool, size_t new_bufsize)
{
  assert (pool);

  new_bufsize = socketpool_enforce_buffer_size (new_bufsize);

  POOL_LOCK (pool);
  pool->bufsize = new_bufsize;
  POOL_UNLOCK (pool);
}


size_t
SocketPool_count (T pool)
{
  size_t count;

  assert (pool);

  POOL_LOCK (pool);
  count = pool->count;
  POOL_UNLOCK (pool);

  return count;
}


void
SocketPool_foreach (T pool, void (*func) (Connection_T, void *), void *arg)
{
  Connection_T conn;
  Connection_T next;
  size_t batch_count;

  assert (pool);
  assert (func);

  POOL_LOCK (pool);

  conn = pool->active_head;
  batch_count = 0;

  while (conn)
    {
      next = conn->active_next;

      func (conn, arg);
      batch_count++;


      if (batch_count >= SOCKET_POOL_FOREACH_BATCH_SIZE && next)
        {
          POOL_UNLOCK (pool);
          POOL_LOCK (pool);
          batch_count = 0;
        }

      conn = next;
    }

  POOL_UNLOCK (pool);
}


Connection_T
SocketPool_find (T pool, SocketPool_Predicate predicate, void *userdata)
{
  Connection_T result = NULL;
  Connection_T conn;

  assert (pool);
  assert (predicate);

  POOL_LOCK (pool);

  for (conn = pool->active_head; conn; conn = conn->active_next)
    {
      if (predicate (conn, userdata))
        {
          result = conn;
          break;
        }
    }

  POOL_UNLOCK (pool);
  return result;
}


size_t
SocketPool_filter (T pool,
                   SocketPool_Predicate predicate,
                   void *userdata,
                   Connection_T *results,
                   size_t max_results)
{
  size_t found = 0;
  Connection_T conn;

  assert (pool);
  assert (predicate);
  assert (results || max_results == 0);

  if (max_results == 0)
    return 0;

  POOL_LOCK (pool);

  for (conn = pool->active_head; conn && found < max_results;
       conn = conn->active_next)
    {
      if (predicate (conn, userdata))
        results[found++] = conn;
    }

  POOL_UNLOCK (pool);
  return found;
}


static int
accept_connection_direct (int server_fd)
{
  int newfd;
  int flags;

#if SOCKET_HAS_ACCEPT4 && defined(SOCK_NONBLOCK)
  newfd = accept4 (server_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
#elif SOCKET_HAS_ACCEPT4
  newfd = accept4 (server_fd, NULL, NULL, SOCK_CLOEXEC);
#else
  newfd = accept (server_fd, NULL, NULL);
#endif

  if (newfd < 0)
    return -1;

#if !SOCKET_HAS_ACCEPT4 || !defined(SOCK_NONBLOCK)
  if (SocketCommon_setcloexec (newfd, 1) < 0)
    {
      SAFE_CLOSE (newfd);
      return -1;
    }

  flags = fcntl (newfd, F_GETFL, 0);
  if (flags >= 0)
    fcntl (newfd, F_SETFL, flags | O_NONBLOCK);
#else
  (void)flags;
#endif

  return newfd;
}


static Socket_T
wrap_fd_as_socket (int newfd)
{
  volatile Socket_T sock = NULL;

  TRY
  {
    sock = Socket_new_from_fd (newfd);
  }
  EXCEPT (Socket_Failed)
  {
    SAFE_CLOSE (newfd);
    return NULL;
  }
  END_TRY;

  return sock;
}


static int
try_add_socket_to_pool (T pool, Socket_T *sock)
{
  const Connection_T conn = SocketPool_add (pool, *sock);
  if (!conn)
    {
      Socket_free (sock);
      return 0;
    }
  return 1;
}


static int
accept_one_connection (T pool, int server_fd, Socket_T *accepted, int count)
{
  int newfd;
  Socket_T sock;

  newfd = accept_connection_direct (server_fd);
  if (newfd < 0)
    {
      if (errno != EAGAIN && errno != EWOULDBLOCK)
        SOCKET_ERROR_MSG ("accept() failed (accepted %d so far)", count);
      return 0;
    }

  sock = wrap_fd_as_socket (newfd);
  if (!sock)
    return -1;

  if (!try_add_socket_to_pool (pool, &sock))
    return -1;

  *accepted = sock;
  return 1;
}


int
SocketPool_accept_batch (T pool,
                         Socket_T server,
                         int max_accepts,
                         size_t accepted_capacity,
                         Socket_T *accepted)
{
  int count = 0;
  int limit;
  int server_fd;
  int result;

  if (!pool || !server || !accepted)
    return 0;

  if (max_accepts <= 0 || max_accepts > SOCKET_POOL_MAX_BATCH_ACCEPTS)
    {
      SOCKET_ERROR_MSG ("Invalid max_accepts %d (must be 1-%d)",
                        max_accepts,
                        SOCKET_POOL_MAX_BATCH_ACCEPTS);
      return 0;
    }

  if ((size_t)max_accepts > accepted_capacity)
    {
      SOCKET_ERROR_MSG ("accepted_capacity %zu too small for max_accepts %d",
                        accepted_capacity,
                        max_accepts);
      return 0;
    }


  POOL_LOCK (pool);
  size_t pool_count = pool->count;
  size_t pool_maxconns = pool->maxconns;
  POOL_UNLOCK (pool);

  if (pool_count >= pool_maxconns)
    return 0;

  size_t available = pool_maxconns - pool_count;


  limit = (available > (size_t)max_accepts) ? max_accepts : (int)available;

  server_fd = Socket_fd (server);

  for (int i = 0; i < limit; i++)
    {
      result = accept_one_connection (pool, server_fd, &accepted[count], count);
      if (result <= 0)
        break;
      count++;
    }

  return count;
}


static void
validate_prepare_params (T pool,
                         SocketDNS_T dns,
                         const char *host,
                         int port,
                         Socket_T *out_socket,
                         Request_T *out_req)
{
  if (!pool || !dns || !host || !SOCKET_VALID_PORT (port) || !out_socket
      || !out_req)
    RAISE_POOL_MSG (SocketPool_Failed,
                    "Invalid parameters for prepare_connection");
}


static Socket_T
create_pool_socket (void)
{
  Socket_T socket = Socket_new (AF_INET, SOCK_STREAM, 0);
  if (!socket)
    RAISE_POOL_MSG (SocketPool_Failed, "Failed to create socket for pool");

  Socket_setnonblocking (socket);
  Socket_setreuseaddr (socket);

  return socket;
}


static void
apply_pool_timeouts (Socket_T socket)
{
  SocketTimeouts_T timeouts;
  Socket_timeouts_getdefaults (&timeouts);
  Socket_timeouts_set (socket, &timeouts);
}


static Request_T
start_async_connect (SocketDNS_T dns,
                     Socket_T socket,
                     const char *host,
                     int port)
{
  Request_T req = Socket_connect_async (dns, socket, host, port);
  if (!req)
    RAISE_POOL_MSG (SocketPool_Failed, "Failed to start async connect");
  return req;
}


int
SocketPool_prepare_connection (T pool,
                               SocketDNS_T dns,
                               const char *host,
                               int port,
                               Socket_T *out_socket,
                               Request_T *out_req)
{
  Socket_T socket = NULL;

  validate_prepare_params (pool, dns, host, port, out_socket, out_req);

  TRY
  {
    socket = create_pool_socket ();
    apply_pool_timeouts (socket);
    *out_req = start_async_connect (dns, socket, host, port);
    *out_socket = socket;
  }
  EXCEPT (Socket_Failed)
  {
    if (socket)
      Socket_free (&socket);
    RERAISE;
  }
  END_TRY;

  return 0;
}


static AsyncConnectContext_T
alloc_async_context (T pool)
{
  AsyncConnectContext_T ctx;


  if (pool->async_ctx_freelist)
    {
      ctx = pool->async_ctx_freelist;
      pool->async_ctx_freelist = ctx->next;
      return ctx;
    }

  return ALLOC (pool->arena, sizeof (struct AsyncConnectContext));
}


static int
check_async_limit (const SocketPool_T pool)
{
  return pool->async_pending_count < SOCKET_POOL_MAX_ASYNC_PENDING;
}


static int
add_async_context (T pool, AsyncConnectContext_T ctx)
{
  if (!check_async_limit (pool))
    return 0;

  ctx->next = pool->async_ctx;
  pool->async_ctx = ctx;
  pool->async_pending_count++;
  return 1;
}


static void
return_to_async_freelist (T pool, AsyncConnectContext_T ctx)
{
  ctx->socket = NULL;
  ctx->cb = NULL;
  ctx->user_data = NULL;
  ctx->req = NULL;
  ctx->pool = NULL;


  ctx->next = pool->async_ctx_freelist;
  pool->async_ctx_freelist = ctx;
}


static void
remove_async_context (T pool, AsyncConnectContext_T ctx)
{
  AsyncConnectContext_T *pp = &pool->async_ctx;
  while (*pp)
    {
      if (*pp == ctx)
        {
          *pp = ctx->next;
          pool->async_pending_count--;
          return_to_async_freelist (pool, ctx);
          return;
        }
      pp = &(*pp)->next;
    }
}


static SocketDNS_T
get_or_create_dns (T pool)
{
  if (!pool->dns)
    {
      TRY
      {
        pool->dns = SocketDNS_new ();
      }
      EXCEPT (SocketDNS_Failed)
      {
        RAISE_POOL_MSG (SocketPool_Failed,
                        "Failed to create DNS resolver for pool");
      }
      END_TRY;
    }
  return pool->dns;
}


static void
async_connect_dns_callback (Request_T req,
                            struct addrinfo *result,
                            int error,
                            void *data)
{
  AsyncConnectContext_T ctx = data;
  T pool = ctx->pool;
  volatile Connection_T conn = NULL;
  volatile int callback_error = error;


  (void)error;

  (void)req;

  if (error != 0 || result == NULL)
    {
      if (ctx->socket)
        Socket_free (&ctx->socket);
      callback_error = error ? error : EAI_FAIL;
      goto invoke_callback;
    }


  TRY
  {
    Socket_connect_with_addrinfo (ctx->socket, result);
    conn = SocketPool_add (pool, ctx->socket);
    if (!conn)
      {
        callback_error = ENOSPC;
        Socket_free (&ctx->socket);
      }
  }
  EXCEPT (Socket_Failed)
  {
    callback_error = Socket_geterrno () ? Socket_geterrno () : ECONNREFUSED;
    Socket_free (&ctx->socket);
  }
  END_TRY;

  SocketCommon_free_addrinfo (result);

invoke_callback:;

  SocketPool_ConnectCallback user_cb = ctx->cb;
  void *user_data = ctx->user_data;


  POOL_LOCK (pool);
  remove_async_context (pool, ctx);
  POOL_UNLOCK (pool);


  if (user_cb)
    user_cb (conn, callback_error, user_data);
}


static void
validate_connect_async_params (T pool,
                               const char *host,
                               int port,
                               SocketPool_ConnectCallback callback)
{
  if (!pool || !host || !SOCKET_VALID_PORT (port))
    RAISE_POOL_MSG (SocketPool_Failed, "Invalid parameters for connect_async");
  (void)callback;
}


static AsyncConnectContext_T
setup_async_connection_context (T pool,
                                Socket_T socket,
                                SocketPool_ConnectCallback callback,
                                void *data)
{
  AsyncConnectContext_T ctx;

  ctx = alloc_async_context (pool);
  if (!ctx)
    RAISE_POOL_MSG (SocketPool_Failed,
                    SOCKET_ENOMEM ": Cannot allocate async context");


  ctx->pool = pool;
  ctx->socket = socket;
  ctx->cb = callback;
  ctx->user_data = data;
  ctx->next = NULL;


  if (!add_async_context (pool, ctx))
    RAISE_POOL_MSG (SocketPool_Failed,
                    "Async connect limit reached (%d pending)",
                    SOCKET_POOL_MAX_ASYNC_PENDING);

  return ctx;
}


static void
cleanup_failed_async_context (T pool,
                              AsyncConnectContext_T ctx,
                              Socket_T *socket)
{
  if (ctx && ctx->socket)
    {
      remove_async_context (pool, ctx);
      ctx->socket = NULL;
    }
  if (socket && *socket)
    Socket_free (socket);
}


static Request_T
initiate_dns_resolution (SocketDNS_T dns,
                         const char *host,
                         int port,
                         AsyncConnectContext_T ctx)
{
  Request_T req;

  req = SocketDNS_resolve (dns, host, port, async_connect_dns_callback, ctx);
  if (!req)
    RAISE_POOL_MSG (SocketPool_Failed, "Failed to start DNS resolution");

  return req;
}


Request_T
SocketPool_connect_async (T pool,
                          const char *host,
                          int port,
                          SocketPool_ConnectCallback callback,
                          void *data)
{
  SocketDNS_T dns;
  volatile Socket_T socket = NULL;
  volatile AsyncConnectContext_T ctx = NULL;
  volatile Request_T req = NULL;

  validate_connect_async_params (pool, host, port, callback);

  POOL_LOCK (pool);

  TRY
  {
    dns = get_or_create_dns (pool);
    socket = create_pool_socket ();
    apply_pool_timeouts (socket);
    ctx = setup_async_connection_context (pool, socket, callback, data);
  }
  ELSE
  {
    cleanup_failed_async_context (
        pool, (AsyncConnectContext_T)ctx, (Socket_T *)&socket);
    POOL_UNLOCK (pool);
    RERAISE;
  }
  END_TRY;


  POOL_UNLOCK (pool);

  TRY
  {
    req = initiate_dns_resolution (dns, host, port, (AsyncConnectContext_T)ctx);
  }
  EXCEPT (SocketPool_Failed)
  {
    POOL_LOCK (pool);
    remove_async_context (pool, (AsyncConnectContext_T)ctx);
    POOL_UNLOCK (pool);
    Socket_free ((Socket_T *)&socket);
    RERAISE;
  }
  END_TRY;


  ((AsyncConnectContext_T)ctx)->req = req;
  return req;
}


void
SocketPool_set_syn_protection (T pool, SocketSYNProtect_T protect)
{
  assert (pool);

  POOL_LOCK (pool);
  pool->syn_protect = protect;
  POOL_UNLOCK (pool);
}


SocketSYNProtect_T
SocketPool_get_syn_protection (T pool)
{
  SocketSYNProtect_T protect;

  assert (pool);

  POOL_LOCK (pool);
  protect = pool->syn_protect;
  POOL_UNLOCK (pool);

  return protect;
}


static void
apply_syn_throttle (SocketSYN_Action action, SocketSYNProtect_T protect)
{
  int64_t target;

  if (action != SYN_ACTION_THROTTLE || protect == NULL)
    return;


  target = Socket_get_monotonic_ms () + SOCKET_SYN_DEFAULT_THROTTLE_DELAY_MS;
  while (Socket_get_monotonic_ms () < target)
    sched_yield ();
}


static void
apply_syn_challenge (Socket_T socket,
                     SocketSYN_Action action,
                     SocketSYNProtect_T protect)
{
  if (action != SYN_ACTION_CHALLENGE || protect == NULL || socket == NULL)
    return;


  TRY
  {
    Socket_setdeferaccept (socket, SOCKET_SYN_DEFAULT_DEFER_SEC);
  }
  ELSE
  {
    SocketLog_emitf (SOCKET_LOG_DEBUG,
                     SOCKET_LOG_COMPONENT,
                     "SYN challenge: TCP_DEFER_ACCEPT failed (continuing)");
  }
  END_TRY;
}


static int
check_pre_accept_limits (T pool, SocketSYNProtect_T *protect_out)
{
  int accepting;
  int rate_ok;

  POOL_LOCK (pool);


  if (protect_out)
    *protect_out = pool->syn_protect;


  accepting = (atomic_load_explicit (&pool->state, memory_order_acquire)
               == POOL_STATE_RUNNING);
  if (!accepting)
    {
      POOL_UNLOCK (pool);
      return 0;
    }


  rate_ok = (!pool->conn_limiter
             || SocketRateLimit_available (pool->conn_limiter) > 0);

  POOL_UNLOCK (pool);

  return rate_ok;
}


static int
consume_rate_and_track_ip (T pool, const char *client_ip)
{
  int rate_ok;
  int ip_ok;

  POOL_LOCK (pool);


  rate_ok = (!pool->conn_limiter
             || SocketRateLimit_try_acquire (pool->conn_limiter, 1));

  if (!rate_ok)
    {
      POOL_UNLOCK (pool);
      return 0;
    }


  if (pool->ip_tracker && client_ip && client_ip[0] != '\0')
    {
      ip_ok = SocketIPTracker_track (pool->ip_tracker, client_ip);
      if (!ip_ok)
        {
          POOL_UNLOCK (pool);
          return 0;
        }
    }

  POOL_UNLOCK (pool);
  return 1;
}


static Socket_T
handle_syn_action (T pool,
                   SocketSYNProtect_T protect,
                   Socket_T *client,
                   SocketSYN_Action action,
                   const char *client_ip)
{
  switch (action)
    {
    case SYN_ACTION_ALLOW:
      if (!try_consume_and_report (pool, protect, client_ip, 1))
        {
          handle_syn_consume_failure (protect, client_ip, client);
          return NULL;
        }
      break;

    case SYN_ACTION_THROTTLE:

      apply_syn_throttle (action, protect);
      if (!try_consume_and_report (pool, protect, client_ip, 1))
        {
          handle_syn_consume_failure (protect, client_ip, client);
          return NULL;
        }
      break;

    case SYN_ACTION_CHALLENGE:

      apply_syn_challenge (*client, action, protect);
      if (!try_consume_and_report (pool, protect, client_ip, 0))
        {
          handle_syn_consume_failure (protect, client_ip, client);
          return NULL;
        }


      break;

    case SYN_ACTION_BLOCK:

      handle_syn_consume_failure (protect, client_ip, client);
      return NULL;
    }

  return *client;
}


Socket_T
SocketPool_accept_protected (T pool,
                             Socket_T server,
                             SocketSYN_Action *action_out)
{
  Socket_T client = NULL;
  SocketSYNProtect_T protect = NULL;
  SocketSYN_Action action = SYN_ACTION_ALLOW;
  const char *client_ip = NULL;

  assert (pool);
  assert (server);


  if (!check_pre_accept_limits (pool, &protect))
    {
      if (action_out)
        *action_out = SYN_ACTION_THROTTLE;
      return NULL;
    }


  if (protect == NULL)
    {
      if (action_out)
        *action_out = SYN_ACTION_ALLOW;
      return SocketPool_accept_limited (pool, server);
    }


  client = Socket_accept (server);

  if (client == NULL)
    {
      if (action_out)
        *action_out = SYN_ACTION_ALLOW;
      return NULL;
    }


  client_ip = Socket_getpeeraddr (client);


  action = SocketSYNProtect_check (protect, client_ip, NULL);

  if (action_out)
    *action_out = action;


  return handle_syn_action (pool, protect, &client, action, client_ip);
}

#undef T
