/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETPOOL_PRIVATE_H_INCLUDED
#define SOCKETPOOL_PRIVATE_H_INCLUDED


#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <time.h>

#include "core/Arena.h"
#include "core/Except.h"
#include "core/SocketConfig.h"
#include "core/SocketIPTracker.h"
#include "core/SocketRateLimit.h"
#include "core/SocketUtil.h"
#include "pool/SocketPool.h"
#include "socket/Socket.h"
#include "socket/SocketBuf.h"

#if SOCKET_HAS_TLS
#include "tls/SocketTLSContext.h"
#include <openssl/ssl.h>
#endif


#ifdef SOCKET_LOG_COMPONENT
#undef SOCKET_LOG_COMPONENT
#endif
#define SOCKET_LOG_COMPONENT "SocketPool"


#define POOL_LOCK(p) \
  SOCKET_MUTEX_LOCK_OR_RAISE (&(p)->mutex, SocketPool, SocketPool_Failed)


#define POOL_UNLOCK(p) SOCKET_MUTEX_UNLOCK (&(p)->mutex)


#define SOCKET_HASH_SIZE SOCKET_HASH_TABLE_SIZE


#ifdef _WIN32
extern __declspec (thread) Except_T SocketPool_DetailedException;
#else
extern __thread Except_T SocketPool_DetailedException;
#endif


#define RAISE_POOL_ERROR(exception)                           \
  do                                                          \
    {                                                         \
      SocketPool_DetailedException = (exception);             \
      SocketPool_DetailedException.reason = socket_error_buf; \
      RAISE (SocketPool_DetailedException);                   \
    }                                                         \
  while (0)


#define RAISE_POOL_MSG(exception, fmt, ...)  \
  do                                         \
    {                                        \
      SOCKET_ERROR_MSG (fmt, ##__VA_ARGS__); \
      RAISE_POOL_ERROR (exception);          \
    }                                        \
  while (0)


#define RAISE_POOL_FMT(exception, fmt, ...)  \
  do                                         \
    {                                        \
      SOCKET_ERROR_FMT (fmt, ##__VA_ARGS__); \
      RAISE_POOL_ERROR (exception);          \
    }                                        \
  while (0)


struct Connection
{
  Socket_T socket;
  SocketBuf_T inbuf;
  SocketBuf_T outbuf;
  void *data;
  time_t last_activity;
  time_t created_at;
  int active;
  struct Connection *hash_next;
  struct Connection *free_next;
  struct Connection *active_next;
  struct Connection *active_prev;
  SocketReconnect_T reconnect;
  char *tracked_ip;
#if SOCKET_HAS_TLS
  SocketTLSContext_T tls_ctx;
  int tls_handshake_complete;
  SSL_SESSION *tls_session;
  int last_socket_fd;
#endif
};


typedef struct Connection *Connection_T;


struct AsyncConnectContext
{
  SocketPool_T pool;
  Socket_T socket;
  Request_T req;


  SocketPool_ConnectCallback cb;
  void *user_data;
  struct AsyncConnectContext *next;
};


typedef struct AsyncConnectContext *AsyncConnectContext_T;


#define T SocketPool_T
struct T
{
  struct Connection *connections;
  Connection_T *hash_table;
  Connection_T free_list;
  Connection_T active_head;
  Connection_T active_tail;
  Socket_T *cleanup_buffer;
  size_t cleanup_buffer_capacity;
  size_t maxconns;
  size_t bufsize;
  size_t count;
  Arena_T arena;
  pthread_mutex_t mutex;


  SocketDNS_T dns;
  AsyncConnectContext_T async_ctx;
  AsyncConnectContext_T async_ctx_freelist;

  size_t async_pending_count;


  SocketReconnect_Policy_T reconnect_policy;
  int reconnect_enabled;


  SocketRateLimit_T conn_limiter;
  SocketIPTracker_T ip_tracker;


  SocketSYNProtect_T syn_protect;


  _Atomic int state;
  int64_t drain_deadline_ms;
  SocketPool_DrainCallback drain_cb;
  void *drain_cb_data;


  time_t idle_timeout_sec;
  int64_t last_cleanup_ms;
  int64_t cleanup_interval_ms;


  SocketPool_ValidationCallback validation_cb;
  void *validation_cb_data;


  SocketPool_ResizeCallback resize_cb;
  void *resize_cb_data;


  SocketPool_PreResizeCallback pre_resize_cb;
  void *pre_resize_cb_data;


  SocketPool_IdleCallback idle_cb;
  void *idle_cb_data;


  struct SocketPoolHealth_T *health;


  uint64_t stats_total_added;
  uint64_t stats_total_removed;
  uint64_t stats_total_reused;
  uint64_t stats_health_checks;
  uint64_t stats_health_failures;
  uint64_t stats_validation_failures;
  uint64_t stats_idle_cleanups;
  int64_t stats_start_time_ms;
};
#undef T


extern void SocketPool_connections_initialize_slot (struct Connection *conn);


extern int SocketPool_connections_alloc_buffers (Arena_T arena,
                                                 size_t bufsize,
                                                 Connection_T conn);


extern Connection_T find_slot (SocketPool_T pool, const Socket_T socket);


extern Connection_T find_free_slot (const SocketPool_T pool);


extern int check_pool_full (const SocketPool_T pool);


extern void remove_from_free_list (SocketPool_T pool, Connection_T conn);


extern void return_to_free_list (SocketPool_T pool, Connection_T conn);


extern void add_to_active_list (SocketPool_T pool, Connection_T conn);


extern void remove_from_active_list (SocketPool_T pool, Connection_T conn);


extern int prepare_free_slot (SocketPool_T pool, Connection_T conn);


extern void update_existing_slot (Connection_T conn, time_t now);


extern void
insert_into_hash_table (SocketPool_T pool, Connection_T conn, Socket_T socket);


extern void increment_pool_count (SocketPool_T pool);


extern void
initialize_connection (Connection_T conn, Socket_T socket, time_t now);


extern Connection_T
find_or_create_slot (SocketPool_T pool, Socket_T socket, time_t now);


extern void
remove_from_hash_table (SocketPool_T pool, Connection_T conn, Socket_T socket);


extern void SocketPool_connections_reset_slot (Connection_T conn);


extern void decrement_pool_count (SocketPool_T pool);


extern void validate_saved_session (Connection_T conn, time_t now);


extern unsigned socketpool_hash (const Socket_T socket);


static inline void
socketpool_close_socket_safe (SocketPool_T pool,
                              Socket_T *socket_ptr,
                              const char *context)
{
  TRY
  {
    SocketPool_remove (pool, *socket_ptr);
    Socket_free (socket_ptr);
  }
  EXCEPT (SocketPool_Failed)
  {
    SocketLog_emitf (SOCKET_LOG_DEBUG,
                     SOCKET_LOG_COMPONENT,
                     "%s: socket close/remove failed (may be stale)",
                     context ? context : "Cleanup");
  }
  EXCEPT (Socket_Failed)
  {
    SocketLog_emitf (SOCKET_LOG_DEBUG,
                     SOCKET_LOG_COMPONENT,
                     "%s: socket close/remove failed (may be stale)",
                     context ? context : "Cleanup");
  }
  END_TRY;
}


extern time_t safe_time (void);


static inline size_t
socketpool_enforce_range (size_t val, size_t minv, size_t maxv)
{
  return val < minv ? minv : (val > maxv ? maxv : val);
}


static inline size_t
socketpool_enforce_max_connections (size_t maxconns)
{
  return socketpool_enforce_range (maxconns, 1, SOCKET_MAX_CONNECTIONS);
}


static inline size_t
socketpool_enforce_buffer_size (size_t bufsize)
{
  return socketpool_enforce_range (
      bufsize, SOCKET_MIN_BUFFER_SIZE, SOCKET_MAX_BUFFER_SIZE);
}


static inline int64_t
pool_safe_add_ms (int64_t base, int64_t delta)
{
  if (delta > 0 && base > INT64_MAX - delta)
    return INT64_MAX;
  return base + delta;
}


static inline int
pool_is_running (const SocketPool_T pool)
{
  return atomic_load_explicit (&pool->state, memory_order_acquire)
         == POOL_STATE_RUNNING;
}


static inline int
pool_is_valid_ip (const char *ip)
{
  return ip != NULL && ip[0] != '\0';
}

#endif
