/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETPOOL_INCLUDED
#define SOCKETPOOL_INCLUDED

#include "core/Arena.h"
#include "core/Except.h"
#include "core/SocketSYNProtect.h"
#include "dns/SocketDNS.h"
#include "socket/Socket.h"
#include "socket/SocketBuf.h"
#include "socket/SocketReconnect.h"
#include <stddef.h>
#include <time.h>


#define T SocketPool_T
typedef struct T *T;


typedef struct Connection *Connection_T;


typedef int (*SocketPool_ValidationCallback) (Connection_T conn, void *data);


typedef void (*SocketPool_ResizeCallback) (T pool,
                                           size_t old_size,
                                           size_t new_size,
                                           void *data);


typedef void (*SocketPool_PreResizeCallback) (T pool,
                                              size_t old_size,
                                              size_t new_size,
                                              void *data);


typedef void (*SocketPool_IdleCallback) (Connection_T conn, void *data);


typedef int (*SocketPool_Predicate) (Connection_T conn, void *data);


typedef void (*SocketPool_ConnectCallback) (Connection_T conn,
                                            int error,
                                            void *data);


extern const Except_T SocketPool_Failed;


extern T SocketPool_new (Arena_T arena, size_t maxconns, size_t bufsize);


extern int SocketPool_prepare_connection (T pool,
                                          SocketDNS_T dns,
                                          const char *host,
                                          int port,
                                          Socket_T *out_socket,
                                          Request_T *out_req);


extern void SocketPool_free (T *pool);


extern Request_T SocketPool_connect_async (T pool,
                                           const char *host,
                                           int port,
                                           SocketPool_ConnectCallback callback,
                                           void *data);


extern Connection_T SocketPool_get (T pool, Socket_T socket);


extern Connection_T SocketPool_add (T pool, Socket_T socket);


extern int SocketPool_accept_batch (T pool,
                                    Socket_T server,
                                    int max_accepts,
                                    size_t accepted_capacity,
                                    Socket_T *accepted);


extern void SocketPool_remove (T pool, Socket_T socket);


extern void SocketPool_cleanup (T pool, time_t idle_timeout);


extern size_t SocketPool_count (T pool);


extern void SocketPool_resize (T pool, size_t new_maxconns);


extern void SocketPool_set_pre_resize_callback (T pool,
                                                SocketPool_PreResizeCallback cb,
                                                void *data);


extern void SocketPool_prewarm (T pool, int percentage);


extern void SocketPool_set_bufsize (T pool, size_t new_bufsize);


extern void
SocketPool_foreach (T pool, void (*func) (Connection_T, void *), void *arg);


extern Connection_T
SocketPool_find (T pool, SocketPool_Predicate predicate, void *userdata);


extern size_t SocketPool_filter (T pool,
                                 SocketPool_Predicate predicate,
                                 void *userdata,
                                 Connection_T *results,
                                 size_t max_results);


extern Socket_T Connection_socket (const Connection_T conn);


extern SocketBuf_T Connection_inbuf (const Connection_T conn);


extern SocketBuf_T Connection_outbuf (const Connection_T conn);


extern void *Connection_data (const Connection_T conn);


extern void Connection_setdata (Connection_T conn, void *data);


extern time_t Connection_lastactivity (const Connection_T conn);


extern int Connection_isactive (const Connection_T conn);


extern void
SocketPool_set_reconnect_policy (T pool,
                                 const SocketReconnect_Policy_T *policy);


extern void SocketPool_enable_reconnect (T pool,
                                         Connection_T conn,
                                         const char *host,
                                         int port);


extern void SocketPool_disable_reconnect (T pool, Connection_T conn);


extern void SocketPool_process_reconnects (T pool);


extern int SocketPool_reconnect_timeout_ms (T pool);


extern SocketReconnect_T Connection_reconnect (const Connection_T conn);


extern int Connection_has_reconnect (const Connection_T conn);


extern void SocketPool_setconnrate (T pool, int conns_per_sec, int burst);


extern int SocketPool_getconnrate (T pool);


extern void SocketPool_setmaxperip (T pool, int max_conns);


extern int SocketPool_getmaxperip (T pool);


extern int SocketPool_accept_allowed (T pool, const char *client_ip);


extern Socket_T SocketPool_accept_limited (T pool, Socket_T server);


extern int SocketPool_track_ip (T pool, const char *ip);


extern void SocketPool_release_ip (T pool, const char *ip);


extern int SocketPool_ip_count (T pool, const char *ip);


extern void SocketPool_set_syn_protection (T pool, SocketSYNProtect_T protect);


extern SocketSYNProtect_T SocketPool_get_syn_protection (T pool);


extern Socket_T SocketPool_accept_protected (T pool,
                                             Socket_T server,
                                             SocketSYN_Action *action_out);


typedef enum
{
  POOL_STATE_RUNNING = 0,
  POOL_STATE_DRAINING,
  POOL_STATE_STOPPED
} SocketPool_State;


typedef enum
{
  POOL_HEALTH_HEALTHY = 0,
  POOL_HEALTH_DRAINING,
  POOL_HEALTH_STOPPED
} SocketPool_Health;


typedef void (*SocketPool_DrainCallback) (T pool, int timed_out, void *data);


extern SocketPool_State SocketPool_state (T pool);


extern SocketPool_Health SocketPool_health (T pool);


extern int SocketPool_is_draining (T pool);


extern int SocketPool_is_stopped (T pool);


extern void SocketPool_drain (T pool, int timeout_ms);


extern int SocketPool_drain_poll (T pool);


extern int64_t SocketPool_drain_remaining_ms (T pool);


extern void SocketPool_drain_force (T pool);


extern int SocketPool_drain_wait (T pool, int timeout_ms);


extern void
SocketPool_set_drain_callback (T pool, SocketPool_DrainCallback cb, void *data);


extern void SocketPool_set_idle_timeout (T pool, time_t timeout_sec);


extern time_t SocketPool_get_idle_timeout (T pool);


extern int64_t SocketPool_idle_cleanup_due_ms (T pool);


extern size_t SocketPool_run_idle_cleanup (T pool);


typedef enum
{
  POOL_CONN_HEALTHY = 0,
  POOL_CONN_DISCONNECTED,
  POOL_CONN_ERROR,
  POOL_CONN_STALE
} SocketPool_ConnHealth;


extern SocketPool_ConnHealth
SocketPool_check_connection (T pool, Connection_T conn);


extern void
SocketPool_set_validation_callback (T pool,
                                    SocketPool_ValidationCallback cb,
                                    void *data);


extern void SocketPool_set_resize_callback (T pool,
                                            SocketPool_ResizeCallback cb,
                                            void *data);


typedef struct SocketPool_Stats
{
  uint64_t total_added;
  uint64_t total_removed;
  uint64_t total_reused;
  uint64_t total_health_checks;
  uint64_t total_health_failures;
  uint64_t total_validation_failures;
  uint64_t total_idle_cleanups;


  size_t current_active;
  size_t current_idle;

  size_t max_connections;


  double reuse_rate;
  double avg_connection_age_sec;

  double churn_rate_per_sec;
} SocketPool_Stats;


extern void SocketPool_get_stats (T pool, SocketPool_Stats *stats);


extern void SocketPool_reset_stats (T pool);


extern size_t SocketPool_get_idle_count (T pool);


extern size_t SocketPool_get_active_count (T pool);


extern double SocketPool_get_hit_rate (T pool);


extern size_t SocketPool_shrink (T pool);


extern void
SocketPool_set_idle_callback (T pool, SocketPool_IdleCallback cb, void *data);


extern time_t Connection_created_at (const Connection_T conn);


#include "pool/SocketPoolHealth.h"

#undef T


#endif
