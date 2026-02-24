/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_POOL_INCLUDED
#define SOCKETSIMPLE_POOL_INCLUDED


#include "SocketSimple-tcp.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif


  typedef struct SocketSimple_Pool *SocketSimple_Pool_T;


  typedef struct SocketSimple_Conn *SocketSimple_Conn_T;


  typedef enum
  {
    SOCKET_SIMPLE_POOL_RUNNING,
    SOCKET_SIMPLE_POOL_DRAINING,
    SOCKET_SIMPLE_POOL_STOPPED
  } SocketSimple_PoolState;


  typedef struct SocketSimple_PoolOptions
  {
    int max_connections;
    int buffer_size;
    int idle_timeout_ms;

    int conn_rate_limit;
    int max_per_ip;
  } SocketSimple_PoolOptions;


  typedef struct SocketSimple_PoolStats
  {
    int active_connections;
    int total_accepted;
    int total_rejected;
    int total_closed;
    double hit_rate;
    uint64_t bytes_in;
    uint64_t bytes_out;
  } SocketSimple_PoolStats;


  extern void Socket_simple_pool_options_init (SocketSimple_PoolOptions *opts);


  extern SocketSimple_Pool_T Socket_simple_pool_new (int max_connections);


  extern SocketSimple_Pool_T
  Socket_simple_pool_new_ex (const SocketSimple_PoolOptions *opts);


  extern void Socket_simple_pool_free (SocketSimple_Pool_T *pool);


  extern SocketSimple_Conn_T
  Socket_simple_pool_add (SocketSimple_Pool_T pool, SocketSimple_Socket_T sock);


  extern SocketSimple_Conn_T
  Socket_simple_pool_get (SocketSimple_Pool_T pool, SocketSimple_Socket_T sock);


  extern int Socket_simple_pool_remove (SocketSimple_Pool_T pool,
                                        SocketSimple_Socket_T sock);


  extern int
  Socket_simple_pool_cleanup (SocketSimple_Pool_T pool, int max_idle_ms);


  extern SocketSimple_Conn_T
  Socket_simple_pool_accept (SocketSimple_Pool_T pool,
                             SocketSimple_Socket_T listener);


  extern SocketSimple_Conn_T
  Socket_simple_pool_accept_limited (SocketSimple_Pool_T pool,
                                     SocketSimple_Socket_T listener);


  extern int Socket_simple_pool_set_conn_rate (SocketSimple_Pool_T pool,
                                               int conns_per_sec);


  extern int
  Socket_simple_pool_set_max_per_ip (SocketSimple_Pool_T pool, int max);


  extern int
  Socket_simple_pool_drain (SocketSimple_Pool_T pool, int timeout_ms);


  extern int Socket_simple_pool_drain_poll (SocketSimple_Pool_T pool);


  extern int
  Socket_simple_pool_drain_wait (SocketSimple_Pool_T pool, int timeout_ms);


  extern SocketSimple_PoolState
  Socket_simple_pool_state (SocketSimple_Pool_T pool);


  extern int Socket_simple_pool_get_stats (SocketSimple_Pool_T pool,
                                           SocketSimple_PoolStats *stats);


  extern int Socket_simple_pool_count (SocketSimple_Pool_T pool);


  extern int Socket_simple_pool_reset_stats (SocketSimple_Pool_T pool);


  extern SocketSimple_Socket_T
  Socket_simple_conn_socket (SocketSimple_Conn_T conn);


  extern void *Socket_simple_conn_data (SocketSimple_Conn_T conn);


  extern int Socket_simple_conn_set_data (SocketSimple_Conn_T conn, void *data);


  extern uint64_t Socket_simple_conn_last_activity (SocketSimple_Conn_T conn);


  extern int Socket_simple_conn_is_active (SocketSimple_Conn_T conn);


  extern int
  Socket_simple_conn_peer_ip (SocketSimple_Conn_T conn, char *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif
