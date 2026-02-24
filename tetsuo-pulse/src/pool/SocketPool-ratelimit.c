/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "core/SocketSecurity.h"
#include <assert.h>
#include <limits.h>

#include "core/SocketIPTracker.h"
#include "core/SocketRateLimit.h"
#include "pool/SocketPool-private.h"


#define T SocketPool_T


static int
rate_limit_allows (const T pool)
{
  return !pool->conn_limiter
         || SocketRateLimit_available (pool->conn_limiter) > 0;
}


static int
ip_limit_allows (const T pool, const char *client_ip)
{
  if (!pool->ip_tracker || !pool_is_valid_ip (client_ip))
    return 1;

  return SocketIPTracker_count (pool->ip_tracker, client_ip)
         < SocketIPTracker_getmax (pool->ip_tracker);
}


static void
pool_disable_component (T pool, void **component)
{
  POOL_LOCK (pool);
  *component = NULL;
  POOL_UNLOCK (pool);
}


static void
locked_ip_op_void (T pool,
                   const char *ip,
                   void (*op) (SocketIPTracker_T, const char *))
{
  if (!pool_is_valid_ip (ip))
    return;

  POOL_LOCK (pool);
  if (pool->ip_tracker)
    op (pool->ip_tracker, ip);
  POOL_UNLOCK (pool);
}


static int
locked_ip_op_int (T pool,
                  const char *ip,
                  int (*op) (SocketIPTracker_T, const char *),
                  int no_tracker_retval)
{
  int res;

  if (!pool_is_valid_ip (ip))
    return no_tracker_retval;

  POOL_LOCK (pool);
  res = no_tracker_retval;
  if (pool->ip_tracker)
    res = op (pool->ip_tracker, ip);
  POOL_UNLOCK (pool);

  return res;
}


#define CONFIGURE_POOL_COMPONENT(                       \
    POOL, FIELD, RECONFIG_CALL, CREATE_CALL, EXCEPTION) \
  do                                                    \
    {                                                   \
      if ((POOL)->FIELD)                                \
        {                                               \
          RECONFIG_CALL;                                \
          return 1;                                     \
        }                                               \
      TRY (POOL)->FIELD = (CREATE_CALL);                \
      EXCEPT (EXCEPTION)                                \
      return 0;                                         \
      END_TRY;                                          \
      return 1;                                         \
    }                                                   \
  while (0)


static int
configure_rate_limiter (T pool, size_t rate, size_t burst)
{
  CONFIGURE_POOL_COMPONENT (
      pool,
      conn_limiter,
      SocketRateLimit_configure (pool->conn_limiter, rate, burst),
      SocketRateLimit_new (pool->arena, rate, burst),
      SocketRateLimit_Failed);
}


static int
configure_ip_tracker (T pool, int max_conns)
{
  CONFIGURE_POOL_COMPONENT (
      pool,
      ip_tracker,
      SocketIPTracker_setmax (pool->ip_tracker, max_conns),
      SocketIPTracker_new (pool->arena, max_conns),
      SocketIPTracker_Failed);
}


void
SocketPool_setconnrate (T pool, int conns_per_sec, int burst)
{
  int config_ok;
  int safe_burst;
  size_t max_burst_check;

  assert (pool);


  if (conns_per_sec <= 0)
    {
      pool_disable_component (pool, (void **)&pool->conn_limiter);
      return;
    }

  safe_burst = (burst <= 0) ? conns_per_sec : burst;


  if (conns_per_sec > SOCKET_POOL_MAX_RATE_PER_SEC
      || !SocketSecurity_check_multiply ((size_t)conns_per_sec,
                                         SOCKET_POOL_MAX_BURST_MULTIPLIER,
                                         &max_burst_check)
      || (size_t)safe_burst > max_burst_check || safe_burst <= 0)
    {
      RAISE_POOL_MSG (SocketPool_Failed,
                      "Invalid connection rate: rate=%d burst=%d (max %d/sec, "
                      "burst <=%dx rate)",
                      conns_per_sec,
                      safe_burst,
                      SOCKET_POOL_MAX_RATE_PER_SEC,
                      SOCKET_POOL_MAX_BURST_MULTIPLIER);
    }

  POOL_LOCK (pool);
  config_ok = configure_rate_limiter (
      pool, (size_t)conns_per_sec, (size_t)safe_burst);
  POOL_UNLOCK (pool);

  if (!config_ok)
    RAISE_POOL_MSG (SocketPool_Failed,
                    "Failed to create connection rate limiter");
}


int
SocketPool_getconnrate (T pool)
{
  size_t raw_rate;
  int rate;

  assert (pool);

  POOL_LOCK (pool);
  raw_rate
      = pool->conn_limiter ? SocketRateLimit_get_rate (pool->conn_limiter) : 0;
  rate = (raw_rate > (size_t)INT_MAX) ? INT_MAX : (int)raw_rate;
  POOL_UNLOCK (pool);

  return rate;
}


void
SocketPool_setmaxperip (T pool, int max_conns)
{
  int config_ok;

  assert (pool);


  if (max_conns <= 0)
    {
      pool_disable_component (pool, (void **)&pool->ip_tracker);
      return;
    }


  if (max_conns > SOCKET_POOL_MAX_CONNECTIONS_PER_IP)
    {
      RAISE_POOL_MSG (SocketPool_Failed,
                      "Invalid max per IP: %d (range 1-%d)",
                      max_conns,
                      SOCKET_POOL_MAX_CONNECTIONS_PER_IP);
    }

  POOL_LOCK (pool);
  config_ok = configure_ip_tracker (pool, max_conns);
  POOL_UNLOCK (pool);

  if (!config_ok)
    RAISE_POOL_MSG (SocketPool_Failed, "Failed to create IP tracker");
}


int
SocketPool_getmaxperip (T pool)
{
  int max;

  assert (pool);

  POOL_LOCK (pool);
  max = pool->ip_tracker ? SocketIPTracker_getmax (pool->ip_tracker) : 0;
  POOL_UNLOCK (pool);

  return max;
}


int
SocketPool_accept_allowed (T pool, const char *client_ip)
{
  int allowed;

  assert (pool);

  POOL_LOCK (pool);


  if (atomic_load_explicit (&pool->state, memory_order_acquire)
      != POOL_STATE_RUNNING)
    {
      POOL_UNLOCK (pool);
      return 0;
    }

  allowed = rate_limit_allows (pool) && ip_limit_allows (pool, client_ip);

  POOL_UNLOCK (pool);

  return allowed;
}


Socket_T
SocketPool_accept_limited (T pool, Socket_T server)
{
  Socket_T client;
  const char *client_ip;
  int rate_ok;

  assert (pool);
  assert (server);


  POOL_LOCK (pool);
  if (atomic_load_explicit (&pool->state, memory_order_acquire)
      != POOL_STATE_RUNNING)
    {
      POOL_UNLOCK (pool);
      return NULL;
    }
  rate_ok = !pool->conn_limiter
            || SocketRateLimit_try_acquire (pool->conn_limiter,
                                            SOCKET_POOL_TOKENS_PER_ACCEPT);
  POOL_UNLOCK (pool);

  if (!rate_ok)
    return NULL;


  client = Socket_accept (server);
  if (!client)
    return NULL;


  client_ip = Socket_getpeeraddr (client);

  if (!locked_ip_op_int (pool, client_ip, SocketIPTracker_track, 1))
    {
      Socket_free (&client);
      return NULL;
    }

  return client;
}


int
SocketPool_track_ip (T pool, const char *ip)
{
  assert (pool);

  return locked_ip_op_int (pool, ip, SocketIPTracker_track, 1);
}


void
SocketPool_release_ip (T pool, const char *ip)
{
  assert (pool);

  locked_ip_op_void (pool, ip, SocketIPTracker_release);
}


int
SocketPool_ip_count (T pool, const char *ip)
{
  assert (pool);

  return locked_ip_op_int (pool, ip, SocketIPTracker_count, 0);
}

#undef T
