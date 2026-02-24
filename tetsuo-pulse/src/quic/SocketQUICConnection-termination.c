/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <string.h>
#include <stdint.h>
#include "quic/SocketQUICConnection.h"
#include "quic/SocketQUICConstants.h"
#include "core/SocketCrypto.h"
#include "core/SocketUtil.h"


static inline uint64_t
get_effective_idle_timeout (uint64_t local_timeout_ms, uint64_t peer_timeout_ms)
{
  return local_timeout_ms < peer_timeout_ms ? local_timeout_ms
                                            : peer_timeout_ms;
}


static inline void
update_timestamp (uint64_t *timestamp, uint64_t now_ms)
{
  if (*timestamp == 0 || now_ms > *timestamp)
    *timestamp = now_ms;
}


void
SocketQUICConnection_set_idle_timeout (SocketQUICConnection_T conn,
                                       uint64_t local_timeout_ms,
                                       uint64_t peer_timeout_ms)
{
  if (!conn)
    return;

  conn->local_max_idle_timeout_ms = local_timeout_ms;
  conn->peer_max_idle_timeout_ms = peer_timeout_ms;


  if (local_timeout_ms == 0 || peer_timeout_ms == 0)
    {
      conn->idle_timeout_deadline_ms = 0;
      return;
    }

  uint64_t effective_timeout
      = get_effective_idle_timeout (local_timeout_ms, peer_timeout_ms);


  conn->idle_timeout_deadline_ms = effective_timeout;
}


void
SocketQUICConnection_reset_idle_timer (SocketQUICConnection_T conn,
                                       uint64_t now_ms)
{
  if (!conn)
    return;


  if (conn->local_max_idle_timeout_ms == 0
      || conn->peer_max_idle_timeout_ms == 0)
    return;


  update_timestamp (&conn->last_packet_sent_ms, now_ms);
  update_timestamp (&conn->last_packet_received_ms, now_ms);


  uint64_t effective_timeout = get_effective_idle_timeout (
      conn->local_max_idle_timeout_ms, conn->peer_max_idle_timeout_ms);


  if (!socket_util_safe_add_u64 (
          now_ms, effective_timeout, &conn->idle_timeout_deadline_ms))
    {
      conn->idle_timeout_deadline_ms = UINT64_MAX;
    }
}


int
SocketQUICConnection_check_idle_timeout (SocketQUICConnection_T conn,
                                         uint64_t now_ms)
{
  if (!conn)
    return 0;


  if (conn->idle_timeout_deadline_ms == 0)
    return 0;


  if (conn->state >= QUIC_CONN_STATE_CLOSING)
    return 0;


  return now_ms >= conn->idle_timeout_deadline_ms;
}


void
SocketQUICConnection_initiate_close (SocketQUICConnection_T conn,
                                     uint64_t now_ms,
                                     uint64_t pto_ms)
{
  if (!conn)
    return;


  if (conn->state >= QUIC_CONN_STATE_CLOSING)
    return;


  conn->state = QUIC_CONN_STATE_CLOSING;


  uint64_t timeout;
  if (!socket_util_safe_mul_u64 (
          pto_ms, QUIC_CLOSING_TIMEOUT_PTO_MULT, &timeout))
    {
      timeout = UINT64_MAX;
    }

  if (!socket_util_safe_add_u64 (now_ms, timeout, &conn->closing_deadline_ms))
    {
      conn->closing_deadline_ms = UINT64_MAX;
    }
}


void
SocketQUICConnection_enter_draining (SocketQUICConnection_T conn,
                                     uint64_t now_ms,
                                     uint64_t pto_ms)
{
  if (!conn)
    return;


  if (conn->state >= QUIC_CONN_STATE_DRAINING)
    return;


  conn->state = QUIC_CONN_STATE_DRAINING;


  uint64_t timeout;
  if (!socket_util_safe_mul_u64 (
          pto_ms, QUIC_CLOSING_TIMEOUT_PTO_MULT, &timeout))
    {
      timeout = UINT64_MAX;
    }

  if (!socket_util_safe_add_u64 (now_ms, timeout, &conn->draining_deadline_ms))
    {
      conn->draining_deadline_ms = UINT64_MAX;
    }
}


int
SocketQUICConnection_is_closing_or_draining (SocketQUICConnection_T conn)
{
  if (!conn)
    return 0;

  return conn->state == QUIC_CONN_STATE_CLOSING
         || conn->state == QUIC_CONN_STATE_DRAINING;
}


int
SocketQUICConnection_check_termination_deadline (SocketQUICConnection_T conn,
                                                 uint64_t now_ms)
{
  if (!conn)
    return 0;

  if (conn->state == QUIC_CONN_STATE_CLOSING)
    {
      if (conn->closing_deadline_ms > 0 && now_ms >= conn->closing_deadline_ms)
        {
          conn->state = QUIC_CONN_STATE_CLOSED;
          return 1;
        }
    }
  else if (conn->state == QUIC_CONN_STATE_DRAINING)
    {
      if (conn->draining_deadline_ms > 0
          && now_ms >= conn->draining_deadline_ms)
        {
          conn->state = QUIC_CONN_STATE_CLOSED;
          return 1;
        }
    }

  return 0;
}


void
SocketQUICConnection_set_stateless_reset_token (
    SocketQUICConnection_T conn,
    const uint8_t token[QUIC_STATELESS_RESET_TOKEN_LEN])
{
  if (!conn || !token)
    return;

  memcpy (conn->stateless_reset_token, token, QUIC_STATELESS_RESET_TOKEN_LEN);
  conn->has_stateless_reset_token = 1;
}


int
SocketQUICConnection_verify_stateless_reset (const uint8_t *packet,
                                             size_t packet_len,
                                             const uint8_t *expected_token)
{
  if (!packet || !expected_token)
    return 0;


  if (packet_len < QUIC_STATELESS_RESET_MIN_SIZE)
    return 0;


  const uint8_t *actual_token
      = packet + packet_len - QUIC_STATELESS_RESET_TOKEN_LEN;
  return SocketCrypto_secure_compare (
             actual_token, expected_token, QUIC_STATELESS_RESET_TOKEN_LEN)
         == 0;
}
