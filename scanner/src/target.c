/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 Tetsuo AI
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/Arena.h"
#include "h3sec.h"
#include "h3sec_internal.h"
#include "http/SocketHTTP3-constants.h"
#include "http/SocketHTTP3-frame.h"
#include "http/SocketHTTP3.h"
#include "http/qpack/SocketQPACKDecoderStream.h"
#include "http/qpack/SocketQPACKEncoderStream.h"
#include "quic/SocketQUICTransport.h"
#include "quic/SocketQUICTransportParams.h"

struct H3Sec_Target
{
  Arena_T arena;
  Arena_T conn_arena; /* per-connection arena, reset on disconnect */
  char host[H3SEC_MAX_HOST_LEN];
  uint16_t port;

  SocketQUICTransport_T transport;
  SocketQUICTransportConfig quic_config;
  SocketHTTP3_Conn_T h3_conn;

  uint64_t control_stream;
  uint64_t encoder_stream;
  uint64_t decoder_stream;

  SocketQPACK_EncoderStream_T qpack_enc;
  SocketQPACK_DecoderStream_T qpack_dec;

  uint64_t peer_qpack_max_table;
  uint64_t peer_blocked_streams;

  const char *ca_file;
  int insecure;
  int connect_timeout_ms;

  /* 0-RTT resumption state — intentionally malloc'd, not arena-allocated.
   * The ticket is exported from OpenSSL after handshake and must survive
   * H3Sec_Target_reset() which tears down the arena-backed QUIC transport.
   * Freed explicitly in H3Sec_Target_close(). */
  uint8_t *saved_ticket;
  size_t saved_ticket_len;
  SocketQUICTransportParams_T saved_peer_params;
  char saved_alpn[H3SEC_MAX_ALPN_LEN];
  size_t saved_alpn_len;
  int has_resumption;

  int connected;
  int h3_ready;
  int got_response;
  int got_error;
  int last_error_code;
};

static void
on_stream_data (uint64_t stream_id,
                const uint8_t *data,
                size_t len,
                int fin,
                void *userdata)
{
  H3Sec_Target_T target = (H3Sec_Target_T)userdata;

  if (target->h3_conn)
    {
      int rc = SocketHTTP3_Conn_feed_stream (
          target->h3_conn, stream_id, data, len, fin);
      if (rc < 0)
        {
          target->got_error = 1;
          target->last_error_code = rc;
        }
    }

  if ((stream_id & QUIC_STREAM_CLIENT_BIDI_MASK)
      == 0) /* client-initiated bidi */
    {
      target->got_response = 1;
    }
}

H3Sec_Target_T
H3Sec_Target_new (Arena_T arena, const char *host, uint16_t port)
{
  if (!arena || !host)
    return NULL;

  H3Sec_Target_T target
      = Arena_alloc (arena, sizeof (*target), __FILE__, __LINE__);
  if (!target)
    return NULL;
  memset (target, 0, sizeof (*target));

  target->arena = arena;
  target->conn_arena = Arena_new ();
  if (!target->conn_arena)
    return NULL;

  int host_len = snprintf (target->host, sizeof (target->host), "%s", host);
  if (host_len < 0 || (size_t)host_len >= sizeof (target->host))
    return NULL;
  target->port = port;

  /* Client-initiated unidirectional stream IDs per RFC 9114 */
  target->control_stream = H3SEC_CONTROL_STREAM_ID;
  target->encoder_stream = H3SEC_ENCODER_STREAM_ID;
  target->decoder_stream = H3SEC_DECODER_STREAM_ID;

  return target;
}

int
H3Sec_Target_set_tls_options (H3Sec_Target_T target,
                              const char *ca_file,
                              int insecure)
{
  if (!target)
    return -1;
  target->ca_file = ca_file;
  target->insecure = insecure;
  return 0;
}

static int
configure_transport (H3Sec_Target_T target, int timeout_ms)
{
  SocketQUICTransportConfig_defaults (&target->quic_config);
  target->quic_config.alpn = "h3";
  target->quic_config.verify_peer = target->insecure ? 0 : 1;
  target->quic_config.ca_file = target->ca_file;
  if (timeout_ms > 0)
    target->quic_config.connect_timeout_ms = (uint32_t)timeout_ms;

  target->transport
      = SocketQUICTransport_new (target->conn_arena, &target->quic_config);
  if (!target->transport)
    return -1;

  SocketQUICTransport_set_stream_callback (
      target->transport, on_stream_data, target);

  target->got_response = 0;
  target->got_error = 0;
  target->last_error_code = 0;
  return 0;
}

int
H3Sec_Target_connect (H3Sec_Target_T target, int timeout_ms)
{
  if (!target)
    return -1;

  target->connect_timeout_ms
      = timeout_ms > 0 ? timeout_ms : H3SEC_DEFAULT_TIMEOUT_MS;

  if (configure_transport (target, timeout_ms) < 0)
    return -1;

  if (SocketQUICTransport_connect (
          target->transport, target->host, target->port)
      < 0)
    return -1;

  target->connected = 1;
  return 0;
}

/* Poll until the server sends its SETTINGS frame, storing peer capabilities. */
static int
capture_peer_settings (H3Sec_Target_T target)
{
  const SocketHTTP3_Settings *peer
      = SocketHTTP3_Conn_peer_settings (target->h3_conn);
  if (!peer)
    return 0;

  target->peer_qpack_max_table = peer->qpack_max_table_capacity;
  target->peer_blocked_streams = peer->qpack_blocked_streams;
  target->h3_ready = 1;
  return 1;
}

static int
wait_for_peer_settings (H3Sec_Target_T target)
{
  for (int i = 0; i < H3SEC_SETTINGS_POLL_RETRIES; i++)
    {
      if (SocketQUICTransport_poll (target->transport, H3SEC_POLL_SETTINGS_MS)
          < 0)
        return -1;

      if (capture_peer_settings (target))
        return 0;
    }
  return -1;
}

static int
flush_h3_init_output (H3Sec_Target_T target)
{
  size_t count = SocketHTTP3_Conn_output_count (target->h3_conn);
  for (size_t i = 0; i < count; i++)
    {
      const SocketHTTP3_Output *entry
          = SocketHTTP3_Conn_get_output (target->h3_conn, i);
      if (!entry)
        continue;

      if (SocketQUICTransport_send_stream (
              target->transport, entry->stream_id, entry->data, entry->len, 0)
          < 0)
        return -1;
    }

  SocketHTTP3_Conn_drain_output (target->h3_conn);
  return 0;
}

static int
init_qpack_encoder_stream (H3Sec_Target_T target)
{
  target->qpack_enc = SocketQPACK_EncoderStream_new (
      target->conn_arena, target->encoder_stream, target->peer_qpack_max_table);
  if (!target->qpack_enc)
    {
      fprintf (stderr, "[h3sec] QPACK encoder stream creation failed\n");
      return -1;
    }

  if (SocketQPACK_EncoderStream_init (target->qpack_enc) != QPACK_STREAM_OK)
    {
      fprintf (stderr, "[h3sec] QPACK encoder stream init failed\n");
      return -1;
    }

  return 0;
}

static int
init_qpack_decoder_stream (H3Sec_Target_T target)
{
  target->qpack_dec = SocketQPACK_DecoderStream_new (target->conn_arena,
                                                     target->decoder_stream);
  if (!target->qpack_dec)
    {
      fprintf (stderr, "[h3sec] QPACK decoder stream creation failed\n");
      return -1;
    }

  if (SocketQPACK_DecoderStream_init (target->qpack_dec) != QPACK_STREAM_OK)
    {
      fprintf (stderr, "[h3sec] QPACK decoder stream init failed\n");
      return -1;
    }

  return 0;
}

static int
init_qpack_streams (H3Sec_Target_T target)
{
  if (init_qpack_encoder_stream (target) < 0)
    return -1;

  if (init_qpack_decoder_stream (target) < 0)
    return -1;

  return 0;
}

int
H3Sec_Target_h3_init (H3Sec_Target_T target)
{
  if (!target || !target->connected)
    return -1;

  target->got_error = 0;
  target->last_error_code = 0;

  SocketHTTP3_ConnConfig h3_config;
  SocketHTTP3_ConnConfig_defaults (&h3_config, H3_ROLE_CLIENT);

  target->h3_conn = SocketHTTP3_Conn_new (target->conn_arena, NULL, &h3_config);
  if (!target->h3_conn)
    return -1;

  if (SocketHTTP3_Conn_init (target->h3_conn) < 0)
    return -1;

  if (flush_h3_init_output (target) < 0)
    return -1;

  if (wait_for_peer_settings (target) < 0)
    return -1;

  return init_qpack_streams (target);
}

int
H3Sec_Target_health_check (H3Sec_Target_T target)
{
  if (!target || !target->h3_ready)
    return -1;

  uint64_t stream_id = SocketQUICTransport_open_bidi_stream (target->transport);
  if (stream_id == UINT64_MAX)
    return -1;

  uint8_t headers_buf[H3SEC_HEALTH_HEADERS_BUF];
  size_t headers_len = h3sec_build_static_get_headers (
      headers_buf, sizeof (headers_buf), target->host, "/");
  if (headers_len == 0)
    return -1;

  uint8_t frame_buf[H3SEC_HEALTH_HEADERS_BUF + H3SEC_FRAME_HEADER_BUF];
  size_t frame_len = h3sec_build_frame (frame_buf,
                                        sizeof (frame_buf),
                                        HTTP3_FRAME_HEADERS,
                                        headers_buf,
                                        headers_len);
  if (frame_len == 0)
    return -1;

  if (SocketQUICTransport_send_stream (
          target->transport, stream_id, frame_buf, frame_len, 1)
      < 0)
    return -1;

  target->got_response = 0;
  for (int i = 0; i < H3SEC_HEALTH_CHECK_POLL_ITERS; i++)
    {
      if (SocketQUICTransport_poll (target->transport, H3SEC_POLL_RESPONSE_MS)
          < 0)
        return -1;
      if (target->got_error)
        return -1;
      if (target->got_response)
        return 0;
    }

  return -1;
}

int
H3Sec_Target_reset (H3Sec_Target_T target)
{
  if (!target)
    return -1;

  H3Sec_Target_disconnect (target);

  if (H3Sec_Target_connect (target, target->connect_timeout_ms) < 0)
    return -1;
  if (H3Sec_Target_h3_init (target) < 0)
    return -1;

  return 0;
}

void
H3Sec_Target_disconnect (H3Sec_Target_T target)
{
  if (!target)
    return;

  if (target->transport && target->connected)
    SocketQUICTransport_close (target->transport);

  target->connected = 0;
  target->h3_ready = 0;
  target->got_response = 0;
  target->got_error = 0;
  target->last_error_code = 0;
  target->h3_conn = NULL;
  target->transport = NULL;
  target->qpack_enc = NULL;
  target->qpack_dec = NULL;

  if (target->conn_arena)
    Arena_reset (target->conn_arena);
}

void
H3Sec_Target_close (H3Sec_Target_T target)
{
  if (!target)
    return;

  H3Sec_Target_disconnect (target);

  Arena_dispose (&target->conn_arena);

  free (target->saved_ticket);
  target->saved_ticket = NULL;
  target->saved_ticket_len = 0;
  target->saved_alpn_len = 0;
  target->has_resumption = 0;
}

int
H3Sec_Target_is_connected (H3Sec_Target_T target)
{
  if (!target || !target->transport)
    return 0;
  return SocketQUICTransport_is_connected (target->transport);
}

int
H3Sec_Target_peer_close_received (H3Sec_Target_T target)
{
  if (!target || !target->transport)
    return 0;
  return SocketQUICTransport_peer_close_received (target->transport);
}

uint64_t
H3Sec_Target_peer_close_error (H3Sec_Target_T target)
{
  if (!target || !target->transport)
    return 0;
  return SocketQUICTransport_peer_close_error (target->transport);
}

int
H3Sec_Target_peer_close_is_app (H3Sec_Target_T target)
{
  if (!target || !target->transport)
    return 0;
  return SocketQUICTransport_peer_close_is_app (target->transport);
}

int
H3Sec_Target_has_h3_error (H3Sec_Target_T target)
{
  return target ? target->got_error : 0;
}

int
H3Sec_Target_last_h3_error (H3Sec_Target_T target)
{
  return target ? target->last_error_code : 0;
}

uint64_t
H3Sec_Target_get_encoder_stream (H3Sec_Target_T target)
{
  return target ? target->encoder_stream : UINT64_MAX;
}

uint64_t
H3Sec_Target_get_decoder_stream (H3Sec_Target_T target)
{
  return target ? target->decoder_stream : UINT64_MAX;
}

uint64_t
H3Sec_Target_get_control_stream (H3Sec_Target_T target)
{
  return target ? target->control_stream : UINT64_MAX;
}

int
H3Sec_Target_send_stream (H3Sec_Target_T target,
                          uint64_t stream_id,
                          const uint8_t *data,
                          size_t len,
                          int fin)
{
  if (!target || !target->transport || !target->connected)
    return -1;
  return SocketQUICTransport_send_stream (
      target->transport, stream_id, data, len, fin);
}

uint64_t
H3Sec_Target_open_bidi_stream (H3Sec_Target_T target)
{
  if (!target || !target->transport)
    return UINT64_MAX;
  return SocketQUICTransport_open_bidi_stream (target->transport);
}

int
H3Sec_Target_reset_stream (H3Sec_Target_T target,
                           uint64_t stream_id,
                           uint64_t error_code)
{
  if (!target || !target->transport || !target->connected)
    return -1;
  return SocketQUICTransport_reset_stream (
      target->transport, stream_id, error_code);
}

int
H3Sec_Target_poll (H3Sec_Target_T target, int timeout_ms)
{
  if (!target || !target->transport)
    return -1;
  return SocketQUICTransport_poll (target->transport, timeout_ms);
}

uint64_t
H3Sec_Target_peer_qpack_max_table (H3Sec_Target_T target)
{
  return target ? target->peer_qpack_max_table : 0;
}

uint64_t
H3Sec_Target_peer_blocked_streams (H3Sec_Target_T target)
{
  return target ? target->peer_blocked_streams : 0;
}

int
H3Sec_Target_export_resumption (H3Sec_Target_T target)
{
  if (!target || !target->transport || !target->connected)
    return -1;

  size_t ticket_len = 0;
  if (SocketQUICTransport_export_resumption (
          target->transport, NULL, &ticket_len, NULL, NULL, NULL)
      < 0)
    return -1;
  if (ticket_len == 0)
    return -1;

  size_t alpn_len = 0;
  if (SocketQUICTransport_export_resumption (
          target->transport, NULL, NULL, NULL, NULL, &alpn_len)
      < 0)
    return -1;

  uint8_t *ticket = malloc (ticket_len);
  if (!ticket)
    return -1;

  size_t out_ticket_len = ticket_len;
  size_t out_alpn_len = sizeof (target->saved_alpn);
  if (SocketQUICTransport_export_resumption (target->transport,
                                             ticket,
                                             &out_ticket_len,
                                             &target->saved_peer_params,
                                             target->saved_alpn,
                                             &out_alpn_len)
      < 0)
    {
      free (ticket);
      return -1;
    }

  free (target->saved_ticket);

  target->saved_ticket = ticket;
  target->saved_ticket_len
      = out_ticket_len <= ticket_len ? out_ticket_len : ticket_len;
  target->saved_alpn_len = out_alpn_len;
  target->has_resumption = 1;
  return 0;
}

int
H3Sec_Target_connect_0rtt (H3Sec_Target_T target, int timeout_ms)
{
  if (!target || !target->has_resumption)
    return -1;

  target->connect_timeout_ms
      = timeout_ms > 0 ? timeout_ms : H3SEC_DEFAULT_TIMEOUT_MS;

  if (configure_transport (target, timeout_ms) < 0)
    return -1;

  if (SocketQUICTransport_set_resumption_ticket (target->transport,
                                                 target->saved_ticket,
                                                 target->saved_ticket_len,
                                                 &target->saved_peer_params,
                                                 target->saved_alpn,
                                                 target->saved_alpn_len)
      < 0)
    return -1;

  /* Non-blocking: opens the 0-RTT send window before handshake completes */
  if (SocketQUICTransport_connect_start (
          target->transport, target->host, target->port)
      < 0)
    return -1;

  target->connected = 1;
  return 0;
}

int
H3Sec_Target_send_stream_0rtt (H3Sec_Target_T target,
                               uint64_t stream_id,
                               const uint8_t *data,
                               size_t len,
                               int fin)
{
  if (!target || !target->transport)
    return -1;
  return SocketQUICTransport_send_stream_0rtt (
      target->transport, stream_id, data, len, fin);
}
