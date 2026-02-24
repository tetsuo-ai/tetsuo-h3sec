/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICHandshake.h"
#include "quic/SocketQUICTLS.h"
#include "quic/SocketQUICVarInt.h"
#include "core/Arena.h"
#include "core/Except.h"
#include "core/SocketCrypto.h"
#include "core/SocketUtil.h"

#include <assert.h>
#include <stdint.h>
#include <string.h>


#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#endif

const Except_T SocketQUICHandshake_Failed = { NULL, "QUIC handshake failed" };

static void
crypto_stream_init (SocketQUICCryptoStream_T *stream)
{
  assert (stream);
  memset (stream, 0, sizeof (*stream));
  stream->recv_buffer_size = QUIC_HANDSHAKE_CRYPTO_BUFFER_SIZE;
}

static void
crypto_stream_free (SocketQUICCryptoStream_T *stream)
{
  if (!stream)
    return;


  SocketQUICCryptoSegment_T *seg = stream->segments;
  while (seg)
    {
      SocketQUICCryptoSegment_T *next = seg->next;

      seg = next;
    }

  stream->segments = NULL;
  stream->segment_count = 0;
}

static SocketQUICHandshake_Result
crypto_stream_insert_data (Arena_T arena,
                           SocketQUICCryptoStream_T *stream,
                           uint64_t offset,
                           const uint8_t *data,
                           uint64_t length)
{
  assert (stream);
  assert (data || length == 0);


  if (offset < stream->recv_offset)
    {
      uint64_t overlap = stream->recv_offset - offset;
      if (overlap >= length)
        {
          return QUIC_HANDSHAKE_OK;
        }

      data += overlap;
      length -= overlap;
      offset = stream->recv_offset;
    }


  if (offset == stream->recv_offset)
    {
      uint64_t total_offset;
      if (!socket_util_safe_add_u64 (
              stream->recv_offset, length, &total_offset))
        {
          return QUIC_HANDSHAKE_ERROR_BUFFER;
        }

      if (stream->recv_buffer)
        {
          if (total_offset > stream->recv_buffer_size)
            {
              return QUIC_HANDSHAKE_ERROR_BUFFER;
            }


          if (length > SIZE_MAX)
            {
              return QUIC_HANDSHAKE_ERROR_BUFFER;
            }
          memcpy (
              stream->recv_buffer + stream->recv_offset, data, (size_t)length);
        }
      stream->recv_offset += length;
      return QUIC_HANDSHAKE_OK;
    }


  if (stream->segment_count >= QUIC_HANDSHAKE_MAX_CRYPTO_SEGMENTS)
    {
      return QUIC_HANDSHAKE_ERROR_BUFFER;
    }


  if (length > SIZE_MAX)
    {
      return QUIC_HANDSHAKE_ERROR_BUFFER;
    }

  SocketQUICCryptoSegment_T *seg
      = Arena_alloc (arena, sizeof (*seg), __FILE__, __LINE__);
  if (!seg)
    {
      return QUIC_HANDSHAKE_ERROR_MEMORY;
    }

  seg->offset = offset;
  seg->length = length;
  seg->data = Arena_alloc (arena, (size_t)length, __FILE__, __LINE__);
  if (!seg->data)
    {
      return QUIC_HANDSHAKE_ERROR_MEMORY;
    }

  memcpy (seg->data, data, (size_t)length);
  seg->next = stream->segments;
  stream->segments = seg;
  stream->segment_count++;

  return QUIC_HANDSHAKE_OK;
}

static SocketQUICHandshake_Result
crypto_stream_process_buffered (Arena_T arena, SocketQUICCryptoStream_T *stream)
{
  int progress;
  do
    {
      progress = 0;
      SocketQUICCryptoSegment_T **prev = &stream->segments;
      SocketQUICCryptoSegment_T *seg = stream->segments;

      while (seg)
        {
          if (seg->offset == stream->recv_offset)
            {
              SocketQUICHandshake_Result res = crypto_stream_insert_data (
                  arena, stream, seg->offset, seg->data, seg->length);
              if (res != QUIC_HANDSHAKE_OK)
                {
                  return res;
                }


              *prev = seg->next;
              stream->segment_count--;
              progress = 1;
              seg = *prev;
            }
          else
            {
              prev = &seg->next;
              seg = seg->next;
            }
        }
    }
  while (progress);

  return QUIC_HANDSHAKE_OK;
}


static SocketQUICHandshake_Result
send_initial_validate (SocketQUICConnection_T conn,
                       SocketQUICHandshake_T *hs_out)
{
  if (!conn)
    return QUIC_HANDSHAKE_ERROR_NULL;

  SocketQUICHandshake_T hs = conn->handshake;
  if (!hs)
    return QUIC_HANDSHAKE_ERROR_STATE;


  if (hs->role != QUIC_CONN_ROLE_CLIENT)
    return QUIC_HANDSHAKE_ERROR_STATE;

  *hs_out = hs;
  return QUIC_HANDSHAKE_OK;
}


static void
send_initial_derive_keys (SocketQUICHandshake_T hs)
{
  hs->state = QUIC_HANDSHAKE_STATE_INITIAL;
  hs->keys_available[QUIC_CRYPTO_LEVEL_INITIAL] = 1;
}


static void
send_initial_generate_client_hello (SocketQUICHandshake_T hs
                                    __attribute__ ((unused)))
{
#ifdef HAVE_OPENSSL


#endif
}


static void
send_initial_prepare_crypto_stream (SocketQUICHandshake_T hs)
{
  SocketQUICCryptoStream_T *stream
      = &hs->crypto_streams[QUIC_CRYPTO_LEVEL_INITIAL];


  stream->send_offset = 0;
}

SocketQUICHandshake_T
SocketQUICHandshake_new (Arena_T arena,
                         SocketQUICConnection_T conn,
                         SocketQUICConnection_Role role)
{
  if (!arena || !conn)
    {
      return NULL;
    }

  SocketQUICHandshake_T hs
      = Arena_alloc (arena, sizeof (*hs), __FILE__, __LINE__);
  if (!hs)
    {
      return NULL;
    }

  memset (hs, 0, sizeof (*hs));
  hs->arena = arena;
  hs->conn = conn;
  hs->role = role;
  hs->state = QUIC_HANDSHAKE_STATE_IDLE;


  for (int i = 0; i < QUIC_CRYPTO_LEVEL_COUNT; i++)
    {
      crypto_stream_init (&hs->crypto_streams[i]);

      hs->crypto_streams[i].recv_buffer = Arena_alloc (
          arena, QUIC_HANDSHAKE_CRYPTO_BUFFER_SIZE, __FILE__, __LINE__);
    }


  SocketQUICTransportParams_init (&hs->local_params);
  SocketQUICTransportParams_init (&hs->peer_params);


  SocketQUICTransportParams_set_defaults (
      &hs->local_params,
      role == QUIC_CONN_ROLE_CLIENT ? QUIC_ROLE_CLIENT : QUIC_ROLE_SERVER);


  SocketQUICHandshake_0rtt_init (hs);

  return hs;
}

void
SocketQUICHandshake_free (SocketQUICHandshake_T *handshake)
{
  if (!handshake || !*handshake)
    {
      return;
    }

  SocketQUICHandshake_T hs = *handshake;


  for (int i = 0; i < QUIC_CRYPTO_LEVEL_COUNT; i++)
    {
      crypto_stream_free (&hs->crypto_streams[i]);
    }


#ifdef HAVE_OPENSSL
  if (hs->tls_ssl)
    {
      SSL_free ((SSL *)hs->tls_ssl);
      hs->tls_ssl = NULL;
    }
  if (hs->tls_ctx)
    {
      SSL_CTX_free ((SSL_CTX *)hs->tls_ctx);
      hs->tls_ctx = NULL;
    }
#else

  hs->tls_ssl = NULL;
  hs->tls_ctx = NULL;
#endif


  for (int i = 0; i < QUIC_CRYPTO_LEVEL_COUNT; i++)
    {
      if (hs->keys[i])
        {
          SocketCrypto_secure_clear (hs->keys[i], QUIC_MAX_KEY_MATERIAL_SIZE);
          hs->keys[i] = NULL;
        }
    }


  if (hs->zero_rtt.ticket_data && hs->zero_rtt.ticket_len > 0)
    {
      SocketCrypto_secure_clear (hs->zero_rtt.ticket_data,
                                 hs->zero_rtt.ticket_len);
    }


  if (hs->zero_rtt.early_data_buffer && hs->zero_rtt.early_data_capacity > 0)
    {
      SocketCrypto_secure_clear (hs->zero_rtt.early_data_buffer,
                                 hs->zero_rtt.early_data_capacity);
    }

  *handshake = NULL;
}

SocketQUICHandshake_Result
SocketQUICHandshake_init (SocketQUICConnection_T conn,
                          SocketQUICConnection_Role role
                          __attribute__ ((unused)))
{
  if (!conn)
    {
      return QUIC_HANDSHAKE_ERROR_NULL;
    }

  SocketQUICHandshake_T hs = conn->handshake;
  if (hs == NULL)
    return QUIC_HANDSHAKE_ERROR_NULL;

  SocketQUICTLS_Result res = SocketQUICTLS_init_context (hs, NULL);
  if (res != QUIC_TLS_OK)
    return QUIC_HANDSHAKE_ERROR_TLS;

  res = SocketQUICTLS_create_ssl (hs);
  if (res != QUIC_TLS_OK)
    return QUIC_HANDSHAKE_ERROR_TLS;

  return QUIC_HANDSHAKE_OK;
}

SocketQUICHandshake_Result
SocketQUICHandshake_set_transport_params (
    SocketQUICHandshake_T handshake, const SocketQUICTransportParams_T *params)
{
  if (!handshake || !params)
    {
      return QUIC_HANDSHAKE_ERROR_NULL;
    }


  SocketQUICTransportParams_Result res
      = SocketQUICTransportParams_copy (&handshake->local_params, params);

  if (res != QUIC_TP_OK)
    {
      return QUIC_HANDSHAKE_ERROR_TRANSPORT;
    }


  if (handshake->tls_ssl)
    {
      uint8_t encoded_params[QUIC_TP_MAX_ENCODED_SIZE];
      SocketQUICRole tls_role = (handshake->role == QUIC_CONN_ROLE_CLIENT)
                                    ? QUIC_ROLE_CLIENT
                                    : QUIC_ROLE_SERVER;

      size_t encoded_len
          = SocketQUICTransportParams_encode (&handshake->local_params,
                                              tls_role,
                                              encoded_params,
                                              sizeof (encoded_params));

      if (encoded_len == 0)
        {
          return QUIC_HANDSHAKE_ERROR_TRANSPORT;
        }

#if defined(HAVE_OPENSSL) && defined(SSL_set_quic_transport_params)


      SSL *ssl = (SSL *)handshake->tls_ssl;
      if (SSL_set_quic_transport_params (ssl, encoded_params, encoded_len) != 1)
        {
          return QUIC_HANDSHAKE_ERROR_TLS;
        }
#else


      (void)encoded_len;
#endif
    }

  return QUIC_HANDSHAKE_OK;
}


SocketQUICHandshake_Result
SocketQUICHandshake_send_initial (SocketQUICConnection_T conn)
{
  SocketQUICHandshake_T hs;
  SocketQUICHandshake_Result res;


  res = send_initial_validate (conn, &hs);
  if (res != QUIC_HANDSHAKE_OK)
    return res;


  send_initial_derive_keys (hs);


  send_initial_generate_client_hello (hs);


  send_initial_prepare_crypto_stream (hs);


  return QUIC_HANDSHAKE_OK;
}

SocketQUICHandshake_Result
SocketQUICHandshake_process_crypto (SocketQUICConnection_T conn,
                                    const SocketQUICFrameCrypto_T *frame,
                                    SocketQUICCryptoLevel level)
{
  if (!conn || !frame)
    {
      return QUIC_HANDSHAKE_ERROR_NULL;
    }


  if (level >= QUIC_CRYPTO_LEVEL_COUNT)
    {
      return QUIC_HANDSHAKE_ERROR_CRYPTO;
    }


  SocketQUICHandshake_T hs = conn->handshake;
  if (!hs)
    {
      return QUIC_HANDSHAKE_ERROR_STATE;
    }


  SocketQUICCryptoStream_T *stream = &hs->crypto_streams[level];
  SocketQUICHandshake_Result res = crypto_stream_insert_data (
      hs->arena, stream, frame->offset, frame->data, frame->length);
  if (res != QUIC_HANDSHAKE_OK)
    {
      return res;
    }


  res = crypto_stream_process_buffered (hs->arena, stream);
  if (res != QUIC_HANDSHAKE_OK)
    {
      return res;
    }


  if (stream->recv_offset > stream->tls_read_offset)
    {
      SocketQUICTLS_Result tls_res = SocketQUICTLS_provide_data (
          hs,
          level,
          stream->recv_buffer + stream->tls_read_offset,
          (size_t)(stream->recv_offset - stream->tls_read_offset));
      if (tls_res != QUIC_TLS_OK)
        return QUIC_HANDSHAKE_ERROR_TLS;
      stream->tls_read_offset = stream->recv_offset;
    }

  return QUIC_HANDSHAKE_OK;
}

SocketQUICHandshake_Result
SocketQUICHandshake_derive_keys (SocketQUICConnection_T conn,
                                 SocketQUICCryptoLevel level)
{
  if (!conn)
    {
      return QUIC_HANDSHAKE_ERROR_NULL;
    }

  if (level >= QUIC_CRYPTO_LEVEL_COUNT)
    {
      return QUIC_HANDSHAKE_ERROR_CRYPTO;
    }

  SocketQUICHandshake_T hs = conn->handshake;
  if (hs == NULL)
    return QUIC_HANDSHAKE_ERROR_NULL;

  SocketQUICTLS_Result res = SocketQUICTLS_derive_keys (hs, level);
  if (res != QUIC_TLS_OK)
    return QUIC_HANDSHAKE_ERROR_CRYPTO;

  return QUIC_HANDSHAKE_OK;
}

SocketQUICHandshake_Result
SocketQUICHandshake_process (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    {
      return QUIC_HANDSHAKE_ERROR_NULL;
    }


  if (handshake->state == QUIC_HANDSHAKE_STATE_INITIAL
      && handshake->tls_ssl != NULL)
    {
      SocketQUICTLS_Result tls_res
          = SocketQUICTLS_set_local_transport_params (handshake);


      if (tls_res != QUIC_TLS_OK && tls_res != QUIC_TLS_ERROR_NO_TLS)
        {
          return QUIC_HANDSHAKE_ERROR_TRANSPORT;
        }
    }


  if (handshake->tls_ssl != NULL)
    {
      SocketQUICTLS_Result tls_res = SocketQUICTLS_do_handshake (handshake);


      if (tls_res == QUIC_TLS_ERROR_HANDSHAKE
          || tls_res == QUIC_TLS_ERROR_ALERT)
        {
          handshake->state = QUIC_HANDSHAKE_STATE_FAILED;
          return QUIC_HANDSHAKE_ERROR_TLS;
        }
    }


  if (SocketQUICTLS_is_complete (handshake) && !handshake->params_received)
    {
      SocketQUICTLS_Result tls_res = SocketQUICTLS_get_peer_params (handshake);

      if (tls_res != QUIC_TLS_OK)
        {
          handshake->state = QUIC_HANDSHAKE_STATE_FAILED;
          return QUIC_HANDSHAKE_ERROR_TRANSPORT;
        }
    }


  if (SocketQUICTLS_is_complete (handshake)
      && (handshake->zero_rtt.state == QUIC_0RTT_STATE_OFFERED
          || handshake->zero_rtt.state == QUIC_0RTT_STATE_PENDING))
    {
      if (SocketQUICTLS_early_data_accepted (handshake))
        {
          if (handshake->zero_rtt.saved_params_valid)
            {
              SocketQUICTLS_Result param_res
                  = SocketQUICTLS_validate_0rtt_params (
                      &handshake->zero_rtt.saved_params,
                      &handshake->peer_params);

              if (param_res != QUIC_TLS_OK)
                {
                  handshake->error_code = QUIC_ERROR_TRANSPORT_PARAMETER;
                  snprintf (handshake->error_reason,
                            sizeof (handshake->error_reason),
                            "Server reduced transport params for 0-RTT (RFC "
                            "9001 §4.6.3)");
                  handshake->state = QUIC_HANDSHAKE_STATE_FAILED;
                  return QUIC_HANDSHAKE_ERROR_TRANSPORT;
                }
            }

          handshake->zero_rtt.state = QUIC_0RTT_STATE_ACCEPTED;
        }
      else
        {
          SocketQUICHandshake_0rtt_handle_rejection (handshake);
        }
    }

  return QUIC_HANDSHAKE_OK;
}

int
SocketQUICHandshake_has_keys (SocketQUICHandshake_T handshake,
                              SocketQUICCryptoLevel level)
{
  if (!handshake || level >= QUIC_CRYPTO_LEVEL_COUNT)
    {
      return 0;
    }
  return handshake->keys_available[level];
}

void *
SocketQUICHandshake_get_keys (SocketQUICHandshake_T handshake,
                              SocketQUICCryptoLevel level)
{
  if (!handshake || level >= QUIC_CRYPTO_LEVEL_COUNT)
    {
      return NULL;
    }
  return handshake->keys[level];
}

void
SocketQUICHandshake_discard_keys (SocketQUICHandshake_T handshake,
                                  SocketQUICCryptoLevel level)
{
  if (!handshake || level >= QUIC_CRYPTO_LEVEL_COUNT)
    {
      return;
    }

  if (handshake->keys[level])
    {
      SocketCrypto_secure_clear (handshake->keys[level],
                                 QUIC_MAX_KEY_MATERIAL_SIZE);
      handshake->keys[level] = NULL;
      handshake->keys_available[level] = 0;
    }
}

void
SocketQUICHandshake_on_handshake_packet_sent (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return;


  if (handshake->role != QUIC_CONN_ROLE_CLIENT)
    return;


  if (handshake->first_handshake_sent)
    return;

  handshake->first_handshake_sent = 1;
  SocketQUICHandshake_discard_keys (handshake, QUIC_CRYPTO_LEVEL_INITIAL);
  handshake->initial_keys_discarded = 1;
}

void
SocketQUICHandshake_on_handshake_packet_received (
    SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return;


  if (handshake->role != QUIC_CONN_ROLE_SERVER)
    return;


  if (handshake->first_handshake_received)
    return;

  handshake->first_handshake_received = 1;
  SocketQUICHandshake_discard_keys (handshake, QUIC_CRYPTO_LEVEL_INITIAL);
  handshake->initial_keys_discarded = 1;
}

void
SocketQUICHandshake_on_confirmed (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return;


  if (handshake->handshake_keys_discarded)
    return;


  SocketQUICHandshake_discard_keys (handshake, QUIC_CRYPTO_LEVEL_HANDSHAKE);
  handshake->handshake_keys_discarded = 1;


  handshake->state = QUIC_HANDSHAKE_STATE_CONFIRMED;
}

void
SocketQUICHandshake_on_1rtt_keys_installed (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return;


  if (handshake->role != QUIC_CONN_ROLE_CLIENT)
    return;


  if (handshake->zero_rtt_keys_discarded)
    return;

  SocketQUICHandshake_discard_keys (handshake, QUIC_CRYPTO_LEVEL_0RTT);
  handshake->zero_rtt_keys_discarded = 1;
}

void
SocketQUICHandshake_on_1rtt_packet_received (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return;


  if (handshake->role != QUIC_CONN_ROLE_SERVER)
    return;


  if (handshake->zero_rtt_keys_discarded)
    return;

  SocketQUICHandshake_discard_keys (handshake, QUIC_CRYPTO_LEVEL_0RTT);
  handshake->zero_rtt_keys_discarded = 1;
}

int
SocketQUICHandshake_can_send_initial (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return 0;


  if (handshake->initial_keys_discarded)
    return 0;

  return handshake->keys_available[QUIC_CRYPTO_LEVEL_INITIAL];
}

int
SocketQUICHandshake_can_receive_initial (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return 0;


  if (handshake->initial_keys_discarded)
    return 0;

  return handshake->keys_available[QUIC_CRYPTO_LEVEL_INITIAL];
}

int
SocketQUICHandshake_can_send_handshake (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return 0;


  if (handshake->handshake_keys_discarded)
    return 0;

  return handshake->keys_available[QUIC_CRYPTO_LEVEL_HANDSHAKE];
}

int
SocketQUICHandshake_can_receive_handshake (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return 0;


  if (handshake->handshake_keys_discarded)
    return 0;

  return handshake->keys_available[QUIC_CRYPTO_LEVEL_HANDSHAKE];
}

int
SocketQUICHandshake_can_send_0rtt (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return 0;


  if (handshake->role != QUIC_CONN_ROLE_CLIENT)
    return 0;


  if (handshake->zero_rtt_keys_discarded)
    return 0;

  return handshake->keys_available[QUIC_CRYPTO_LEVEL_0RTT];
}

int
SocketQUICHandshake_can_receive_0rtt (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return 0;


  if (handshake->role != QUIC_CONN_ROLE_SERVER)
    return 0;


  if (handshake->zero_rtt_keys_discarded)
    return 0;

  return handshake->keys_available[QUIC_CRYPTO_LEVEL_0RTT];
}

void
SocketQUICHandshake_0rtt_init (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return;

  memset (&handshake->zero_rtt, 0, sizeof (handshake->zero_rtt));
  handshake->zero_rtt.state = QUIC_0RTT_STATE_NONE;
  handshake->hello_retry_received = 0;
}

int
SocketQUICHandshake_0rtt_available (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return 0;


  if (handshake->hello_retry_received)
    return 0;


  if (!handshake->zero_rtt.ticket_data || handshake->zero_rtt.ticket_len == 0)
    return 0;


  SocketQUIC0RTT_State state = handshake->zero_rtt.state;
  return (state == QUIC_0RTT_STATE_OFFERED || state == QUIC_0RTT_STATE_PENDING);
}

SocketQUICHandshake_Result
SocketQUICHandshake_0rtt_set_ticket (SocketQUICHandshake_T handshake,
                                     const uint8_t *ticket,
                                     size_t ticket_len,
                                     const SocketQUICTransportParams_T *params,
                                     const char *alpn,
                                     size_t alpn_len)
{
  if (!handshake)
    return QUIC_HANDSHAKE_ERROR_NULL;

  if (!ticket || ticket_len == 0)
    return QUIC_HANDSHAKE_ERROR_NULL;

  if (!params)
    return QUIC_HANDSHAKE_ERROR_NULL;


#define QUIC_MAX_SESSION_TICKET_SIZE (16 * 1024)
  if (ticket_len > QUIC_MAX_SESSION_TICKET_SIZE)
    return QUIC_HANDSHAKE_ERROR_BUFFER;


  if (alpn_len >= sizeof (handshake->zero_rtt.saved_alpn))
    return QUIC_HANDSHAKE_ERROR_BUFFER;


  if (handshake->zero_rtt.ticket_data && handshake->zero_rtt.ticket_len > 0)
    {
      SocketCrypto_secure_clear (handshake->zero_rtt.ticket_data,
                                 handshake->zero_rtt.ticket_len);
    }


  handshake->zero_rtt.ticket_data
      = Arena_alloc (handshake->arena, ticket_len, __FILE__, __LINE__);
  if (!handshake->zero_rtt.ticket_data)
    return QUIC_HANDSHAKE_ERROR_MEMORY;

  memcpy (handshake->zero_rtt.ticket_data, ticket, ticket_len);
  handshake->zero_rtt.ticket_len = ticket_len;


  SocketQUICTransportParams_Result tp_res = SocketQUICTransportParams_copy (
      &handshake->zero_rtt.saved_params, params);
  if (tp_res != QUIC_TP_OK)
    return QUIC_HANDSHAKE_ERROR_TRANSPORT;

  handshake->zero_rtt.saved_params_valid = 1;


  if (alpn && alpn_len > 0)
    {
      memcpy (handshake->zero_rtt.saved_alpn, alpn, alpn_len);
      handshake->zero_rtt.saved_alpn_len = alpn_len;
    }
  else
    {
      handshake->zero_rtt.saved_alpn[0] = '\0';
      handshake->zero_rtt.saved_alpn_len = 0;
    }


  handshake->zero_rtt.state = QUIC_0RTT_STATE_OFFERED;

  return QUIC_HANDSHAKE_OK;
}

SocketQUIC0RTT_State
SocketQUICHandshake_0rtt_get_state (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return QUIC_0RTT_STATE_NONE;

  return handshake->zero_rtt.state;
}

int
SocketQUICHandshake_0rtt_accepted (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return 0;

  return handshake->zero_rtt.state == QUIC_0RTT_STATE_ACCEPTED;
}

SocketQUICHandshake_Result
SocketQUICHandshake_0rtt_handle_rejection (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return QUIC_HANDSHAKE_ERROR_NULL;


  SocketQUICHandshake_discard_keys (handshake, QUIC_CRYPTO_LEVEL_0RTT);
  handshake->zero_rtt_keys_discarded = 1;
  handshake->zero_rtt.keys_derived = 0;


  if (handshake->zero_rtt.early_data_buffer
      && handshake->zero_rtt.early_data_capacity > 0)
    {
      SocketCrypto_secure_clear (handshake->zero_rtt.early_data_buffer,
                                 handshake->zero_rtt.early_data_capacity);
    }
  handshake->zero_rtt.early_data_len = 0;


  handshake->zero_rtt.state = QUIC_0RTT_STATE_REJECTED;

  return QUIC_HANDSHAKE_OK;
}

void
SocketQUICHandshake_on_hello_retry_request (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    return;


  handshake->hello_retry_received = 1;


  if (handshake->zero_rtt.state == QUIC_0RTT_STATE_OFFERED
      || handshake->zero_rtt.state == QUIC_0RTT_STATE_PENDING)
    {
      SocketQUICHandshake_0rtt_handle_rejection (handshake);
    }
}

SocketQUICHandshakeState
SocketQUICHandshake_get_state (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    {
      return QUIC_HANDSHAKE_STATE_FAILED;
    }
  return handshake->state;
}

int
SocketQUICHandshake_is_complete (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    {
      return 0;
    }
  return handshake->state >= QUIC_HANDSHAKE_STATE_COMPLETE;
}

int
SocketQUICHandshake_is_confirmed (SocketQUICHandshake_T handshake)
{
  if (!handshake)
    {
      return 0;
    }
  return handshake->state == QUIC_HANDSHAKE_STATE_CONFIRMED;
}

const SocketQUICTransportParams_T *
SocketQUICHandshake_get_peer_params (SocketQUICHandshake_T handshake)
{
  if (!handshake || !handshake->params_received)
    {
      return NULL;
    }
  return &handshake->peer_params;
}

const char *
SocketQUICHandshake_crypto_level_string (SocketQUICCryptoLevel level)
{
  switch (level)
    {
    case QUIC_CRYPTO_LEVEL_INITIAL:
      return "Initial";
    case QUIC_CRYPTO_LEVEL_0RTT:
      return "0-RTT";
    case QUIC_CRYPTO_LEVEL_HANDSHAKE:
      return "Handshake";
    case QUIC_CRYPTO_LEVEL_APPLICATION:
      return "Application";
    default:
      return "Unknown";
    }
}

const char *
SocketQUICHandshake_state_string (SocketQUICHandshakeState state)
{
  switch (state)
    {
    case QUIC_HANDSHAKE_STATE_IDLE:
      return "Idle";
    case QUIC_HANDSHAKE_STATE_INITIAL:
      return "Initial";
    case QUIC_HANDSHAKE_STATE_HANDSHAKE:
      return "Handshake";
    case QUIC_HANDSHAKE_STATE_COMPLETE:
      return "Complete";
    case QUIC_HANDSHAKE_STATE_CONFIRMED:
      return "Confirmed";
    case QUIC_HANDSHAKE_STATE_FAILED:
      return "Failed";
    default:
      return "Unknown";
    }
}

const char *
SocketQUICHandshake_result_string (SocketQUICHandshake_Result result)
{
  switch (result)
    {
    case QUIC_HANDSHAKE_OK:
      return "OK";
    case QUIC_HANDSHAKE_ERROR_NULL:
      return "NULL argument";
    case QUIC_HANDSHAKE_ERROR_STATE:
      return "Invalid state";
    case QUIC_HANDSHAKE_ERROR_CRYPTO:
      return "Cryptographic error";
    case QUIC_HANDSHAKE_ERROR_TLS:
      return "TLS error";
    case QUIC_HANDSHAKE_ERROR_BUFFER:
      return "Buffer overflow";
    case QUIC_HANDSHAKE_ERROR_OFFSET:
      return "Invalid offset";
    case QUIC_HANDSHAKE_ERROR_DUPLICATE:
      return "Duplicate data";
    case QUIC_HANDSHAKE_ERROR_TRANSPORT:
      return "Transport parameter error";
    case QUIC_HANDSHAKE_ERROR_MEMORY:
      return "Memory allocation failure";
    default:
      return "Unknown error";
    }
}
