/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICHANDSHAKE_INCLUDED
#define SOCKETQUICHANDSHAKE_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "core/Arena.h"
#include "core/Except.h"
#include "core/SocketConfig.h"
#include "quic/SocketQUICConnection.h"
#include "quic/SocketQUICFrame.h"
#include "quic/SocketQUICTransportParams.h"


#ifndef QUIC_HANDSHAKE_CRYPTO_BUFFER_SIZE
#define QUIC_HANDSHAKE_CRYPTO_BUFFER_SIZE 16384
#endif


typedef enum
{
  QUIC_CRYPTO_LEVEL_INITIAL = 0,
  QUIC_CRYPTO_LEVEL_0RTT,
  QUIC_CRYPTO_LEVEL_HANDSHAKE,
  QUIC_CRYPTO_LEVEL_APPLICATION,
  QUIC_CRYPTO_LEVEL_COUNT
} SocketQUICCryptoLevel;


typedef enum
{
  QUIC_HANDSHAKE_STATE_IDLE = 0,
  QUIC_HANDSHAKE_STATE_INITIAL,
  QUIC_HANDSHAKE_STATE_HANDSHAKE,
  QUIC_HANDSHAKE_STATE_COMPLETE,
  QUIC_HANDSHAKE_STATE_CONFIRMED,
  QUIC_HANDSHAKE_STATE_FAILED
} SocketQUICHandshakeState;


typedef enum
{
  QUIC_HANDSHAKE_OK = 0,
  QUIC_HANDSHAKE_ERROR_NULL,
  QUIC_HANDSHAKE_ERROR_STATE,
  QUIC_HANDSHAKE_ERROR_CRYPTO,
  QUIC_HANDSHAKE_ERROR_TLS,
  QUIC_HANDSHAKE_ERROR_BUFFER,
  QUIC_HANDSHAKE_ERROR_OFFSET,
  QUIC_HANDSHAKE_ERROR_DUPLICATE,
  QUIC_HANDSHAKE_ERROR_TRANSPORT,
  QUIC_HANDSHAKE_ERROR_MEMORY
} SocketQUICHandshake_Result;


typedef struct SocketQUICCryptoSegment
{
  uint64_t offset;
  uint64_t length;
  uint8_t *data;
  struct SocketQUICCryptoSegment *next;
} SocketQUICCryptoSegment_T;


typedef struct
{
  uint64_t send_offset;
  uint64_t recv_offset;
  uint64_t tls_read_offset;
  uint8_t *recv_buffer;
  size_t recv_buffer_size;
  SocketQUICCryptoSegment_T *segments;
  int segment_count;
} SocketQUICCryptoStream_T;


typedef enum
{
  QUIC_0RTT_STATE_NONE = 0,
  QUIC_0RTT_STATE_OFFERED,
  QUIC_0RTT_STATE_PENDING,
  QUIC_0RTT_STATE_ACCEPTED,
  QUIC_0RTT_STATE_REJECTED
} SocketQUIC0RTT_State;


typedef struct SocketQUIC0RTT
{
  SocketQUIC0RTT_State state;


  uint8_t *ticket_data;
  size_t ticket_len;
  uint64_t ticket_age_add;
  uint64_t ticket_issued_ms;
  uint32_t ticket_max_early_data;


  SocketQUICTransportParams_T saved_params;
  int saved_params_valid;
  char saved_alpn[256];
  size_t saved_alpn_len;


  uint8_t *early_data_buffer;
  size_t early_data_len;
  size_t early_data_capacity;

  int keys_derived;
} SocketQUIC0RTT_T;


typedef struct SocketQUICHandshake *SocketQUICHandshake_T;


struct SocketQUICHandshake
{
  Arena_T arena;
  SocketQUICConnection_T conn;
  SocketQUICConnection_Role role;
  SocketQUICHandshakeState state;


  void *tls_ctx;
  void *tls_ssl;


  SocketQUICTransportParams_T local_params;
  SocketQUICTransportParams_T peer_params;
  int params_received;


  SocketQUICCryptoStream_T crypto_streams[QUIC_CRYPTO_LEVEL_COUNT];


  void *keys[QUIC_CRYPTO_LEVEL_COUNT];
  int keys_available[QUIC_CRYPTO_LEVEL_COUNT];


  int initial_keys_discarded;
  int handshake_keys_discarded;
  int zero_rtt_keys_discarded;
  int first_handshake_sent;
  int first_handshake_received;


  uint64_t error_code;
  char error_reason[256];


  SocketQUIC0RTT_T zero_rtt;
  int hello_retry_received;
};

extern const Except_T SocketQUICHandshake_Failed;


extern SocketQUICHandshake_T
SocketQUICHandshake_new (Arena_T arena,
                         SocketQUICConnection_T conn,
                         SocketQUICConnection_Role role);


extern void SocketQUICHandshake_free (SocketQUICHandshake_T *handshake);


extern SocketQUICHandshake_Result
SocketQUICHandshake_init (SocketQUICConnection_T conn,
                          SocketQUICConnection_Role role);


extern SocketQUICHandshake_Result SocketQUICHandshake_set_transport_params (
    SocketQUICHandshake_T handshake, const SocketQUICTransportParams_T *params);


extern SocketQUICHandshake_Result
SocketQUICHandshake_send_initial (SocketQUICConnection_T conn);


extern SocketQUICHandshake_Result
SocketQUICHandshake_process_crypto (SocketQUICConnection_T conn,
                                    const SocketQUICFrameCrypto_T *frame,
                                    SocketQUICCryptoLevel level);


extern SocketQUICHandshake_Result
SocketQUICHandshake_derive_keys (SocketQUICConnection_T conn,
                                 SocketQUICCryptoLevel level);


extern SocketQUICHandshake_Result
SocketQUICHandshake_process (SocketQUICHandshake_T handshake);


extern int SocketQUICHandshake_has_keys (SocketQUICHandshake_T handshake,
                                         SocketQUICCryptoLevel level);


extern void *SocketQUICHandshake_get_keys (SocketQUICHandshake_T handshake,
                                           SocketQUICCryptoLevel level);


extern void SocketQUICHandshake_discard_keys (SocketQUICHandshake_T handshake,
                                              SocketQUICCryptoLevel level);


extern void
SocketQUICHandshake_on_handshake_packet_sent (SocketQUICHandshake_T handshake);


extern void SocketQUICHandshake_on_handshake_packet_received (
    SocketQUICHandshake_T handshake);


extern void SocketQUICHandshake_on_confirmed (SocketQUICHandshake_T handshake);


extern void
SocketQUICHandshake_on_1rtt_keys_installed (SocketQUICHandshake_T handshake);


extern void
SocketQUICHandshake_on_1rtt_packet_received (SocketQUICHandshake_T handshake);


extern int
SocketQUICHandshake_can_send_initial (SocketQUICHandshake_T handshake);


extern int
SocketQUICHandshake_can_receive_initial (SocketQUICHandshake_T handshake);


extern int
SocketQUICHandshake_can_send_handshake (SocketQUICHandshake_T handshake);


extern int
SocketQUICHandshake_can_receive_handshake (SocketQUICHandshake_T handshake);


extern int SocketQUICHandshake_can_send_0rtt (SocketQUICHandshake_T handshake);


extern int
SocketQUICHandshake_can_receive_0rtt (SocketQUICHandshake_T handshake);


extern void SocketQUICHandshake_0rtt_init (SocketQUICHandshake_T handshake);


extern int SocketQUICHandshake_0rtt_available (SocketQUICHandshake_T handshake);


extern SocketQUICHandshake_Result
SocketQUICHandshake_0rtt_set_ticket (SocketQUICHandshake_T handshake,
                                     const uint8_t *ticket,
                                     size_t ticket_len,
                                     const SocketQUICTransportParams_T *params,
                                     const char *alpn,
                                     size_t alpn_len);


extern SocketQUIC0RTT_State
SocketQUICHandshake_0rtt_get_state (SocketQUICHandshake_T handshake);


extern int SocketQUICHandshake_0rtt_accepted (SocketQUICHandshake_T handshake);


extern SocketQUICHandshake_Result
SocketQUICHandshake_0rtt_handle_rejection (SocketQUICHandshake_T handshake);


extern void
SocketQUICHandshake_on_hello_retry_request (SocketQUICHandshake_T handshake);


extern SocketQUICHandshakeState
SocketQUICHandshake_get_state (SocketQUICHandshake_T handshake);


extern int SocketQUICHandshake_is_complete (SocketQUICHandshake_T handshake);


extern int SocketQUICHandshake_is_confirmed (SocketQUICHandshake_T handshake);


extern const SocketQUICTransportParams_T *
SocketQUICHandshake_get_peer_params (SocketQUICHandshake_T handshake);


extern const char *
SocketQUICHandshake_crypto_level_string (SocketQUICCryptoLevel level);


extern const char *
SocketQUICHandshake_state_string (SocketQUICHandshakeState state);


extern const char *
SocketQUICHandshake_result_string (SocketQUICHandshake_Result result);

#endif
