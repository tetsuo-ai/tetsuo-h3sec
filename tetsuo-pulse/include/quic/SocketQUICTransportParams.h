/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICTRANSPORTPARAMS_INCLUDED
#define SOCKETQUICTRANSPORTPARAMS_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "quic/SocketQUICConnectionID.h"


typedef enum
{
  QUIC_TP_ORIGINAL_DCID = 0x00,
  QUIC_TP_MAX_IDLE_TIMEOUT = 0x01,
  QUIC_TP_STATELESS_RESET_TOKEN = 0x02,
  QUIC_TP_MAX_UDP_PAYLOAD_SIZE = 0x03,
  QUIC_TP_INITIAL_MAX_DATA = 0x04,
  QUIC_TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL = 0x05,
  QUIC_TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE = 0x06,
  QUIC_TP_INITIAL_MAX_STREAM_DATA_UNI = 0x07,
  QUIC_TP_INITIAL_MAX_STREAMS_BIDI = 0x08,
  QUIC_TP_INITIAL_MAX_STREAMS_UNI = 0x09,
  QUIC_TP_ACK_DELAY_EXPONENT = 0x0a,
  QUIC_TP_MAX_ACK_DELAY = 0x0b,
  QUIC_TP_DISABLE_ACTIVE_MIGRATION = 0x0c,
  QUIC_TP_PREFERRED_ADDRESS = 0x0d,
  QUIC_TP_ACTIVE_CONNID_LIMIT = 0x0e,
  QUIC_TP_INITIAL_SCID = 0x0f,
  QUIC_TP_RETRY_SCID = 0x10,


  QUIC_TP_VERSION_INFO = 0x11,


  QUIC_TP_MAX_DATAGRAM_FRAME_SIZE = 0x20,


  QUIC_TP_GREASE_MIN = 0x1b,
  QUIC_TP_GREASE_MAX = 0xff00
} SocketQUICTransportParamID;


#define QUIC_TP_MIN_UDP_PAYLOAD_SIZE 1200


#define QUIC_TP_DEFAULT_MAX_UDP_PAYLOAD_SIZE 65527


#define QUIC_TP_DEFAULT_MAX_IDLE_TIMEOUT 0


#define QUIC_TP_DEFAULT_INITIAL_MAX_DATA 0


#define QUIC_TP_DEFAULT_INITIAL_MAX_STREAM_DATA 0


#define QUIC_TP_DEFAULT_INITIAL_MAX_STREAMS 0


#define QUIC_TP_DEFAULT_ACK_DELAY_EXPONENT 3


#define QUIC_TP_MAX_ACK_DELAY_EXPONENT 20


#define QUIC_TP_DEFAULT_MAX_ACK_DELAY 25


#define QUIC_TP_MAX_MAX_ACK_DELAY 16384


#define QUIC_TP_MIN_ACTIVE_CONNID_LIMIT 2


#define QUIC_TP_DEFAULT_ACTIVE_CONNID_LIMIT 2


#define QUIC_TP_MAX_ENCODED_SIZE 512


typedef struct SocketQUICPreferredAddress
{
  uint8_t ipv4_address[4];
  uint16_t ipv4_port;
  uint8_t ipv6_address[16];
  uint16_t ipv6_port;
  SocketQUICConnectionID_T connection_id;
  uint8_t stateless_reset_token[QUIC_STATELESS_RESET_TOKEN_LEN];
  int present;
} SocketQUICPreferredAddress_T;


typedef struct SocketQUICTransportParams
{
  SocketQUICConnectionID_T original_dcid;
  SocketQUICConnectionID_T initial_scid;
  SocketQUICConnectionID_T retry_scid;


  int has_original_dcid;
  int has_initial_scid;
  int has_retry_scid;
  int has_stateless_reset_token;


  uint8_t stateless_reset_token[QUIC_STATELESS_RESET_TOKEN_LEN];


  uint64_t max_idle_timeout;
  uint64_t max_udp_payload_size;


  uint64_t initial_max_data;
  uint64_t initial_max_stream_data_bidi_local;
  uint64_t initial_max_stream_data_bidi_remote;
  uint64_t initial_max_stream_data_uni;


  uint64_t initial_max_streams_bidi;
  uint64_t initial_max_streams_uni;


  uint64_t ack_delay_exponent;
  uint64_t max_ack_delay;


  int disable_active_migration;


  uint64_t active_connection_id_limit;


  SocketQUICPreferredAddress_T preferred_address;


  uint64_t max_datagram_frame_size;
  int has_max_datagram_frame_size;

} SocketQUICTransportParams_T;


typedef enum
{
  QUIC_TP_OK = 0,
  QUIC_TP_ERROR_NULL,
  QUIC_TP_ERROR_BUFFER,
  QUIC_TP_ERROR_INCOMPLETE,
  QUIC_TP_ERROR_INVALID_VALUE,
  QUIC_TP_ERROR_DUPLICATE,
  QUIC_TP_ERROR_ROLE,
  QUIC_TP_ERROR_REQUIRED,
  QUIC_TP_ERROR_ENCODING
} SocketQUICTransportParams_Result;


typedef enum
{
  QUIC_ROLE_CLIENT = 0,
  QUIC_ROLE_SERVER = 1
} SocketQUICRole;


extern void
SocketQUICTransportParams_init (SocketQUICTransportParams_T *params);


extern void
SocketQUICTransportParams_set_defaults (SocketQUICTransportParams_T *params,
                                        SocketQUICRole role);


extern size_t SocketQUICTransportParams_encoded_size (
    const SocketQUICTransportParams_T *params, SocketQUICRole role);


extern size_t
SocketQUICTransportParams_encode (const SocketQUICTransportParams_T *params,
                                  SocketQUICRole role,
                                  uint8_t *output,
                                  size_t output_size);


extern SocketQUICTransportParams_Result
SocketQUICTransportParams_decode (const uint8_t *data,
                                  size_t len,
                                  SocketQUICRole peer_role,
                                  SocketQUICTransportParams_T *params,
                                  size_t *consumed);


extern SocketQUICTransportParams_Result
SocketQUICTransportParams_validate (const SocketQUICTransportParams_T *params,
                                    SocketQUICRole role);


extern SocketQUICTransportParams_Result
SocketQUICTransportParams_validate_required (
    const SocketQUICTransportParams_T *params, SocketQUICRole role);


extern SocketQUICTransportParams_Result
SocketQUICTransportParams_copy (SocketQUICTransportParams_T *dst,
                                const SocketQUICTransportParams_T *src);


extern const char *SocketQUICTransportParams_result_string (
    SocketQUICTransportParams_Result result);


extern const char *
SocketQUICTransportParams_id_string (SocketQUICTransportParamID id);


extern uint64_t SocketQUICTransportParams_effective_idle_timeout (
    const SocketQUICTransportParams_T *local,
    const SocketQUICTransportParams_T *remote);


#endif
