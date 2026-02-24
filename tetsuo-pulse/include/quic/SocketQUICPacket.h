/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICPACKET_INCLUDED
#define SOCKETQUICPACKET_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "quic/SocketQUICConnectionID.h"
#include "quic/SocketQUICVersion.h"


#define QUIC_PACKET_HEADER_MAX_SIZE 67


#define QUIC_PACKET_LONG_HEADER_MIN_SIZE 7


#define QUIC_PACKET_SHORT_HEADER_MIN_SIZE 2


#define QUIC_PACKET_NUMBER_MAX_LEN 4


#define QUIC_PACKET_NUMBER_MIN_LEN 1


#define QUIC_PACKET_TOKEN_MAX_LEN 1024


#define QUIC_PACKET_FORM_BIT 0x80


#define QUIC_PACKET_FIXED_BIT 0x40


#define QUIC_PACKET_LONG_TYPE_MASK 0x30


#define QUIC_PACKET_LONG_TYPE_SHIFT 4


#define QUIC_PACKET_LONG_RESERVED_MASK 0x0C


#define QUIC_PACKET_LONG_PNLEN_MASK 0x03


#define QUIC_PACKET_SHORT_SPIN_BIT 0x20


#define QUIC_PACKET_SHORT_RESERVED_MASK 0x18


#define QUIC_PACKET_SHORT_KEY_PHASE_BIT 0x04


#define QUIC_PACKET_SHORT_PNLEN_MASK 0x03


typedef enum
{


  QUIC_PACKET_TYPE_INITIAL = 0x00,


  QUIC_PACKET_TYPE_0RTT = 0x01,


  QUIC_PACKET_TYPE_HANDSHAKE = 0x02,


  QUIC_PACKET_TYPE_RETRY = 0x03,


  QUIC_PACKET_TYPE_1RTT = 0x04

} SocketQUICPacket_Type;


typedef enum
{
  QUIC_PACKET_OK = 0,
  QUIC_PACKET_ERROR_NULL,
  QUIC_PACKET_ERROR_TRUNCATED,
  QUIC_PACKET_ERROR_BUFFER,
  QUIC_PACKET_ERROR_INVALID,
  QUIC_PACKET_ERROR_FIXED_BIT,
  QUIC_PACKET_ERROR_VERSION,
  QUIC_PACKET_ERROR_CONNID,
  QUIC_PACKET_ERROR_TOKEN,
  QUIC_PACKET_ERROR_PNLEN
} SocketQUICPacket_Result;


typedef struct SocketQUICPacketHeader
{
  int is_long_header;
  SocketQUICPacket_Type type;
  uint8_t first_byte;


  uint32_t version;
  SocketQUICConnectionID_T dcid;
  SocketQUICConnectionID_T scid;


  const uint8_t *token;
  uint64_t token_length;


  const uint8_t *retry_token;
  size_t retry_token_length;
  uint8_t retry_integrity_tag[16];
  int has_retry_integrity_tag;


  uint64_t length;
  uint8_t pn_length;
  uint32_t packet_number;


  int spin_bit;
  int key_phase;
  uint8_t dcid_length;


  size_t header_length;

} SocketQUICPacketHeader_T;


static inline int
SocketQUICPacket_is_long_header (uint8_t first_byte)
{
  return (first_byte & QUIC_PACKET_FORM_BIT) != 0;
}


static inline int
SocketQUICPacket_has_fixed_bit (uint8_t first_byte)
{
  return (first_byte & QUIC_PACKET_FIXED_BIT) != 0;
}


extern void SocketQUICPacketHeader_init (SocketQUICPacketHeader_T *header);


extern SocketQUICPacket_Result
SocketQUICPacketHeader_parse (const uint8_t *data,
                              size_t len,
                              SocketQUICPacketHeader_T *header,
                              size_t *consumed);


static inline SocketQUICPacket_Type
SocketQUICPacket_parse_long_type (uint8_t first_byte)
{
  return (SocketQUICPacket_Type)((first_byte & QUIC_PACKET_LONG_TYPE_MASK)
                                 >> QUIC_PACKET_LONG_TYPE_SHIFT);
}


extern size_t
SocketQUICPacketHeader_size (const SocketQUICPacketHeader_T *header);


extern size_t
SocketQUICPacketHeader_serialize (const SocketQUICPacketHeader_T *header,
                                  uint8_t *output,
                                  size_t output_size);


extern SocketQUICPacket_Result
SocketQUICPacketHeader_build_initial (SocketQUICPacketHeader_T *header,
                                      uint32_t version,
                                      const SocketQUICConnectionID_T *dcid,
                                      const SocketQUICConnectionID_T *scid,
                                      const uint8_t *token,
                                      size_t token_len,
                                      uint8_t pn_length,
                                      uint32_t pn);


extern SocketQUICPacket_Result
SocketQUICPacketHeader_build_handshake (SocketQUICPacketHeader_T *header,
                                        uint32_t version,
                                        const SocketQUICConnectionID_T *dcid,
                                        const SocketQUICConnectionID_T *scid,
                                        uint8_t pn_length,
                                        uint32_t pn);


extern SocketQUICPacket_Result
SocketQUICPacketHeader_build_0rtt (SocketQUICPacketHeader_T *header,
                                   uint32_t version,
                                   const SocketQUICConnectionID_T *dcid,
                                   const SocketQUICConnectionID_T *scid,
                                   uint8_t pn_length,
                                   uint32_t pn);


extern SocketQUICPacket_Result
SocketQUICPacketHeader_build_short (SocketQUICPacketHeader_T *header,
                                    const SocketQUICConnectionID_T *dcid,
                                    int spin_bit,
                                    int key_phase,
                                    uint8_t pn_length,
                                    uint32_t pn);


extern const char *SocketQUICPacket_type_string (SocketQUICPacket_Type type);


extern const char *
SocketQUICPacket_result_string (SocketQUICPacket_Result result);


extern uint8_t SocketQUICPacket_pn_length (uint64_t pn, uint64_t largest_ack);


extern uint32_t SocketQUICPacket_encode_pn (uint64_t pn, uint8_t pn_length);


extern uint64_t SocketQUICPacket_decode_pn (uint32_t truncated_pn,
                                            uint8_t pn_length,
                                            uint64_t largest_pn);


#define QUIC_INITIAL_MIN_SIZE 1200


#define QUIC_V1_INITIAL_SALT_LEN 20


#define QUIC_INITIAL_KEY_LEN 16


#define QUIC_INITIAL_IV_LEN 12


#define QUIC_INITIAL_HP_KEY_LEN 16


#define QUIC_INITIAL_TAG_LEN 16


#define QUIC_HP_SAMPLE_LEN 16


#define QUIC_RETRY_INTEGRITY_TAG_LEN 16


typedef struct SocketQUICInitialKeys
{
  uint8_t client_key[QUIC_INITIAL_KEY_LEN];
  uint8_t client_iv[QUIC_INITIAL_IV_LEN];
  uint8_t client_hp_key[QUIC_INITIAL_HP_KEY_LEN];


  uint8_t server_key[QUIC_INITIAL_KEY_LEN];
  uint8_t server_iv[QUIC_INITIAL_IV_LEN];
  uint8_t server_hp_key[QUIC_INITIAL_HP_KEY_LEN];


  int is_client;
  int initialized;

} SocketQUICInitialKeys_T;


typedef enum
{
  QUIC_INITIAL_OK = 0,
  QUIC_INITIAL_ERROR_NULL,
  QUIC_INITIAL_ERROR_CRYPTO,
  QUIC_INITIAL_ERROR_BUFFER,
  QUIC_INITIAL_ERROR_TRUNCATED,
  QUIC_INITIAL_ERROR_INVALID,
  QUIC_INITIAL_ERROR_AUTH,
  QUIC_INITIAL_ERROR_SIZE,
  QUIC_INITIAL_ERROR_TOKEN,
  QUIC_INITIAL_ERROR_VERSION
} SocketQUICInitial_Result;


extern void SocketQUICInitialKeys_init (SocketQUICInitialKeys_T *keys);


extern void SocketQUICInitialKeys_clear (SocketQUICInitialKeys_T *keys);


extern SocketQUICInitial_Result
SocketQUICInitial_derive_keys (const SocketQUICConnectionID_T *dcid,
                               uint32_t version,
                               SocketQUICInitialKeys_T *keys);


extern SocketQUICInitial_Result
SocketQUICInitial_protect (uint8_t *packet,
                           size_t *packet_len,
                           size_t header_len,
                           const SocketQUICInitialKeys_T *keys,
                           int is_client);


extern SocketQUICInitial_Result
SocketQUICInitial_unprotect (uint8_t *packet,
                             size_t packet_len,
                             size_t pn_offset,
                             const SocketQUICInitialKeys_T *keys,
                             int is_client,
                             uint8_t *pn_length);


extern SocketQUICInitial_Result
SocketQUICInitial_validate (const SocketQUICPacketHeader_T *header,
                            size_t total_len,
                            int is_client);


extern size_t SocketQUICInitial_padding_needed (size_t current_len);


extern const char *
SocketQUICInitial_result_string (SocketQUICInitial_Result result);


extern SocketQUICInitial_Result
SocketQUICInitial_get_salt (uint32_t version,
                            const uint8_t **salt,
                            size_t *salt_len);


extern SocketQUICPacket_Result
SocketQUICPacket_compute_retry_tag (const SocketQUICConnectionID_T *odcid,
                                    const uint8_t *retry_packet,
                                    size_t retry_packet_len,
                                    uint8_t tag[QUIC_RETRY_INTEGRITY_TAG_LEN]);


extern SocketQUICPacket_Result
SocketQUICPacket_verify_retry_tag (const SocketQUICConnectionID_T *odcid,
                                   const uint8_t *retry_packet,
                                   size_t retry_packet_len);


typedef enum
{
  QUIC_PN_SPACE_INITIAL = 0,
  QUIC_PN_SPACE_HANDSHAKE,
  QUIC_PN_SPACE_APPLICATION,
  QUIC_PN_SPACE_COUNT
} SocketQUIC_PNSpace;


typedef struct SocketQUICRecvState
{
  uint64_t largest_pn;
  int has_received;
} SocketQUICRecvState_T;


struct SocketQUICKeyUpdate;


struct SocketQUICPacketKeys;


typedef struct SocketQUICReceive
{
  SocketQUICRecvState_T spaces[QUIC_PN_SPACE_COUNT];


  const SocketQUICInitialKeys_T *initial_keys;
  const struct SocketQUICPacketKeys *handshake_keys;
  const struct SocketQUICPacketKeys *zero_rtt_keys;
  struct SocketQUICKeyUpdate *key_update;


  uint64_t decryption_failures;


  int initialized;
} SocketQUICReceive_T;


typedef struct SocketQUICReceiveResult
{
  SocketQUICPacket_Type type;
  uint64_t packet_number;
  SocketQUIC_PNSpace pn_space;


  uint8_t *payload;
  size_t payload_len;


  SocketQUICConnectionID_T dcid;
  SocketQUICConnectionID_T scid;


  int key_phase;
  int spin_bit;


  size_t consumed;
} SocketQUICReceiveResult_T;


typedef enum
{
  QUIC_RECEIVE_OK = 0,
  QUIC_RECEIVE_ERROR_NULL,
  QUIC_RECEIVE_ERROR_TRUNCATED,
  QUIC_RECEIVE_ERROR_HEADER,
  QUIC_RECEIVE_ERROR_NO_KEYS,
  QUIC_RECEIVE_ERROR_UNPROTECT,
  QUIC_RECEIVE_ERROR_DECRYPT,
  QUIC_RECEIVE_ERROR_PN_DECODE,
  QUIC_RECEIVE_ERROR_VERSION,
  QUIC_RECEIVE_ERROR_KEY_PHASE
} SocketQUICReceive_Result;


extern void SocketQUICReceive_init (SocketQUICReceive_T *ctx);


extern SocketQUICReceive_Result
SocketQUICReceive_set_initial_keys (SocketQUICReceive_T *ctx,
                                    const SocketQUICInitialKeys_T *keys);


extern SocketQUICReceive_Result
SocketQUICReceive_set_handshake_keys (SocketQUICReceive_T *ctx,
                                      const struct SocketQUICPacketKeys *keys);


extern SocketQUICReceive_Result
SocketQUICReceive_set_0rtt_keys (SocketQUICReceive_T *ctx,
                                 const struct SocketQUICPacketKeys *keys);


extern SocketQUICReceive_Result
SocketQUICReceive_set_1rtt_keys (SocketQUICReceive_T *ctx,
                                 struct SocketQUICKeyUpdate *state);


extern SocketQUICReceive_Result
SocketQUICReceive_packet (SocketQUICReceive_T *ctx,
                          uint8_t *packet,
                          size_t packet_len,
                          uint8_t dcid_len,
                          int is_server,
                          SocketQUICReceiveResult_T *result);


extern int SocketQUICReceive_get_largest_pn (const SocketQUICReceive_T *ctx,
                                             SocketQUIC_PNSpace space,
                                             uint64_t *out_pn);


extern const char *
SocketQUICReceive_result_string (SocketQUICReceive_Result result);


#endif
