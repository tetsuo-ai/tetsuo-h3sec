/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <string.h>

#include "quic/SocketQUICPacket.h"
#include "quic/SocketQUICCrypto.h"
#include "quic/SocketQUICConstants.h"
#include "quic/SocketQUICVarInt.h"

static const char *result_strings[]
    = { [QUIC_RECEIVE_OK] = "OK",
        [QUIC_RECEIVE_ERROR_NULL] = "NULL pointer argument",
        [QUIC_RECEIVE_ERROR_TRUNCATED] = "Packet too short",
        [QUIC_RECEIVE_ERROR_HEADER] = "Header parse error",
        [QUIC_RECEIVE_ERROR_NO_KEYS] = "Keys not available for packet type",
        [QUIC_RECEIVE_ERROR_UNPROTECT] = "Header protection removal failed",
        [QUIC_RECEIVE_ERROR_DECRYPT] = "AEAD decryption/auth failed",
        [QUIC_RECEIVE_ERROR_PN_DECODE] = "Packet number decode failed",
        [QUIC_RECEIVE_ERROR_VERSION] = "Unsupported version",
        [QUIC_RECEIVE_ERROR_KEY_PHASE] = "Key phase mismatch" };

DEFINE_RESULT_STRING_FUNC (SocketQUICReceive, QUIC_RECEIVE_ERROR_KEY_PHASE)

void
SocketQUICReceive_init (SocketQUICReceive_T *ctx)
{
  if (ctx == NULL)
    return;

  memset (ctx, 0, sizeof (*ctx));
  ctx->initialized = 1;
}

SocketQUICReceive_Result
SocketQUICReceive_set_initial_keys (SocketQUICReceive_T *ctx,
                                    const SocketQUICInitialKeys_T *keys)
{
  if (ctx == NULL)
    return QUIC_RECEIVE_ERROR_NULL;

  ctx->initial_keys = keys;
  return QUIC_RECEIVE_OK;
}

SocketQUICReceive_Result
SocketQUICReceive_set_handshake_keys (SocketQUICReceive_T *ctx,
                                      const struct SocketQUICPacketKeys *keys)
{
  if (ctx == NULL)
    return QUIC_RECEIVE_ERROR_NULL;

  ctx->handshake_keys = keys;
  return QUIC_RECEIVE_OK;
}

SocketQUICReceive_Result
SocketQUICReceive_set_0rtt_keys (SocketQUICReceive_T *ctx,
                                 const struct SocketQUICPacketKeys *keys)
{
  if (ctx == NULL)
    return QUIC_RECEIVE_ERROR_NULL;

  ctx->zero_rtt_keys = keys;
  return QUIC_RECEIVE_OK;
}

SocketQUICReceive_Result
SocketQUICReceive_set_1rtt_keys (SocketQUICReceive_T *ctx,
                                 struct SocketQUICKeyUpdate *state)
{
  if (ctx == NULL)
    return QUIC_RECEIVE_ERROR_NULL;

  ctx->key_update = state;
  return QUIC_RECEIVE_OK;
}

int
SocketQUICReceive_get_largest_pn (const SocketQUICReceive_T *ctx,
                                  SocketQUIC_PNSpace space,
                                  uint64_t *out_pn)
{
  if (ctx == NULL || out_pn == NULL)
    return 0;

  if (space < 0 || space >= QUIC_PN_SPACE_COUNT)
    return 0;

  if (!ctx->spaces[space].has_received)
    return 0;

  *out_pn = ctx->spaces[space].largest_pn;
  return 1;
}


static int
packet_type_to_pn_space (SocketQUICPacket_Type type)
{
  switch (type)
    {
    case QUIC_PACKET_TYPE_INITIAL:
      return QUIC_PN_SPACE_INITIAL;

    case QUIC_PACKET_TYPE_HANDSHAKE:
      return QUIC_PN_SPACE_HANDSHAKE;

    case QUIC_PACKET_TYPE_0RTT:
    case QUIC_PACKET_TYPE_1RTT:
      return QUIC_PN_SPACE_APPLICATION;

    default:
      return -1;
    }
}


static int
calculate_pn_offset_long (const uint8_t *packet,
                          size_t packet_len,
                          SocketQUICPacket_Type type,
                          size_t *pn_offset,
                          size_t *out_packet_len)
{
  if (packet_len < 7)
    return -1;

  size_t offset = 5;


  uint8_t dcid_len = packet[offset++];
  if (dcid_len > QUIC_CONNID_MAX_LEN || offset + dcid_len > packet_len)
    return -1;
  offset += dcid_len;


  if (offset >= packet_len)
    return -1;
  uint8_t scid_len = packet[offset++];
  if (scid_len > QUIC_CONNID_MAX_LEN || offset + scid_len > packet_len)
    return -1;
  offset += scid_len;


  if (type == QUIC_PACKET_TYPE_INITIAL)
    {
      if (offset >= packet_len)
        return -1;


      uint64_t token_len;
      size_t token_len_bytes;
      SocketQUICVarInt_Result vr = SocketQUICVarInt_decode (
          packet + offset, packet_len - offset, &token_len, &token_len_bytes);
      if (vr != QUIC_VARINT_OK)
        return -1;

      offset += token_len_bytes;
      if (offset + token_len > packet_len)
        return -1;
      offset += (size_t)token_len;
    }


  if (offset >= packet_len)
    return -1;

  uint64_t length_field;
  size_t len_bytes;
  SocketQUICVarInt_Result vr = SocketQUICVarInt_decode (
      packet + offset, packet_len - offset, &length_field, &len_bytes);
  if (vr != QUIC_VARINT_OK)
    return -1;

  offset += len_bytes;

  *pn_offset = offset;


  if (out_packet_len != NULL)
    {
      size_t actual_len = offset + (size_t)length_field;
      if (actual_len > packet_len)
        return -1;
      *out_packet_len = actual_len;
    }

  return 0;
}


static int
extract_truncated_pn (const uint8_t *packet,
                      size_t packet_len,
                      size_t pn_offset,
                      uint8_t pn_length,
                      uint32_t *out_pn)
{
  if (pn_length == 0 || pn_length > 4)
    return -1;

  if (pn_offset > packet_len || pn_length > packet_len - pn_offset)
    return -1;

  uint32_t pn = 0;
  for (uint8_t i = 0; i < pn_length; i++)
    pn = (pn << 8) | packet[pn_offset + i];

  *out_pn = pn;
  return 0;
}


static SocketQUICReceive_Result
compute_payload_bounds (size_t pn_offset,
                        uint8_t pn_length,
                        size_t packet_len,
                        size_t *out_header_len,
                        size_t *out_ciphertext_len)
{
  if (pn_offset > SIZE_MAX - pn_length)
    return QUIC_RECEIVE_ERROR_TRUNCATED;
  size_t header_len = pn_offset + pn_length;
  if (packet_len < QUIC_AEAD_TAG_LEN)
    return QUIC_RECEIVE_ERROR_TRUNCATED;
  if (header_len > packet_len - QUIC_AEAD_TAG_LEN)
    return QUIC_RECEIVE_ERROR_TRUNCATED;

  *out_header_len = header_len;
  *out_ciphertext_len = packet_len - header_len;
  return QUIC_RECEIVE_OK;
}


static SocketQUICReceive_Result
parse_long_header (const uint8_t *packet,
                   size_t packet_len,
                   SocketQUICPacket_Type *out_type,
                   SocketQUICReceiveResult_T *result,
                   size_t *pn_offset,
                   size_t *actual_packet_len)
{
  if (packet_len < 7)
    return QUIC_RECEIVE_ERROR_TRUNCATED;


  uint8_t long_type = (packet[0] & 0x30) >> 4;
  SocketQUICPacket_Type type;

  switch (long_type)
    {
    case 0:
      type = QUIC_PACKET_TYPE_INITIAL;
      break;
    case 1:
      type = QUIC_PACKET_TYPE_0RTT;
      break;
    case 2:
      type = QUIC_PACKET_TYPE_HANDSHAKE;
      break;
    case 3:

      return QUIC_RECEIVE_ERROR_HEADER;
    default:
      return QUIC_RECEIVE_ERROR_HEADER;
    }


  size_t offset = 5;

  result->dcid.len = packet[offset++];
  if (result->dcid.len > QUIC_CONNID_MAX_LEN
      || offset + result->dcid.len > packet_len)
    return QUIC_RECEIVE_ERROR_HEADER;
  memcpy (result->dcid.data, packet + offset, result->dcid.len);
  offset += result->dcid.len;

  if (offset >= packet_len)
    return QUIC_RECEIVE_ERROR_TRUNCATED;

  result->scid.len = packet[offset++];
  if (result->scid.len > QUIC_CONNID_MAX_LEN
      || offset + result->scid.len > packet_len)
    return QUIC_RECEIVE_ERROR_HEADER;
  memcpy (result->scid.data, packet + offset, result->scid.len);


  if (calculate_pn_offset_long (
          packet, packet_len, type, pn_offset, actual_packet_len)
      < 0)
    return QUIC_RECEIVE_ERROR_HEADER;

  *out_type = type;
  return QUIC_RECEIVE_OK;
}


static SocketQUICReceive_Result
parse_short_header (const uint8_t *packet,
                    size_t packet_len,
                    uint8_t dcid_len,
                    SocketQUICReceiveResult_T *result,
                    size_t *pn_offset)
{
  if (dcid_len > QUIC_CONNID_MAX_LEN)
    return QUIC_RECEIVE_ERROR_HEADER;


  if ((size_t)(1 + dcid_len) > packet_len)
    return QUIC_RECEIVE_ERROR_TRUNCATED;

  result->dcid.len = dcid_len;
  memcpy (result->dcid.data, packet + 1, dcid_len);


  *pn_offset = 1 + dcid_len;


  result->spin_bit = (packet[0] >> 5) & 0x01;

  return QUIC_RECEIVE_OK;
}


static SocketQUICReceive_Result
receive_initial_packet (SocketQUICReceive_T *ctx,
                        uint8_t *packet,
                        size_t packet_len,
                        size_t pn_offset,
                        int is_server,
                        uint64_t largest_pn,
                        SocketQUICReceiveResult_T *result)
{
  uint8_t pn_length;
  uint32_t truncated_pn;

  if (ctx->initial_keys == NULL)
    return QUIC_RECEIVE_ERROR_NO_KEYS;


  SocketQUICInitial_Result unprotect_result
      = SocketQUICInitial_unprotect (packet,
                                     packet_len,
                                     pn_offset,
                                     ctx->initial_keys,
                                     is_server ? 0 : 1,
                                     &pn_length);

  if (unprotect_result != QUIC_INITIAL_OK)
    {
      ctx->decryption_failures++;
      if (unprotect_result == QUIC_INITIAL_ERROR_AUTH)
        return QUIC_RECEIVE_ERROR_DECRYPT;
      return QUIC_RECEIVE_ERROR_UNPROTECT;
    }


  if (extract_truncated_pn (
          packet, packet_len, pn_offset, pn_length, &truncated_pn)
      < 0)
    return QUIC_RECEIVE_ERROR_PN_DECODE;


  uint64_t full_pn
      = SocketQUICPacket_decode_pn (truncated_pn, pn_length, largest_pn);

  size_t header_len, ciphertext_len;
  SocketQUICReceive_Result bounds_rc = compute_payload_bounds (
      pn_offset, pn_length, packet_len, &header_len, &ciphertext_len);
  if (bounds_rc != QUIC_RECEIVE_OK)
    return bounds_rc;

  result->packet_number = full_pn;
  result->payload = packet + header_len;
  result->payload_len = ciphertext_len - QUIC_AEAD_TAG_LEN;

  return QUIC_RECEIVE_OK;
}


static SocketQUICReceive_Result
receive_protected_packet (const SocketQUICPacketKeys_T *keys,
                          uint8_t *packet,
                          size_t packet_len,
                          size_t pn_offset,
                          uint64_t largest_pn,
                          SocketQUICReceiveResult_T *result,
                          uint64_t *failures)
{
  uint8_t pn_length;
  uint32_t truncated_pn;
  SocketQUICCrypto_Result cr;


  cr = SocketQUICCrypto_unprotect_header_ex (
      keys, packet, packet_len, pn_offset);
  if (cr != QUIC_CRYPTO_OK)
    {
      (*failures)++;
      return QUIC_RECEIVE_ERROR_UNPROTECT;
    }


  pn_length = (packet[0] & QUIC_PN_LENGTH_MASK) + 1;


  if (extract_truncated_pn (
          packet, packet_len, pn_offset, pn_length, &truncated_pn)
      < 0)
    return QUIC_RECEIVE_ERROR_PN_DECODE;


  uint64_t full_pn
      = SocketQUICPacket_decode_pn (truncated_pn, pn_length, largest_pn);

  size_t header_len, ciphertext_len;
  SocketQUICReceive_Result bounds_rc = compute_payload_bounds (
      pn_offset, pn_length, packet_len, &header_len, &ciphertext_len);
  if (bounds_rc != QUIC_RECEIVE_OK)
    return bounds_rc;


  size_t plaintext_len = ciphertext_len;
  cr = SocketQUICCrypto_decrypt_payload (keys,
                                         full_pn,
                                         packet,
                                         header_len,
                                         packet + header_len,
                                         ciphertext_len,
                                         packet + header_len,
                                         &plaintext_len);
  if (cr != QUIC_CRYPTO_OK)
    {
      (*failures)++;
      if (cr == QUIC_CRYPTO_ERROR_TAG)
        return QUIC_RECEIVE_ERROR_DECRYPT;
      return QUIC_RECEIVE_ERROR_UNPROTECT;
    }

  result->packet_number = full_pn;
  result->payload = packet + header_len;
  result->payload_len = plaintext_len;

  return QUIC_RECEIVE_OK;
}


static SocketQUICReceive_Result
receive_1rtt_packet (SocketQUICReceive_T *ctx,
                     uint8_t *packet,
                     size_t packet_len,
                     size_t pn_offset,
                     uint64_t largest_pn,
                     SocketQUICReceiveResult_T *result)
{
  uint8_t pn_length;
  uint32_t truncated_pn;
  SocketQUICCrypto_Result cr;
  const SocketQUICPacketKeys_T *keys;

  struct SocketQUICKeyUpdate *ku = ctx->key_update;


  cr = SocketQUICCrypto_unprotect_header_ex (
      &ku->read_keys, packet, packet_len, pn_offset);
  if (cr != QUIC_CRYPTO_OK)
    {
      SocketQUICKeyUpdate_on_decrypt_failure (ku);
      ctx->decryption_failures++;
      return QUIC_RECEIVE_ERROR_UNPROTECT;
    }


  pn_length = (packet[0] & QUIC_PN_LENGTH_MASK) + 1;


  if (extract_truncated_pn (
          packet, packet_len, pn_offset, pn_length, &truncated_pn)
      < 0)
    return QUIC_RECEIVE_ERROR_PN_DECODE;


  uint64_t full_pn
      = SocketQUICPacket_decode_pn (truncated_pn, pn_length, largest_pn);


  int received_phase = SocketQUICCrypto_get_key_phase (packet[0]);
  result->key_phase = received_phase;


  cr = SocketQUICKeyUpdate_get_read_keys (ku, received_phase, full_pn, &keys);
  if (cr != QUIC_CRYPTO_OK)
    {
      SocketQUICKeyUpdate_on_decrypt_failure (ku);
      ctx->decryption_failures++;
      return QUIC_RECEIVE_ERROR_KEY_PHASE;
    }

  size_t header_len, ciphertext_len;
  SocketQUICReceive_Result bounds_rc = compute_payload_bounds (
      pn_offset, pn_length, packet_len, &header_len, &ciphertext_len);
  if (bounds_rc != QUIC_RECEIVE_OK)
    return bounds_rc;


  size_t plaintext_len = ciphertext_len;
  cr = SocketQUICCrypto_decrypt_payload (keys,
                                         full_pn,
                                         packet,
                                         header_len,
                                         packet + header_len,
                                         ciphertext_len,
                                         packet + header_len,
                                         &plaintext_len);
  if (cr != QUIC_CRYPTO_OK)
    {
      SocketQUICKeyUpdate_on_decrypt_failure (ku);
      ctx->decryption_failures++;
      if (cr == QUIC_CRYPTO_ERROR_TAG)
        return QUIC_RECEIVE_ERROR_DECRYPT;
      return QUIC_RECEIVE_ERROR_UNPROTECT;
    }


  SocketQUICKeyUpdate_on_decrypt (ku);


  if (received_phase != ku->key_phase)
    {
      cr = SocketQUICKeyUpdate_process_received (ku, received_phase);
      if (cr != QUIC_CRYPTO_OK)
        {
        }
    }

  result->packet_number = full_pn;
  result->payload = packet + header_len;
  result->payload_len = plaintext_len;

  return QUIC_RECEIVE_OK;
}


static void
update_largest_pn (SocketQUICReceive_T *ctx,
                   SocketQUIC_PNSpace space,
                   uint64_t pn)
{
  if (!ctx->spaces[space].has_received || pn > ctx->spaces[space].largest_pn)
    {
      ctx->spaces[space].largest_pn = pn;
      ctx->spaces[space].has_received = 1;
    }
}

SocketQUICReceive_Result
SocketQUICReceive_packet (SocketQUICReceive_T *ctx,
                          uint8_t *packet,
                          size_t packet_len,
                          uint8_t dcid_len,
                          int is_server,
                          SocketQUICReceiveResult_T *result)
{
  SocketQUICPacket_Type type;
  SocketQUIC_PNSpace space;
  size_t pn_offset;
  SocketQUICReceive_Result r;


  if (ctx == NULL || packet == NULL || result == NULL)
    return QUIC_RECEIVE_ERROR_NULL;

  if (!ctx->initialized)
    return QUIC_RECEIVE_ERROR_NULL;

  if (packet_len < 1)
    return QUIC_RECEIVE_ERROR_TRUNCATED;

  memset (result, 0, sizeof (*result));


  if (packet[0] & QUIC_HEADER_FORM_BIT)
    {
      size_t actual_len = 0;
      r = parse_long_header (
          packet, packet_len, &type, result, &pn_offset, &actual_len);
      if (r != QUIC_RECEIVE_OK)
        return r;


      if (actual_len > 0 && actual_len <= packet_len)
        packet_len = actual_len;
    }
  else
    {
      type = QUIC_PACKET_TYPE_1RTT;
      r = parse_short_header (packet, packet_len, dcid_len, result, &pn_offset);
      if (r != QUIC_RECEIVE_OK)
        return r;
    }


  int space_int = packet_type_to_pn_space (type);
  if (space_int < 0)
    return QUIC_RECEIVE_ERROR_HEADER;
  space = (SocketQUIC_PNSpace)space_int;

  result->type = type;
  result->pn_space = space;


  uint64_t largest_pn = 0;
  if (ctx->spaces[space].has_received)
    largest_pn = ctx->spaces[space].largest_pn;


  switch (type)
    {
    case QUIC_PACKET_TYPE_INITIAL:
      r = receive_initial_packet (
          ctx, packet, packet_len, pn_offset, is_server, largest_pn, result);
      if (r != QUIC_RECEIVE_OK)
        return r;
      break;

    case QUIC_PACKET_TYPE_HANDSHAKE:
      if (ctx->handshake_keys == NULL)
        return QUIC_RECEIVE_ERROR_NO_KEYS;
      r = receive_protected_packet (ctx->handshake_keys,
                                    packet,
                                    packet_len,
                                    pn_offset,
                                    largest_pn,
                                    result,
                                    &ctx->decryption_failures);
      if (r != QUIC_RECEIVE_OK)
        return r;
      break;

    case QUIC_PACKET_TYPE_0RTT:
      if (ctx->zero_rtt_keys == NULL)
        return QUIC_RECEIVE_ERROR_NO_KEYS;
      r = receive_protected_packet (ctx->zero_rtt_keys,
                                    packet,
                                    packet_len,
                                    pn_offset,
                                    largest_pn,
                                    result,
                                    &ctx->decryption_failures);
      if (r != QUIC_RECEIVE_OK)
        return r;
      break;

    case QUIC_PACKET_TYPE_1RTT:
      if (ctx->key_update == NULL || !ctx->key_update->initialized)
        return QUIC_RECEIVE_ERROR_NO_KEYS;
      r = receive_1rtt_packet (
          ctx, packet, packet_len, pn_offset, largest_pn, result);
      if (r != QUIC_RECEIVE_OK)
        return r;
      break;

    default:
      return QUIC_RECEIVE_ERROR_HEADER;
    }


  result->consumed = packet_len;


  update_largest_pn (ctx, space, result->packet_number);

  return QUIC_RECEIVE_OK;
}
