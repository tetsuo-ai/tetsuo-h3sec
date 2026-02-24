/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICFrame.h"
#include "quic/SocketQUICVarInt.h"
#include "quic/SocketQUICConnectionID.h"

#include <string.h>


size_t
SocketQUICFrame_encode_new_connection_id (uint64_t sequence,
                                          uint64_t retire_prior_to,
                                          uint8_t cid_length,
                                          const uint8_t *cid,
                                          const uint8_t reset_token[16],
                                          uint8_t *out,
                                          size_t out_size)
{
  if (!out || !cid || !reset_token)
    return 0;


  if (retire_prior_to > sequence)
    return 0;


  if (cid_length < 1 || cid_length > 20)
    return 0;

  size_t pos = 0;


  size_t type_len = SocketQUICVarInt_size (QUIC_FRAME_NEW_CONNECTION_ID);
  size_t seq_len = SocketQUICVarInt_size (sequence);
  size_t retire_len = SocketQUICVarInt_size (retire_prior_to);
  size_t total_len = type_len + seq_len + retire_len + 1 + cid_length
                     + QUIC_STATELESS_RESET_TOKEN_LEN;

  if (out_size < total_len)
    return 0;


  if (!encode_varint_field (QUIC_FRAME_NEW_CONNECTION_ID, out, &pos, out_size))
    return 0;


  if (!encode_varint_field (sequence, out, &pos, out_size))
    return 0;


  if (!encode_varint_field (retire_prior_to, out, &pos, out_size))
    return 0;


  out[pos++] = cid_length;


  memcpy (out + pos, cid, cid_length);
  pos += cid_length;


  memcpy (out + pos, reset_token, QUIC_STATELESS_RESET_TOKEN_LEN);
  pos += QUIC_STATELESS_RESET_TOKEN_LEN;

  return pos;
}


size_t
SocketQUICFrame_encode_retire_connection_id (uint64_t sequence,
                                             uint8_t *out,
                                             size_t out_size)
{
  if (!out)
    return 0;

  size_t pos = 0;


  size_t type_len = SocketQUICVarInt_size (QUIC_FRAME_RETIRE_CONNECTION_ID);
  size_t seq_len = SocketQUICVarInt_size (sequence);
  size_t total_len = type_len + seq_len;

  if (out_size < total_len)
    return 0;


  if (!encode_varint_field (
          QUIC_FRAME_RETIRE_CONNECTION_ID, out, &pos, out_size))
    return 0;


  if (!encode_varint_field (sequence, out, &pos, out_size))
    return 0;

  return pos;
}
