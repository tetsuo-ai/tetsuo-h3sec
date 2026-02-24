/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICFrame.h"
#include "quic/SocketQUICVarInt.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

size_t
SocketQUICFrame_encode_crypto (uint64_t offset,
                               const uint8_t *data,
                               size_t len,
                               uint8_t *out,
                               size_t out_len)
{
  size_t pos;

  if (!out || out_len == 0)
    return 0;


  if (!data && len > 0)
    return 0;


  size_t type_len = QUIC_FRAME_TYPE_SIZE;
  size_t offset_len = SocketQUICVarInt_size (offset);
  size_t length_len = SocketQUICVarInt_size (len);

  if (!VALIDATE_VARINT_SIZES (offset_len, length_len))
    return 0;


  size_t header_size = type_len + offset_len + length_len;
  if (len > SIZE_MAX - header_size)
    return 0;

  size_t total_len = header_size + len;

  if (total_len > out_len)
    return 0;

  pos = 0;


  out[pos++] = QUIC_FRAME_CRYPTO;


  if (!encode_varint_field (offset, out, &pos, out_len))
    return 0;


  if (!encode_varint_field (len, out, &pos, out_len))
    return 0;


  if (len > 0 && data)
    {
      memcpy (out + pos, data, len);
      pos += len;
    }

  return pos;
}

ssize_t
SocketQUICFrame_decode_crypto (const uint8_t *data,
                               size_t len,
                               SocketQUICFrameCrypto_T *frame)
{
  if (!data || !frame || len == 0)
    return -(ssize_t)QUIC_FRAME_ERROR_NULL;


  if (data[0] != QUIC_FRAME_CRYPTO)
    return -(ssize_t)QUIC_FRAME_ERROR_TYPE;


  SocketQUICFrame_T full_frame;
  size_t consumed;

  SocketQUICFrame_Result res
      = SocketQUICFrame_parse (data, len, &full_frame, &consumed);

  if (res != QUIC_FRAME_OK)
    return -(ssize_t)res;


  *frame = full_frame.data.crypto;

  return (ssize_t)consumed;
}
