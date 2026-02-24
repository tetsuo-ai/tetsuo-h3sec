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

size_t
SocketQUICFrame_encode_new_token (const uint8_t *token,
                                  size_t token_len,
                                  uint8_t *out,
                                  size_t out_len)
{
  size_t pos;


  if (!out)
    return 0;


  if (!token && token_len > 0)
    return 0;


  if (token_len == 0)
    return 0;


  size_t type_len = QUIC_FRAME_TYPE_SIZE;
  size_t token_len_varint = SocketQUICVarInt_size (token_len);

  if (!VALIDATE_VARINT_SIZES (token_len_varint))
    return 0;


  if (token_len > SIZE_MAX - (type_len + token_len_varint))
    return 0;

  size_t total_len = type_len + token_len_varint + token_len;

  if (out_len < total_len)
    return 0;

  pos = 0;


  out[pos++] = QUIC_FRAME_NEW_TOKEN;


  if (!encode_varint_field (token_len, out, &pos, out_len))
    return 0;


  memcpy (out + pos, token, token_len);
  pos += token_len;

  return pos;
}

int
SocketQUICFrame_decode_new_token (const uint8_t *data,
                                  size_t len,
                                  uint8_t *token_out,
                                  size_t *token_len)
{
  SocketQUICFrame_T frame;
  size_t consumed;


  if (!data || !token_out || !token_len || len == 0)
    return -1;


  if (data[0] != QUIC_FRAME_NEW_TOKEN)
    return -1;


  SocketQUICFrame_Result res
      = SocketQUICFrame_parse (data, len, &frame, &consumed);

  if (res != QUIC_FRAME_OK)
    return -1;


  if (frame.type != QUIC_FRAME_NEW_TOKEN)
    return -1;


  if (frame.data.new_token.token_length > *token_len)
    return -1;


  *token_len = (size_t)frame.data.new_token.token_length;
  memcpy (token_out, frame.data.new_token.token, *token_len);

  return 0;
}
