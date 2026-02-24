/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICFrame.h"
#include <string.h>


static size_t
encode_path_frame (uint8_t frame_type,
                   const uint8_t data[QUIC_PATH_DATA_SIZE],
                   uint8_t *out,
                   size_t out_size)
{
  if (!data || !out)
    return 0;

  if (out_size < QUIC_PATH_FRAME_SIZE)
    return 0;


  out[0] = frame_type;


  memcpy (out + 1, data, QUIC_PATH_DATA_SIZE);

  return QUIC_PATH_FRAME_SIZE;
}


static int
decode_path_frame (uint8_t expected_type,
                   const uint8_t *in,
                   size_t len,
                   uint8_t data[QUIC_PATH_DATA_SIZE])
{
  if (!in || !data || len < QUIC_PATH_FRAME_SIZE)
    return -1;


  if (in[0] != expected_type)
    return -1;


  memcpy (data, in + 1, QUIC_PATH_DATA_SIZE);

  return QUIC_PATH_FRAME_SIZE;
}

size_t
SocketQUICFrame_encode_path_challenge (const uint8_t data[QUIC_PATH_DATA_SIZE],
                                       uint8_t *out,
                                       size_t out_size)
{
  return encode_path_frame (QUIC_FRAME_PATH_CHALLENGE, data, out, out_size);
}

size_t
SocketQUICFrame_encode_path_response (const uint8_t data[QUIC_PATH_DATA_SIZE],
                                      uint8_t *out,
                                      size_t out_size)
{
  return encode_path_frame (QUIC_FRAME_PATH_RESPONSE, data, out, out_size);
}

int
SocketQUICFrame_decode_path_challenge (const uint8_t *in,
                                       size_t len,
                                       uint8_t data[QUIC_PATH_DATA_SIZE])
{
  return decode_path_frame (QUIC_FRAME_PATH_CHALLENGE, in, len, data);
}

int
SocketQUICFrame_decode_path_response (const uint8_t *in,
                                      size_t len,
                                      uint8_t data[QUIC_PATH_DATA_SIZE])
{
  return decode_path_frame (QUIC_FRAME_PATH_RESPONSE, in, len, data);
}
