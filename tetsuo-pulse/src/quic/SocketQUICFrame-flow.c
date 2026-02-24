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
SocketQUICFrame_encode_max_data (uint64_t max_data,
                                 uint8_t *out,
                                 size_t out_size)
{
  if (!out)
    return 0;


  size_t type_len = QUIC_FRAME_TYPE_SIZE;
  size_t max_data_len = SocketQUICVarInt_size (max_data);

  if (!VALIDATE_VARINT_SIZES (max_data_len))
    return 0;

  size_t total_len = type_len + max_data_len;

  if (out_size < total_len)
    return 0;

  size_t pos = 0;


  out[pos++] = QUIC_FRAME_MAX_DATA;


  if (!encode_varint_field (max_data, out, &pos, out_size))
    return 0;

  return pos;
}

size_t
SocketQUICFrame_encode_max_stream_data (uint64_t stream_id,
                                        uint64_t max_data,
                                        uint8_t *out,
                                        size_t out_size)
{
  if (!out)
    return 0;


  size_t type_len = QUIC_FRAME_TYPE_SIZE;
  size_t stream_id_len = SocketQUICVarInt_size (stream_id);
  size_t max_data_len = SocketQUICVarInt_size (max_data);

  if (!VALIDATE_VARINT_SIZES (stream_id_len, max_data_len))
    return 0;

  size_t total_len = type_len + stream_id_len + max_data_len;

  if (out_size < total_len)
    return 0;

  size_t pos = 0;


  out[pos++] = QUIC_FRAME_MAX_STREAM_DATA;


  if (!encode_varint_field (stream_id, out, &pos, out_size))
    return 0;


  if (!encode_varint_field (max_data, out, &pos, out_size))
    return 0;

  return pos;
}

size_t
SocketQUICFrame_encode_max_streams (int bidirectional,
                                    uint64_t max_streams,
                                    uint8_t *out,
                                    size_t out_size)
{
  if (!out)
    return 0;


  size_t type_len = QUIC_FRAME_TYPE_SIZE;
  size_t max_streams_len = SocketQUICVarInt_size (max_streams);

  if (!VALIDATE_VARINT_SIZES (max_streams_len))
    return 0;

  size_t total_len = type_len + max_streams_len;

  if (out_size < total_len)
    return 0;

  size_t pos = 0;


  out[pos++] = bidirectional ? QUIC_FRAME_MAX_STREAMS_BIDI
                             : QUIC_FRAME_MAX_STREAMS_UNI;


  if (!encode_varint_field (max_streams, out, &pos, out_size))
    return 0;

  return pos;
}


size_t
SocketQUICFrame_encode_data_blocked (uint64_t max_data,
                                     uint8_t *out,
                                     size_t out_size)
{
  if (!out)
    return 0;


  size_t type_len = QUIC_FRAME_TYPE_SIZE;
  size_t max_data_len = SocketQUICVarInt_size (max_data);

  if (!VALIDATE_VARINT_SIZES (max_data_len))
    return 0;

  size_t total_len = type_len + max_data_len;

  if (out_size < total_len)
    return 0;

  size_t pos = 0;


  out[pos++] = QUIC_FRAME_DATA_BLOCKED;


  if (!encode_varint_field (max_data, out, &pos, out_size))
    return 0;

  return pos;
}


size_t
SocketQUICFrame_encode_stream_data_blocked (uint64_t stream_id,
                                            uint64_t max_data,
                                            uint8_t *out,
                                            size_t out_size)
{
  if (!out)
    return 0;


  size_t type_len = QUIC_FRAME_TYPE_SIZE;
  size_t stream_id_len = SocketQUICVarInt_size (stream_id);
  size_t max_data_len = SocketQUICVarInt_size (max_data);

  if (!VALIDATE_VARINT_SIZES (stream_id_len, max_data_len))
    return 0;

  size_t total_len = type_len + stream_id_len + max_data_len;

  if (out_size < total_len)
    return 0;

  size_t pos = 0;


  out[pos++] = QUIC_FRAME_STREAM_DATA_BLOCKED;


  if (!encode_varint_field (stream_id, out, &pos, out_size))
    return 0;


  if (!encode_varint_field (max_data, out, &pos, out_size))
    return 0;

  return pos;
}


size_t
SocketQUICFrame_encode_streams_blocked (int bidirectional,
                                        uint64_t max_streams,
                                        uint8_t *out,
                                        size_t out_size)
{
  if (!out)
    return 0;


  size_t type_len = QUIC_FRAME_TYPE_SIZE;
  size_t max_streams_len = SocketQUICVarInt_size (max_streams);

  if (!VALIDATE_VARINT_SIZES (max_streams_len))
    return 0;

  size_t total_len = type_len + max_streams_len;

  if (out_size < total_len)
    return 0;

  size_t pos = 0;


  out[pos++] = bidirectional ? QUIC_FRAME_STREAMS_BLOCKED_BIDI
                             : QUIC_FRAME_STREAMS_BLOCKED_UNI;


  if (!encode_varint_field (max_streams, out, &pos, out_size))
    return 0;

  return pos;
}
