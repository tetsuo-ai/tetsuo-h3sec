/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICFrame.h"
#include "quic/SocketQUICVarInt.h"
#include "core/SocketUTF8.h"

#include <string.h>


static int
validate_utf8_reason (const char *reason, size_t *out_len)
{
  if (!reason)
    {
      *out_len = 0;
      return 1;
    }


  *out_len = strnlen (reason, QUIC_REASON_MAX_LENGTH + 1);
  if (*out_len > QUIC_REASON_MAX_LENGTH)
    return 0;

  if (*out_len > 0
      && SocketUTF8_validate ((const unsigned char *)reason, *out_len)
             != UTF8_VALID)
    return 0;
  return 1;
}


static size_t
encode_connection_close_common (uint8_t frame_type_byte,
                                uint64_t error_code,
                                const uint64_t *frame_type_ptr,
                                const char *reason,
                                uint8_t *out,
                                size_t out_len)
{
  if (!out || out_len == 0)
    return 0;


  size_t reason_len;
  if (!validate_utf8_reason (reason, &reason_len))
    return 0;


  size_t type_len = QUIC_FRAME_TYPE_SIZE;
  size_t error_code_len = SocketQUICVarInt_size (error_code);
  size_t frame_type_len
      = frame_type_ptr ? SocketQUICVarInt_size (*frame_type_ptr) : 0;
  size_t reason_len_size = SocketQUICVarInt_size (reason_len);

  if (!VALIDATE_VARINT_SIZES (error_code_len, reason_len_size))
    return 0;

  if (frame_type_ptr && !VALIDATE_VARINT_SIZES (frame_type_len))
    return 0;


  size_t fixed_size
      = type_len + error_code_len + frame_type_len + reason_len_size;
  if (reason_len > SIZE_MAX - fixed_size)
    return 0;

  size_t total_len = fixed_size + reason_len;

  if (out_len < total_len)
    return 0;

  size_t pos = 0;


  out[pos++] = frame_type_byte;


  if (!encode_varint_field (error_code, out, &pos, out_len))
    return 0;


  if (frame_type_ptr)
    {
      if (!encode_varint_field (*frame_type_ptr, out, &pos, out_len))
        return 0;
    }


  if (!encode_varint_field (reason_len, out, &pos, out_len))
    return 0;


  if (reason_len > 0)
    {
      memcpy (out + pos, reason, reason_len);
      pos += reason_len;
    }

  return pos;
}


size_t
SocketQUICFrame_encode_connection_close_transport (uint64_t error_code,
                                                   uint64_t frame_type,
                                                   const char *reason,
                                                   uint8_t *out,
                                                   size_t out_len)
{
  return encode_connection_close_common (QUIC_FRAME_CONNECTION_CLOSE,
                                         error_code,
                                         &frame_type,
                                         reason,
                                         out,
                                         out_len);
}


size_t
SocketQUICFrame_encode_connection_close_app (uint64_t error_code,
                                             const char *reason,
                                             uint8_t *out,
                                             size_t out_len)
{
  return encode_connection_close_common (
      QUIC_FRAME_CONNECTION_CLOSE_APP, error_code, NULL, reason, out, out_len);
}
