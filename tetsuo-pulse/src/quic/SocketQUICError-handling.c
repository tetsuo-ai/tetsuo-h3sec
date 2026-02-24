/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICError.h"
#include "quic/SocketQUICConnection.h"
#include "quic/SocketQUICFrame.h"
#include "quic/SocketQUICStream.h"
#include "quic/SocketQUICVarInt.h"

#include <stdint.h>
#include <string.h>


#define VALIDATE_FRAME_PARAMS(obj, out) \
  do                                    \
    {                                   \
      if (!(obj) || !(out))             \
        return 0;                       \
    }                                   \
  while (0)


static inline int
validate_frame_buffer (const uint8_t *out, size_t out_len, size_t min_size)
{
  return out != NULL && out_len >= min_size;
}

int
SocketQUIC_error_is_connection_fatal (uint64_t code)
{
  if (SocketQUIC_is_transport_error (code))
    return 1;


  if (QUIC_IS_CRYPTO_ERROR (code))
    return 1;


  if (code >= QUIC_APPLICATION_ERROR_BASE)
    return 1;


  return 0;
}


static inline int
validate_connection_close_params (SocketQUICConnection_T conn,
                                  const uint8_t *out,
                                  const char *reason,
                                  size_t *reason_len)
{
  if (!conn || !out)
    return 0;


  if (!reason && *reason_len != 0)
    return 0;


  if (*reason_len > QUIC_MAX_REASON_LENGTH)
    *reason_len = QUIC_MAX_REASON_LENGTH;

  return 1;
}


static inline size_t
calculate_connection_close_size (int is_app_error, size_t reason_len)
{
  size_t base_size = is_app_error
                         ? QUIC_FRAME_MIN_SIZE_CONNECTION_CLOSE_APP
                         : QUIC_FRAME_MIN_SIZE_CONNECTION_CLOSE_TRANSPORT;


  if (reason_len > SIZE_MAX - base_size)
    return 0;

  return base_size + reason_len;
}


static inline int
encode_connection_close_header (uint64_t frame_type,
                                uint64_t code,
                                int is_app_error,
                                uint8_t *out,
                                size_t *offset,
                                size_t out_len)
{
  if (!encode_varint_field (frame_type, out, offset, out_len))
    return 0;


  if (!encode_varint_field (code, out, offset, out_len))
    return 0;


  if (!is_app_error)
    {
      if (!encode_varint_field (0, out, offset, out_len))
        return 0;
    }

  return 1;
}


static inline int
encode_reason_phrase (const char *reason,
                      size_t reason_len,
                      uint8_t *out,
                      size_t *offset,
                      size_t out_len)
{
  if (!encode_varint_field (reason_len, out, offset, out_len))
    return 0;


  if (reason_len > 0)
    {
      if (*offset > out_len || reason_len > out_len - *offset)
        return 0;

      memcpy (out + *offset, reason, reason_len);
      *offset += reason_len;
    }

  return 1;
}

size_t
SocketQUIC_send_connection_close (SocketQUICConnection_T conn,
                                  uint64_t code,
                                  const char *reason,
                                  size_t reason_len,
                                  uint8_t *out,
                                  size_t out_len)
{
  size_t offset;
  uint64_t frame_type;
  int is_app_error;
  size_t min_size;


  if (!validate_connection_close_params (conn, out, reason, &reason_len))
    return 0;


  is_app_error = (code >= QUIC_APPLICATION_ERROR_BASE)
                 || (code == QUIC_APPLICATION_ERROR);


  frame_type = is_app_error ? QUIC_FRAME_CONNECTION_CLOSE_APP
                            : QUIC_FRAME_CONNECTION_CLOSE;


  min_size = calculate_connection_close_size (is_app_error, reason_len);
  if (min_size == 0 || out_len < min_size)
    return 0;

  offset = 0;


  if (!encode_connection_close_header (
          frame_type, code, is_app_error, out, &offset, out_len))
    return 0;


  if (!encode_reason_phrase (reason, reason_len, out, &offset, out_len))
    return 0;

  return offset;
}

size_t
SocketQUIC_send_stream_reset (SocketQUICStream_T stream,
                              uint64_t code,
                              uint64_t final_size,
                              uint8_t *out,
                              size_t out_len)
{
  size_t offset;
  uint64_t stream_id;

  VALIDATE_FRAME_PARAMS (stream, out);

  stream_id = SocketQUICStream_get_id (stream);


  if (!validate_frame_buffer (out, out_len, QUIC_FRAME_MIN_SIZE_RESET_STREAM))
    return 0;

  offset = 0;


  if (!encode_varint_field (QUIC_FRAME_RESET_STREAM, out, &offset, out_len))
    return 0;


  if (!encode_varint_field (stream_id, out, &offset, out_len))
    return 0;


  if (!encode_varint_field (code, out, &offset, out_len))
    return 0;


  if (!encode_varint_field (final_size, out, &offset, out_len))
    return 0;

  return offset;
}

size_t
SocketQUIC_send_stop_sending (SocketQUICStream_T stream,
                              uint64_t code,
                              uint8_t *out,
                              size_t out_len)
{
  size_t offset;
  uint64_t stream_id;

  VALIDATE_FRAME_PARAMS (stream, out);

  stream_id = SocketQUICStream_get_id (stream);


  if (!validate_frame_buffer (out, out_len, QUIC_FRAME_MIN_SIZE_STOP_SENDING))
    return 0;

  offset = 0;


  if (!encode_varint_field (QUIC_FRAME_STOP_SENDING, out, &offset, out_len))
    return 0;


  if (!encode_varint_field (stream_id, out, &offset, out_len))
    return 0;


  if (!encode_varint_field (code, out, &offset, out_len))
    return 0;

  return offset;
}
