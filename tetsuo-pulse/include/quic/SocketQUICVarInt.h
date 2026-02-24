/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICVARINT_INCLUDED
#define SOCKETQUICVARINT_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "core/Except.h"


#define SOCKETQUICVARINT_MAX ((uint64_t)4611686018427387903ULL)


#define SOCKETQUICVARINT_MAX_SIZE 8


#define SOCKETQUICVARINT_MIN_2BYTE 0x40


extern const Except_T SocketQUICVarInt_Error;


typedef enum
{
  QUIC_VARINT_OK = 0,
  QUIC_VARINT_INCOMPLETE,
  QUIC_VARINT_ERROR_OVERFLOW,
  QUIC_VARINT_ERROR_BUFFER,
  QUIC_VARINT_ERROR_NULL
} SocketQUICVarInt_Result;


extern SocketQUICVarInt_Result SocketQUICVarInt_decode (const uint8_t *data,
                                                        size_t len,
                                                        uint64_t *value,
                                                        size_t *consumed);


extern size_t
SocketQUICVarInt_encode (uint64_t value, uint8_t *output, size_t output_size);


extern size_t SocketQUICVarInt_size (uint64_t value);


extern const char *
SocketQUICVarInt_result_string (SocketQUICVarInt_Result result);


static inline int
encode_varint_field (uint64_t value, uint8_t *out, size_t *pos, size_t out_size)
{
  size_t encoded = SocketQUICVarInt_encode (value, out + *pos, out_size - *pos);
  if (encoded == 0)
    return 0;
  *pos += encoded;
  return 1;
}


#define VALIDATE_VARINT_SIZES(...)                                  \
  ({                                                                \
    const size_t sizes[] = { __VA_ARGS__ };                         \
    int valid = 1;                                                  \
    for (size_t i = 0; i < sizeof (sizes) / sizeof (sizes[0]); i++) \
      {                                                             \
        if (sizes[i] == 0)                                          \
          {                                                         \
            valid = 0;                                              \
            break;                                                  \
          }                                                         \
      }                                                             \
    valid;                                                          \
  })


#endif
