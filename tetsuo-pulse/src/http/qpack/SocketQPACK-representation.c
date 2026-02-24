/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <string.h>

#include "http/qpack/SocketQPACK-private.h"
#include "http/qpack/SocketQPACK.h"

#include "core/SocketUtil.h"
#include "http/SocketHPACK.h"


#define QPACK_INDEXED_FIELD_MASK 0x80


#define QPACK_INDEXED_FIELD_STATIC_BIT 0x40


#define QPACK_INDEXED_FIELD_PREFIX 6


#define QPACK_STATIC_TABLE_MAX_INDEX 98

SocketQPACK_Result
SocketQPACK_encode_indexed_field (unsigned char *output,
                                  size_t output_size,
                                  uint64_t index,
                                  int is_static,
                                  size_t *bytes_written)
{
  size_t encoded_len;


  if (output == NULL || bytes_written == NULL)
    return QPACK_ERR_NULL_PARAM;

  *bytes_written = 0;

  if (output_size == 0)
    return QPACK_ERR_TABLE_SIZE;


  if (is_static && index > QPACK_STATIC_TABLE_MAX_INDEX)
    return QPACK_ERR_INVALID_INDEX;


  encoded_len = SocketHPACK_int_encode (
      index, QPACK_INDEXED_FIELD_PREFIX, output, output_size);
  if (encoded_len == 0)
    return QPACK_ERR_INTEGER;


  output[0] |= QPACK_INDEXED_FIELD_MASK;
  if (is_static)
    output[0] |= QPACK_INDEXED_FIELD_STATIC_BIT;
  else
    output[0] &= ~QPACK_INDEXED_FIELD_STATIC_BIT;

  *bytes_written = encoded_len;
  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_decode_indexed_field (const unsigned char *input,
                                  size_t input_len,
                                  uint64_t *index,
                                  int *is_static,
                                  size_t *bytes_consumed)
{
  size_t consumed;
  SocketHPACK_Result hpack_result;


  if (index == NULL || is_static == NULL || bytes_consumed == NULL)
    return QPACK_ERR_NULL_PARAM;

  *bytes_consumed = 0;
  *index = 0;
  *is_static = 0;

  if (input_len == 0)
    return QPACK_INCOMPLETE;

  if (input == NULL)
    return QPACK_ERR_NULL_PARAM;


  if ((input[0] & QPACK_INDEXED_FIELD_MASK) != QPACK_INDEXED_FIELD_MASK)
    return QPACK_ERR_INTERNAL;


  *is_static = (input[0] & QPACK_INDEXED_FIELD_STATIC_BIT) ? 1 : 0;


  hpack_result = SocketHPACK_int_decode (
      input, input_len, QPACK_INDEXED_FIELD_PREFIX, index, &consumed);

  if (hpack_result == HPACK_INCOMPLETE)
    return QPACK_INCOMPLETE;
  if (hpack_result != HPACK_OK)
    return QPACK_ERR_INTEGER;


  if (*is_static && *index > QPACK_STATIC_TABLE_MAX_INDEX)
    return QPACK_ERR_INVALID_INDEX;

  *bytes_consumed = consumed;
  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_resolve_indexed_field (uint64_t index,
                                   int is_static,
                                   uint64_t base,
                                   uint64_t dropped_count,
                                   uint64_t *abs_index)
{
  SocketQPACK_Result result;


  if (abs_index == NULL)
    return QPACK_ERR_NULL_PARAM;

  if (is_static)
    {
      if (index > QPACK_STATIC_TABLE_MAX_INDEX)
        return QPACK_ERR_INVALID_INDEX;


      *abs_index = index;
      return QPACK_OK;
    }


  result = SocketQPACK_relative_to_abs_field (base, index, abs_index);
  if (result != QPACK_OK)
    return result;


  if (*abs_index < dropped_count)
    return QPACK_ERR_EVICTED_INDEX;

  return QPACK_OK;
}

int
SocketQPACK_is_indexed_field_line (unsigned char byte)
{
  return (byte & QPACK_INDEXED_FIELD_MASK) == QPACK_INDEXED_FIELD_MASK;
}
