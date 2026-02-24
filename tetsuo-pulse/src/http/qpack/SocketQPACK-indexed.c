/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <string.h>

#include "http/qpack/SocketQPACK-private.h"
#include "http/qpack/SocketQPACK.h"

#include "core/SocketSecurity.h"
#include "core/SocketUtil.h"
#include "http/SocketHPACK.h"


#define QPACK_INDEXED_POSTBASE_PATTERN 0x10


#define QPACK_INDEXED_POSTBASE_MASK 0xF0


#define QPACK_INDEXED_POSTBASE_PREFIX 4

SocketQPACK_Result
SocketQPACK_encode_indexed_postbase (uint64_t post_base_index,
                                     unsigned char *output,
                                     size_t output_size,
                                     size_t *bytes_written)
{
  size_t encoded_len;


  if (output == NULL || bytes_written == NULL)
    return QPACK_ERR_NULL_PARAM;

  *bytes_written = 0;

  if (output_size == 0)
    return QPACK_ERR_TABLE_SIZE;


  encoded_len = SocketHPACK_int_encode (
      post_base_index, QPACK_INDEXED_POSTBASE_PREFIX, output, output_size);
  if (encoded_len == 0)
    return QPACK_ERR_INTEGER;


  output[0] = (output[0] & ~QPACK_INDEXED_POSTBASE_MASK)
              | QPACK_INDEXED_POSTBASE_PATTERN;

  *bytes_written = encoded_len;
  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_decode_indexed_postbase (const unsigned char *input,
                                     size_t input_len,
                                     uint64_t *post_base_index,
                                     size_t *bytes_consumed)
{
  SocketHPACK_Result hpack_result;


  if (post_base_index == NULL || bytes_consumed == NULL)
    return QPACK_ERR_NULL_PARAM;

  *post_base_index = 0;
  *bytes_consumed = 0;

  if (input_len == 0)
    return QPACK_INCOMPLETE;

  if (input == NULL)
    return QPACK_ERR_NULL_PARAM;


  if ((input[0] & QPACK_INDEXED_POSTBASE_MASK)
      != QPACK_INDEXED_POSTBASE_PATTERN)
    return QPACK_ERR_INVALID_INDEX;


  hpack_result = SocketHPACK_int_decode (input,
                                         input_len,
                                         QPACK_INDEXED_POSTBASE_PREFIX,
                                         post_base_index,
                                         bytes_consumed);

  if (hpack_result == HPACK_INCOMPLETE)
    return QPACK_INCOMPLETE;

  if (hpack_result != HPACK_OK)
    return QPACK_ERR_INTEGER;

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_validate_indexed_postbase (uint64_t base,
                                       uint64_t insert_count,
                                       uint64_t post_base_index)
{
  return SocketQPACK_is_valid_postbase (base, insert_count, post_base_index);
}

SocketQPACK_Result
SocketQPACK_indexed_postbase_to_absolute (uint64_t base,
                                          uint64_t post_base_index,
                                          uint64_t *absolute_index)
{
  return SocketQPACK_postbase_to_abs (base, post_base_index, absolute_index);
}

SocketQPACK_Result
SocketQPACK_lookup_indexed_postbase (SocketQPACK_Table_T table,
                                     uint64_t base,
                                     uint64_t post_base_index,
                                     const char **name,
                                     size_t *name_len,
                                     const char **value,
                                     size_t *value_len)
{
  SocketQPACK_Result result;
  uint64_t insert_count;
  uint64_t absolute_index;


  if (table == NULL)
    return QPACK_ERR_NULL_PARAM;

  if (name == NULL || name_len == NULL || value == NULL || value_len == NULL)
    return QPACK_ERR_NULL_PARAM;


  insert_count = SocketQPACK_Table_insert_count (table);


  result = SocketQPACK_validate_indexed_postbase (
      base, insert_count, post_base_index);
  if (result != QPACK_OK)
    return result;


  result = SocketQPACK_indexed_postbase_to_absolute (
      base, post_base_index, &absolute_index);
  if (result != QPACK_OK)
    return result;


  return SocketQPACK_Table_get (
      table, absolute_index, name, name_len, value, value_len);
}

bool
SocketQPACK_is_indexed_postbase (uint8_t first_byte)
{
  return (first_byte & QPACK_INDEXED_POSTBASE_MASK)
         == QPACK_INDEXED_POSTBASE_PATTERN;
}
