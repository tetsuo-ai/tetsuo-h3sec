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

bool
SocketQPACK_is_literal_field_literal_name (uint8_t first_byte)
{
  return (first_byte & QPACK_FIELD_LITERAL_LITERAL_MASK)
         == QPACK_FIELD_LITERAL_LITERAL_PATTERN;
}

SocketQPACK_Result
SocketQPACK_encode_literal_field_literal_name (unsigned char *output,
                                               size_t output_size,
                                               const unsigned char *name,
                                               size_t name_len,
                                               bool name_huffman,
                                               const unsigned char *value,
                                               size_t value_len,
                                               bool value_huffman,
                                               bool never_indexed,
                                               size_t *bytes_written)
{
  size_t offset = 0;
  size_t name_encoded_len;
  size_t value_encoded_len;
  bool actually_huffman_name = false;
  bool actually_huffman_value = false;
  size_t prefix_len;
  unsigned char first_byte;


  if (output == NULL || bytes_written == NULL)
    return QPACK_ERR_NULL_PARAM;

  if ((name == NULL && name_len > 0) || (value == NULL && value_len > 0))
    return QPACK_ERR_NULL_PARAM;

  *bytes_written = 0;

  if (output_size == 0)
    return QPACK_ERR_TABLE_SIZE;


  if (name_huffman && name_len > 0)
    {
      name_encoded_len = SocketHPACK_huffman_encoded_size (name, name_len);
      if (name_encoded_len < name_len)
        actually_huffman_name = true;
      else
        name_encoded_len = name_len;
    }
  else
    {
      name_encoded_len = name_len;
    }


  if (value_huffman && value_len > 0)
    {
      value_encoded_len = SocketHPACK_huffman_encoded_size (value, value_len);
      if (value_encoded_len < value_len)
        actually_huffman_value = true;
      else
        value_encoded_len = value_len;
    }
  else
    {
      value_encoded_len = value_len;
    }


  prefix_len = SocketHPACK_int_encode (name_encoded_len,
                                       QPACK_FIELD_LITERAL_NAME_PREFIX,
                                       output + offset,
                                       output_size - offset);
  if (prefix_len == 0)
    return QPACK_ERR_INTEGER;


  first_byte = QPACK_FIELD_LITERAL_LITERAL_PATTERN;

  if (never_indexed)
    first_byte |= QPACK_FIELD_LITERAL_NEVER_INDEX;

  if (actually_huffman_name)
    first_byte |= QPACK_FIELD_LITERAL_NAME_HUFFMAN;


  output[offset]
      = (output[offset] & QPACK_FIELD_LITERAL_NAME_PREFIX_MASK) | first_byte;

  offset += prefix_len;


  if (actually_huffman_name)
    {
      if (offset + name_encoded_len > output_size)
        return QPACK_ERR_TABLE_SIZE;
      ssize_t huff_result = SocketHPACK_huffman_encode (
          name, name_len, output + offset, output_size - offset);
      if (huff_result < 0)
        return QPACK_ERR_HUFFMAN;
      offset += (size_t)huff_result;
    }
  else
    {
      if (offset + name_len > output_size)
        return QPACK_ERR_TABLE_SIZE;
      if (name_len > 0)
        memcpy (output + offset, name, name_len);
      offset += name_len;
    }


  if (offset >= output_size)
    return QPACK_ERR_TABLE_SIZE;

  prefix_len = SocketHPACK_int_encode (value_encoded_len,
                                       QPACK_FIELD_LITERAL_VALUE_PREFIX,
                                       output + offset,
                                       output_size - offset);
  if (prefix_len == 0)
    return QPACK_ERR_INTEGER;


  if (actually_huffman_value)
    output[offset] |= QPACK_FIELD_LITERAL_VALUE_HUFFMAN;
  else
    output[offset] &= ~QPACK_FIELD_LITERAL_VALUE_HUFFMAN;

  offset += prefix_len;


  if (actually_huffman_value)
    {
      if (offset + value_encoded_len > output_size)
        return QPACK_ERR_TABLE_SIZE;
      ssize_t huff_result = SocketHPACK_huffman_encode (
          value, value_len, output + offset, output_size - offset);
      if (huff_result < 0)
        return QPACK_ERR_HUFFMAN;
      offset += (size_t)huff_result;
    }
  else
    {
      if (offset + value_len > output_size)
        return QPACK_ERR_TABLE_SIZE;
      if (value_len > 0)
        memcpy (output + offset, value, value_len);
      offset += value_len;
    }

  *bytes_written = offset;
  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_decode_literal_field_literal_name (const unsigned char *input,
                                               size_t input_len,
                                               unsigned char *name_out,
                                               size_t name_out_size,
                                               size_t *name_len,
                                               unsigned char *value_out,
                                               size_t value_out_size,
                                               size_t *value_len,
                                               bool *never_indexed,
                                               size_t *bytes_consumed)
{
  size_t offset = 0;
  uint64_t name_wire_len;
  uint64_t value_wire_len;
  size_t consumed;
  bool name_huffman;
  bool value_huffman;
  SocketHPACK_Result hpack_result;


  if (bytes_consumed == NULL)
    return QPACK_ERR_NULL_PARAM;

  *bytes_consumed = 0;

  if (name_out == NULL || value_out == NULL)
    return QPACK_ERR_NULL_PARAM;

  if (name_len == NULL || value_len == NULL || never_indexed == NULL)
    return QPACK_ERR_NULL_PARAM;

  *name_len = 0;
  *value_len = 0;
  *never_indexed = false;

  if (input_len == 0)
    return QPACK_INCOMPLETE;

  if (input == NULL)
    return QPACK_ERR_NULL_PARAM;


  if (!SocketQPACK_is_literal_field_literal_name (input[0]))
    return QPACK_ERR_DECOMPRESSION;


  *never_indexed = (input[0] & QPACK_FIELD_LITERAL_NEVER_INDEX) != 0;


  name_huffman = (input[0] & QPACK_FIELD_LITERAL_NAME_HUFFMAN) != 0;


  hpack_result = SocketHPACK_int_decode (input + offset,
                                         input_len - offset,
                                         QPACK_FIELD_LITERAL_NAME_PREFIX,
                                         &name_wire_len,
                                         &consumed);
  if (hpack_result == HPACK_INCOMPLETE)
    return QPACK_INCOMPLETE;
  if (hpack_result != HPACK_OK)
    return QPACK_ERR_INTEGER;

  offset += consumed;


  if (offset + name_wire_len > input_len)
    return QPACK_INCOMPLETE;


  if (name_huffman)
    {
      ssize_t decoded_len = SocketHPACK_huffman_decode (
          input + offset, (size_t)name_wire_len, name_out, name_out_size);
      if (decoded_len < 0)
        return QPACK_ERR_HUFFMAN;
      *name_len = (size_t)decoded_len;
    }
  else
    {
      if (name_wire_len > name_out_size)
        return QPACK_ERR_HEADER_SIZE;
      if (name_wire_len > 0)
        memcpy (name_out, input + offset, (size_t)name_wire_len);
      *name_len = (size_t)name_wire_len;
    }

  offset += (size_t)name_wire_len;


  if (offset >= input_len)
    return QPACK_INCOMPLETE;


  value_huffman = (input[offset] & QPACK_FIELD_LITERAL_VALUE_HUFFMAN) != 0;


  hpack_result = SocketHPACK_int_decode (input + offset,
                                         input_len - offset,
                                         QPACK_FIELD_LITERAL_VALUE_PREFIX,
                                         &value_wire_len,
                                         &consumed);
  if (hpack_result == HPACK_INCOMPLETE)
    return QPACK_INCOMPLETE;
  if (hpack_result != HPACK_OK)
    return QPACK_ERR_INTEGER;

  offset += consumed;


  if (value_wire_len > SOCKETQPACK_MAX_HEADER_VALUE_SIZE)
    return QPACK_ERR_HEADER_SIZE;


  if (offset + value_wire_len > input_len)
    return QPACK_INCOMPLETE;


  if (value_huffman)
    {
      ssize_t decoded_len = SocketHPACK_huffman_decode (
          input + offset, (size_t)value_wire_len, value_out, value_out_size);
      if (decoded_len < 0)
        return QPACK_ERR_HUFFMAN;
      *value_len = (size_t)decoded_len;
    }
  else
    {
      if (value_wire_len > value_out_size)
        return QPACK_ERR_HEADER_SIZE;
      if (value_wire_len > 0)
        memcpy (value_out, input + offset, (size_t)value_wire_len);
      *value_len = (size_t)value_wire_len;
    }

  offset += (size_t)value_wire_len;

  *bytes_consumed = offset;
  return QPACK_OK;
}
