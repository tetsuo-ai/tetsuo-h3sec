/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <string.h>

#include "http/qpack/SocketQPACK.h"
#include "http/qpack/SocketQPACKEncoderStream.h"

#include "core/SocketSecurity.h"
#include "core/SocketUtil.h"
#include "http/SocketHPACK.h"


#define QPACK_INT_ENCODE_BUF_SIZE 16


#define QPACK_BUFFER_GROWTH_FACTOR 2


#define QPACK_HUFFMAN_EXPANSION_FACTOR 2


#define QPACK_MIN_DECODE_BUFFER_SIZE 64


struct SocketQPACK_EncoderStream
{
  Arena_T arena;
  uint64_t stream_id;
  uint64_t max_capacity;
  unsigned char *buffer;
  size_t buffer_len;
  size_t buffer_cap;
  int initialized;
};

static const char *const stream_result_strings[] = {
  [QPACK_STREAM_OK] = "OK",
  [QPACK_STREAM_ERR_BUFFER_FULL] = "Instruction buffer full",
  [QPACK_STREAM_ERR_ALREADY_INIT] = "Stream already initialized",
  [QPACK_STREAM_ERR_NOT_INIT] = "Stream not initialized",
  [QPACK_STREAM_ERR_INVALID_TYPE] = "Invalid stream type",
  [QPACK_STREAM_ERR_CLOSED_CRITICAL] = "Critical stream closed (H3 0x0104)",
  [QPACK_STREAM_ERR_NULL_PARAM] = "NULL parameter",
  [QPACK_STREAM_ERR_INVALID_INDEX] = "Invalid table index",
  [QPACK_STREAM_ERR_CAPACITY_EXCEED] = "Capacity exceeds maximum",
  [QPACK_STREAM_ERR_INTERNAL] = "Internal error",
};

const char *
SocketQPACKStream_result_string (SocketQPACKStream_Result result)
{
  if (result >= 0 && (size_t)result < ARRAY_LENGTH (stream_result_strings)
      && stream_result_strings[result] != NULL)
    {
      return stream_result_strings[result];
    }
  return "Unknown error";
}

uint64_t
SocketQPACKStream_result_to_h3_error (SocketQPACKStream_Result result)
{
  switch (result)
    {
    case QPACK_STREAM_OK:

      return 0;

    case QPACK_STREAM_ERR_CLOSED_CRITICAL:


      return H3_CLOSED_CRITICAL_STREAM;

    case QPACK_STREAM_ERR_ALREADY_INIT:


      return H3_STREAM_CREATION_ERROR;

    case QPACK_STREAM_ERR_BUFFER_FULL:
    case QPACK_STREAM_ERR_NOT_INIT:
    case QPACK_STREAM_ERR_INVALID_TYPE:
    case QPACK_STREAM_ERR_NULL_PARAM:
    case QPACK_STREAM_ERR_INVALID_INDEX:
    case QPACK_STREAM_ERR_CAPACITY_EXCEED:
    case QPACK_STREAM_ERR_INTERNAL:
    default:


      return QPACK_ENCODER_STREAM_ERROR;
    }
}


static SocketQPACKStream_Result
ensure_buffer_space (SocketQPACK_EncoderStream_T stream, size_t required_space)
{
  size_t needed;
  size_t new_cap;
  unsigned char *new_buf;


  if (!SocketSecurity_check_add (stream->buffer_len, required_space, &needed))
    return QPACK_STREAM_ERR_BUFFER_FULL;


  if (needed <= stream->buffer_cap)
    return QPACK_STREAM_OK;


  new_cap = stream->buffer_cap;
  while (new_cap < needed)
    {
      size_t doubled;
      if (!SocketSecurity_check_multiply (
              new_cap, QPACK_BUFFER_GROWTH_FACTOR, &doubled))
        {
          new_cap = needed;
          break;
        }
      new_cap = doubled;
    }


  if (new_cap > QPACK_ENCODER_STREAM_MAX_BUFSIZE)
    {
      if (needed > QPACK_ENCODER_STREAM_MAX_BUFSIZE)
        return QPACK_STREAM_ERR_BUFFER_FULL;
      new_cap = needed;
    }


  new_buf = ALLOC (stream->arena, new_cap);
  if (new_buf == NULL)
    return QPACK_STREAM_ERR_INTERNAL;

  if (stream->buffer_len > 0)
    memcpy (new_buf, stream->buffer, stream->buffer_len);

  stream->buffer = new_buf;
  stream->buffer_cap = new_cap;

  return QPACK_STREAM_OK;
}


static SocketQPACKStream_Result
append_to_buffer (SocketQPACK_EncoderStream_T stream,
                  const unsigned char *data,
                  size_t len)
{
  SocketQPACKStream_Result result;

  if (len == 0)
    return QPACK_STREAM_OK;

  result = ensure_buffer_space (stream, len);
  if (result != QPACK_STREAM_OK)
    return result;

  memcpy (stream->buffer + stream->buffer_len, data, len);
  stream->buffer_len += len;

  return QPACK_STREAM_OK;
}


static SocketQPACKStream_Result
encode_and_append_int (SocketQPACK_EncoderStream_T stream,
                       uint64_t value,
                       int prefix_bits,
                       unsigned char first_byte)
{
  unsigned char int_buf[QPACK_INT_ENCODE_BUF_SIZE];
  size_t int_len;


  int_len
      = SocketHPACK_int_encode (value, prefix_bits, int_buf, sizeof (int_buf));
  if (int_len == 0)
    return QPACK_STREAM_ERR_INTERNAL;


  int_buf[0] |= first_byte;

  return append_to_buffer (stream, int_buf, int_len);
}


static SocketQPACKStream_Result
encode_huffman_string (unsigned char *buf,
                       size_t buf_size,
                       const unsigned char *str,
                       size_t len,
                       size_t huffman_len,
                       size_t *out_len)
{
  size_t prefix_len;
  ssize_t huff_result;


  prefix_len = SocketHPACK_int_encode (
      huffman_len, QPACK_VALUE_LENGTH_PREFIX, buf, QPACK_INT_ENCODE_BUF_SIZE);
  if (prefix_len == 0)
    return QPACK_STREAM_ERR_INTERNAL;

  buf[0] |= QPACK_VALUE_HUFFMAN_MASK;


  huff_result = SocketHPACK_huffman_encode (
      str, len, buf + prefix_len, buf_size - prefix_len);
  if (huff_result < 0)
    return QPACK_STREAM_ERR_INTERNAL;

  *out_len = prefix_len + (size_t)huff_result;
  return QPACK_STREAM_OK;
}


static SocketQPACKStream_Result
encode_literal_string (unsigned char *buf,
                       const unsigned char *str,
                       size_t len,
                       size_t *out_len)
{
  size_t prefix_len;


  prefix_len = SocketHPACK_int_encode (
      len, QPACK_VALUE_LENGTH_PREFIX, buf, QPACK_INT_ENCODE_BUF_SIZE);
  if (prefix_len == 0)
    return QPACK_STREAM_ERR_INTERNAL;


  buf[0] &= ~QPACK_VALUE_HUFFMAN_MASK;


  if (len > 0)
    memcpy (buf + prefix_len, str, len);

  *out_len = prefix_len + len;
  return QPACK_STREAM_OK;
}


static SocketQPACKStream_Result
encode_and_append_string (SocketQPACK_EncoderStream_T stream,
                          const unsigned char *str,
                          size_t len,
                          bool use_huffman)
{
  unsigned char *temp_buf;
  size_t temp_buf_size;
  size_t encoded_len;
  size_t huffman_len = 0;
  bool actually_use_huffman = false;
  SocketQPACKStream_Result result;


  if (use_huffman && len > 0)
    {
      huffman_len = SocketHPACK_huffman_encoded_size (str, len);
      if (huffman_len < len)
        actually_use_huffman = true;
    }


  size_t data_len = actually_use_huffman ? huffman_len : len;
  if (!SocketSecurity_check_add (
          QPACK_INT_ENCODE_BUF_SIZE, data_len, &temp_buf_size))
    return QPACK_STREAM_ERR_BUFFER_FULL;


  result = ensure_buffer_space (stream, temp_buf_size);
  if (result != QPACK_STREAM_OK)
    return result;


  temp_buf = ALLOC (stream->arena, temp_buf_size);
  if (temp_buf == NULL)
    return QPACK_STREAM_ERR_INTERNAL;


  if (actually_use_huffman)
    result = encode_huffman_string (
        temp_buf, temp_buf_size, str, len, huffman_len, &encoded_len);
  else
    result = encode_literal_string (temp_buf, str, len, &encoded_len);

  if (result != QPACK_STREAM_OK)
    return result;

  return append_to_buffer (stream, temp_buf, encoded_len);
}

SocketQPACK_EncoderStream_T
SocketQPACK_EncoderStream_new (Arena_T arena,
                               uint64_t stream_id,
                               uint64_t max_capacity)
{
  SocketQPACK_EncoderStream_T stream;

  if (arena == NULL)
    return NULL;

  stream = CALLOC (arena, 1, sizeof (*stream));
  if (stream == NULL)
    return NULL;

  stream->arena = arena;
  stream->stream_id = stream_id;
  stream->max_capacity = max_capacity;
  stream->initialized = 0;
  stream->buffer_len = 0;


  stream->buffer_cap = QPACK_ENCODER_STREAM_DEFAULT_BUFSIZE;
  stream->buffer = ALLOC (arena, stream->buffer_cap);
  if (stream->buffer == NULL)
    return NULL;

  return stream;
}

SocketQPACKStream_Result
SocketQPACK_EncoderStream_init (SocketQPACK_EncoderStream_T stream)
{
  if (stream == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  if (stream->initialized)
    return QPACK_STREAM_ERR_ALREADY_INIT;

  stream->initialized = 1;
  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_EncoderStream_validate_type (uint8_t type_byte)
{
  if (type_byte == QPACK_ENCODER_STREAM_TYPE)
    return QPACK_STREAM_OK;

  return QPACK_STREAM_ERR_INVALID_TYPE;
}

bool
SocketQPACK_EncoderStream_is_open (SocketQPACK_EncoderStream_T stream)
{
  if (stream == NULL)
    return false;

  return stream->initialized != 0;
}

uint64_t
SocketQPACK_EncoderStream_get_id (SocketQPACK_EncoderStream_T stream)
{
  if (stream == NULL)
    return 0;

  return stream->stream_id;
}

SocketQPACKStream_Result
SocketQPACK_EncoderStream_write_capacity (SocketQPACK_EncoderStream_T stream,
                                          uint64_t capacity)
{
  if (stream == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  if (!stream->initialized)
    return QPACK_STREAM_ERR_NOT_INIT;


  if (capacity > stream->max_capacity)
    return QPACK_STREAM_ERR_CAPACITY_EXCEED;

  return encode_and_append_int (stream,
                                capacity,
                                QPACK_INSTR_SET_CAPACITY_PREFIX,
                                QPACK_INSTR_SET_CAPACITY_MASK);
}

SocketQPACKStream_Result
SocketQPACK_EncoderStream_write_insert_nameref (
    SocketQPACK_EncoderStream_T stream,
    bool is_static,
    uint64_t name_index,
    const unsigned char *value,
    size_t value_len,
    bool use_huffman)
{
  unsigned char first_byte;
  SocketQPACKStream_Result result;

  if (stream == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  if (!stream->initialized)
    return QPACK_STREAM_ERR_NOT_INIT;

  if (value == NULL && value_len > 0)
    return QPACK_STREAM_ERR_NULL_PARAM;


  if (is_static && name_index >= SOCKETQPACK_STATIC_TABLE_SIZE)
    return QPACK_STREAM_ERR_INVALID_INDEX;


  first_byte = QPACK_INSTR_INSERT_NAMEREF_MASK;
  if (is_static)
    first_byte |= QPACK_INSTR_INSERT_NAMEREF_STATIC;


  result = encode_and_append_int (
      stream, name_index, QPACK_INSTR_INSERT_NAMEREF_PREFIX, first_byte);
  if (result != QPACK_STREAM_OK)
    return result;


  return encode_and_append_string (stream, value, value_len, use_huffman);
}

SocketQPACKStream_Result
SocketQPACK_EncoderStream_write_insert_literal (
    SocketQPACK_EncoderStream_T stream,
    const unsigned char *name,
    size_t name_len,
    bool name_huffman,
    const unsigned char *value,
    size_t value_len,
    bool value_huffman)
{
  unsigned char first_byte;
  size_t name_encoded_len;
  SocketQPACKStream_Result result;
  bool actually_huffman_name = false;

  if (stream == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  if (!stream->initialized)
    return QPACK_STREAM_ERR_NOT_INIT;

  if ((name == NULL && name_len > 0) || (value == NULL && value_len > 0))
    return QPACK_STREAM_ERR_NULL_PARAM;


  if (name_huffman && name_len > 0)
    {
      size_t huff_len = SocketHPACK_huffman_encoded_size (name, name_len);
      if (huff_len < name_len)
        {
          actually_huffman_name = true;
          name_encoded_len = huff_len;
        }
      else
        {
          name_encoded_len = name_len;
        }
    }
  else
    {
      name_encoded_len = name_len;
    }


  first_byte = QPACK_INSTR_INSERT_LITERAL_MASK;
  if (actually_huffman_name)
    first_byte |= QPACK_INSTR_INSERT_LITERAL_HUFFMAN;


  result = encode_and_append_int (
      stream, name_encoded_len, QPACK_INSTR_INSERT_LITERAL_PREFIX, first_byte);
  if (result != QPACK_STREAM_OK)
    return result;


  if (actually_huffman_name)
    {
      size_t needed;
      if (!SocketSecurity_check_add (
              stream->buffer_len, name_encoded_len, &needed))
        return QPACK_STREAM_ERR_BUFFER_FULL;

      result = ensure_buffer_space (stream, name_encoded_len);
      if (result != QPACK_STREAM_OK)
        return result;

      ssize_t huff_result = SocketHPACK_huffman_encode (
          name,
          name_len,
          stream->buffer + stream->buffer_len,
          stream->buffer_cap - stream->buffer_len);
      if (huff_result < 0)
        return QPACK_STREAM_ERR_INTERNAL;

      stream->buffer_len += (size_t)huff_result;
    }
  else
    {
      result = append_to_buffer (stream, name, name_len);
      if (result != QPACK_STREAM_OK)
        return result;
    }


  return encode_and_append_string (stream, value, value_len, value_huffman);
}

SocketQPACKStream_Result
SocketQPACK_EncoderStream_write_duplicate (SocketQPACK_EncoderStream_T stream,
                                           uint64_t rel_index,
                                           uint64_t insert_count,
                                           uint64_t dropped_count)
{
  SocketQPACK_Result qpack_result;


  if (stream == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  if (!stream->initialized)
    return QPACK_STREAM_ERR_NOT_INIT;


  qpack_result = SocketQPACK_is_valid_relative_encoder (
      insert_count, dropped_count, rel_index);
  if (qpack_result != QPACK_OK)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  return encode_and_append_int (stream,
                                rel_index,
                                QPACK_INSTR_DUPLICATE_PREFIX,
                                QPACK_INSTR_DUPLICATE_MASK);
}

const unsigned char *
SocketQPACK_EncoderStream_get_buffer (SocketQPACK_EncoderStream_T stream,
                                      size_t *len)
{
  if (len != NULL)
    *len = 0;

  if (stream == NULL)
    return NULL;

  if (len != NULL)
    *len = stream->buffer_len;

  if (stream->buffer_len == 0)
    return NULL;

  return stream->buffer;
}

SocketQPACKStream_Result
SocketQPACK_EncoderStream_reset_buffer (SocketQPACK_EncoderStream_T stream)
{
  if (stream == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  stream->buffer_len = 0;
  return QPACK_STREAM_OK;
}

size_t
SocketQPACK_EncoderStream_buffer_size (SocketQPACK_EncoderStream_T stream)
{
  if (stream == NULL)
    return 0;

  return stream->buffer_len;
}

SocketQPACKStream_Result
SocketQPACK_encode_insert_nameref (unsigned char *output,
                                   size_t output_size,
                                   bool is_static,
                                   uint64_t name_index,
                                   const unsigned char *value,
                                   size_t value_len,
                                   bool use_huffman,
                                   size_t *bytes_written)
{
  unsigned char int_buf[QPACK_INT_ENCODE_BUF_SIZE];
  size_t pos = 0;
  size_t int_len;
  unsigned char first_byte;
  size_t huffman_len = 0;
  bool actually_use_huffman = false;


  if (output == NULL || bytes_written == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  if (value == NULL && value_len > 0)
    return QPACK_STREAM_ERR_NULL_PARAM;


  if (is_static && name_index >= SOCKETQPACK_STATIC_TABLE_SIZE)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  *bytes_written = 0;


  first_byte = QPACK_INSTR_INSERT_NAMEREF_MASK;
  if (is_static)
    first_byte |= QPACK_INSTR_INSERT_NAMEREF_STATIC;


  int_len = SocketHPACK_int_encode (
      name_index, QPACK_INSTR_INSERT_NAMEREF_PREFIX, int_buf, sizeof (int_buf));
  if (int_len == 0)
    return QPACK_STREAM_ERR_INTERNAL;


  int_buf[0] |= first_byte;


  if (pos + int_len > output_size)
    return QPACK_STREAM_ERR_BUFFER_FULL;

  memcpy (output + pos, int_buf, int_len);
  pos += int_len;


  if (use_huffman && value_len > 0)
    {
      huffman_len = SocketHPACK_huffman_encoded_size (value, value_len);
      if (huffman_len < value_len)
        actually_use_huffman = true;
    }


  size_t encoded_value_len = actually_use_huffman ? huffman_len : value_len;
  int_len = SocketHPACK_int_encode (
      encoded_value_len, QPACK_VALUE_LENGTH_PREFIX, int_buf, sizeof (int_buf));
  if (int_len == 0)
    return QPACK_STREAM_ERR_INTERNAL;


  if (actually_use_huffman)
    int_buf[0] |= QPACK_VALUE_HUFFMAN_MASK;


  if (pos + int_len + encoded_value_len > output_size)
    return QPACK_STREAM_ERR_BUFFER_FULL;

  memcpy (output + pos, int_buf, int_len);
  pos += int_len;


  if (value_len > 0)
    {
      if (actually_use_huffman)
        {
          ssize_t huff_result = SocketHPACK_huffman_encode (
              value, value_len, output + pos, output_size - pos);
          if (huff_result < 0)
            return QPACK_STREAM_ERR_INTERNAL;
          pos += (size_t)huff_result;
        }
      else
        {
          memcpy (output + pos, value, value_len);
          pos += value_len;
        }
    }

  *bytes_written = pos;
  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_decode_insert_nameref (const unsigned char *input,
                                   size_t input_len,
                                   Arena_T arena,
                                   SocketQPACK_InsertNameRef *result,
                                   size_t *consumed)
{
  size_t pos = 0;
  uint64_t name_index;
  uint64_t value_len;
  size_t int_consumed;
  SocketHPACK_Result hpack_result;
  bool is_static;
  bool value_huffman;


  if (input == NULL || arena == NULL || result == NULL || consumed == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  *consumed = 0;


  if (input_len < 1)
    return QPACK_STREAM_ERR_BUFFER_FULL;


  if ((input[0] & QPACK_INSTR_INSERT_NAMEREF_MASK)
      != QPACK_INSTR_INSERT_NAMEREF_MASK)
    return QPACK_STREAM_ERR_INTERNAL;


  is_static = (input[0] & QPACK_INSTR_INSERT_NAMEREF_STATIC) != 0;


  hpack_result = SocketHPACK_int_decode (input,
                                         input_len,
                                         QPACK_INSTR_INSERT_NAMEREF_PREFIX,
                                         &name_index,
                                         &int_consumed);
  if (hpack_result == HPACK_INCOMPLETE)
    return QPACK_STREAM_ERR_BUFFER_FULL;
  if (hpack_result != HPACK_OK)
    return QPACK_STREAM_ERR_INTERNAL;

  pos += int_consumed;


  if (pos >= input_len)
    return QPACK_STREAM_ERR_BUFFER_FULL;

  value_huffman = (input[pos] & QPACK_VALUE_HUFFMAN_MASK) != 0;

  hpack_result = SocketHPACK_int_decode (input + pos,
                                         input_len - pos,
                                         QPACK_VALUE_LENGTH_PREFIX,
                                         &value_len,
                                         &int_consumed);
  if (hpack_result == HPACK_INCOMPLETE)
    return QPACK_STREAM_ERR_BUFFER_FULL;
  if (hpack_result != HPACK_OK)
    return QPACK_STREAM_ERR_INTERNAL;

  pos += int_consumed;


  if (value_len > SOCKETQPACK_MAX_HEADER_VALUE_SIZE)
    return QPACK_STREAM_ERR_INTERNAL;


  if (pos + value_len > input_len)
    return QPACK_STREAM_ERR_BUFFER_FULL;


  result->is_static = is_static;
  result->name_index = name_index;
  result->value_huffman = value_huffman;

  if (value_len == 0)
    {
      result->value = NULL;
      result->value_len = 0;
    }
  else if (value_huffman)
    {
      size_t decode_buf_size;
      if (!SocketSecurity_check_multiply (
              value_len, QPACK_HUFFMAN_EXPANSION_FACTOR, &decode_buf_size))
        return QPACK_STREAM_ERR_INTERNAL;
      if (decode_buf_size < QPACK_MIN_DECODE_BUFFER_SIZE)
        decode_buf_size = QPACK_MIN_DECODE_BUFFER_SIZE;

      unsigned char *decode_buf = ALLOC (arena, decode_buf_size);
      if (decode_buf == NULL)
        return QPACK_STREAM_ERR_INTERNAL;

      ssize_t decoded_len = SocketHPACK_huffman_decode (
          input + pos, value_len, decode_buf, decode_buf_size);
      if (decoded_len < 0)
        return QPACK_STREAM_ERR_INTERNAL;

      result->value = decode_buf;
      result->value_len = (size_t)decoded_len;
    }
  else
    {
      result->value = input + pos;
      result->value_len = value_len;
    }

  pos += value_len;
  *consumed = pos;

  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_validate_nameref_index (bool is_static,
                                    uint64_t name_index,
                                    uint64_t insert_count,
                                    uint64_t dropped_count)
{
  if (is_static)
    {
      if (name_index >= SOCKETQPACK_STATIC_TABLE_SIZE)
        return QPACK_STREAM_ERR_INVALID_INDEX;
      return QPACK_STREAM_OK;
    }


  if (name_index >= insert_count)
    return QPACK_STREAM_ERR_INVALID_INDEX;


  uint64_t abs_index = insert_count - name_index - 1;


  if (abs_index < dropped_count)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  return QPACK_STREAM_OK;
}
