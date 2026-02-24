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


#define RIC_PREFIX_BITS 8


#define DELTA_BASE_PREFIX_BITS 7


#define DELTA_BASE_SIGN_BIT 0x80

SocketQPACK_Result
SocketQPACK_encode_prefix (uint64_t required_insert_count,
                           uint64_t base,
                           uint64_t max_entries,
                           unsigned char *output,
                           size_t output_size,
                           size_t *bytes_written)
{
  size_t offset = 0;
  size_t encoded_len;
  uint64_t encoded_ric;
  uint64_t delta_base;
  int sign_bit;


  if (output == NULL || bytes_written == NULL)
    return QPACK_ERR_NULL_PARAM;

  *bytes_written = 0;

  if (output_size == 0)
    return QPACK_ERR_TABLE_SIZE;


  if (required_insert_count == 0)
    {
      encoded_ric = 0;
    }
  else
    {
      if (max_entries == 0)
        return QPACK_ERR_TABLE_SIZE;

      encoded_ric = (required_insert_count % (2 * max_entries)) + 1;
    }


  encoded_len = SocketHPACK_int_encode (
      encoded_ric, RIC_PREFIX_BITS, output, output_size);
  if (encoded_len == 0)
    return QPACK_ERR_INTEGER;

  offset += encoded_len;


  if (base >= required_insert_count)
    {
      sign_bit = 0;
      delta_base = base - required_insert_count;
    }
  else
    {
      sign_bit = 1;
      delta_base = required_insert_count - base - 1;
    }


  if (offset >= output_size)
    return QPACK_ERR_TABLE_SIZE;


  encoded_len = SocketHPACK_int_encode (delta_base,
                                        DELTA_BASE_PREFIX_BITS,
                                        output + offset,
                                        output_size - offset);
  if (encoded_len == 0)
    return QPACK_ERR_INTEGER;


  if (sign_bit)
    output[offset] |= DELTA_BASE_SIGN_BIT;
  else
    output[offset] &= ~DELTA_BASE_SIGN_BIT;

  offset += encoded_len;

  *bytes_written = offset;
  return QPACK_OK;
}


static SocketQPACK_Result
decode_required_insert_count (uint64_t encoded_ric,
                              uint64_t max_entries,
                              uint64_t total_insert_count,
                              uint64_t *ric)
{
  if (encoded_ric == 0)
    {
      *ric = 0;
      return QPACK_OK;
    }

  if (max_entries == 0)
    return QPACK_ERR_TABLE_SIZE;

  uint64_t full_range = 2 * max_entries;
  uint64_t max_value = total_insert_count + max_entries;
  uint64_t max_wrapped = (max_value / full_range) * full_range;

  *ric = max_wrapped + encoded_ric - 1;

  if (*ric > max_value)
    {
      if (*ric < full_range)
        return QPACK_ERR_DECOMPRESSION;
      *ric -= full_range;
    }

  return QPACK_OK;
}


static SocketQPACK_Result
compute_base_from_delta (uint64_t required_insert_count,
                         uint64_t delta_base,
                         int sign_bit,
                         uint64_t *base)
{
  if (sign_bit == 0)
    {
      if (delta_base > UINT64_MAX - required_insert_count)
        return QPACK_ERR_DECOMPRESSION;
      *base = required_insert_count + delta_base;
    }
  else
    {
      if (delta_base + 1 > required_insert_count)
        return QPACK_ERR_DECOMPRESSION;
      *base = required_insert_count - delta_base - 1;
    }

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_decode_prefix (const unsigned char *input,
                           size_t input_len,
                           uint64_t max_entries,
                           uint64_t total_insert_count,
                           SocketQPACK_FieldSectionPrefix *prefix,
                           size_t *bytes_consumed)
{
  size_t offset = 0;
  size_t consumed;
  uint64_t encoded_ric;
  uint64_t delta_base;
  uint64_t required_insert_count;
  uint64_t base;
  int sign_bit;
  SocketHPACK_Result hpack_result;
  SocketQPACK_Result qpack_result;

  if (prefix == NULL || bytes_consumed == NULL)
    return QPACK_ERR_NULL_PARAM;

  *bytes_consumed = 0;
  prefix->required_insert_count = 0;
  prefix->delta_base = 0;
  prefix->base = 0;

  if (input_len == 0)
    return QPACK_INCOMPLETE;

  if (input == NULL)
    return QPACK_ERR_NULL_PARAM;


  hpack_result = SocketHPACK_int_decode (input + offset,
                                         input_len - offset,
                                         RIC_PREFIX_BITS,
                                         &encoded_ric,
                                         &consumed);

  if (hpack_result == HPACK_INCOMPLETE)
    return QPACK_INCOMPLETE;
  if (hpack_result != HPACK_OK)
    return QPACK_ERR_INTEGER;

  offset += consumed;


  qpack_result = decode_required_insert_count (
      encoded_ric, max_entries, total_insert_count, &required_insert_count);
  if (qpack_result != QPACK_OK)
    return qpack_result;

  if (required_insert_count > total_insert_count)
    return QPACK_ERR_DECOMPRESSION;

  if (offset >= input_len)
    return QPACK_INCOMPLETE;


  sign_bit = (input[offset] & DELTA_BASE_SIGN_BIT) ? 1 : 0;

  hpack_result = SocketHPACK_int_decode (input + offset,
                                         input_len - offset,
                                         DELTA_BASE_PREFIX_BITS,
                                         &delta_base,
                                         &consumed);

  if (hpack_result == HPACK_INCOMPLETE)
    return QPACK_INCOMPLETE;
  if (hpack_result != HPACK_OK)
    return QPACK_ERR_INTEGER;

  offset += consumed;


  qpack_result = compute_base_from_delta (
      required_insert_count, delta_base, sign_bit, &base);
  if (qpack_result != QPACK_OK)
    return qpack_result;

  prefix->required_insert_count = required_insert_count;
  prefix->delta_base
      = sign_bit ? -(int64_t)(delta_base + 1) : (int64_t)delta_base;
  prefix->base = base;

  *bytes_consumed = offset;
  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_validate_prefix (const SocketQPACK_FieldSectionPrefix *prefix,
                             uint64_t total_insert_count)
{
  if (prefix == NULL)
    return QPACK_ERR_NULL_PARAM;


  if (prefix->required_insert_count > total_insert_count)
    return QPACK_ERR_DECOMPRESSION;


  if (prefix->delta_base >= 0)
    {
      if (prefix->base
          != prefix->required_insert_count + (uint64_t)prefix->delta_base)
        return QPACK_ERR_BASE_OVERFLOW;
    }
  else
    {
      uint64_t abs_delta = (uint64_t)(-(prefix->delta_base + 1)) + 1;
      if (abs_delta > prefix->required_insert_count)
        return QPACK_ERR_BASE_OVERFLOW;
      if (prefix->base != prefix->required_insert_count - abs_delta)
        return QPACK_ERR_BASE_OVERFLOW;
    }

  return QPACK_OK;
}

uint64_t
SocketQPACK_compute_max_entries (uint64_t max_table_capacity)
{
  return max_table_capacity / SOCKETQPACK_ENTRY_OVERHEAD;
}

uint64_t
SocketQPACK_max_entries (uint64_t max_table_capacity)
{
  return SocketQPACK_compute_max_entries (max_table_capacity);
}

SocketQPACK_Result
SocketQPACK_encode_required_insert_count (uint64_t required_insert_count,
                                          uint64_t max_entries,
                                          uint64_t *encoded_ric)
{
  if (encoded_ric == NULL)
    return QPACK_ERR_NULL_PARAM;


  if (required_insert_count == 0)
    {
      *encoded_ric = 0;
      return QPACK_OK;
    }


  if (max_entries == 0)
    return QPACK_ERR_TABLE_SIZE;


  if (max_entries > UINT64_MAX / 2)
    return QPACK_ERR_TABLE_SIZE;

  uint64_t full_range = 2 * max_entries;
  *encoded_ric = (required_insert_count % full_range) + 1;

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_decode_required_insert_count (uint64_t encoded_ric,
                                          uint64_t max_entries,
                                          uint64_t total_insert_count,
                                          uint64_t *required_insert_count)
{
  if (required_insert_count == NULL)
    return QPACK_ERR_NULL_PARAM;


  if (encoded_ric == 0)
    {
      *required_insert_count = 0;
      return QPACK_OK;
    }


  if (max_entries == 0)
    return QPACK_ERR_TABLE_SIZE;

  uint64_t full_range = 2 * max_entries;


  if (encoded_ric > full_range)
    return QPACK_ERR_DECOMPRESSION;

  uint64_t max_value = total_insert_count + max_entries;
  uint64_t max_wrapped = (max_value / full_range) * full_range;

  uint64_t ric = max_wrapped + encoded_ric - 1;


  if (ric > max_value)
    {
      if (ric <= full_range)
        return QPACK_ERR_DECOMPRESSION;

      ric -= full_range;
    }


  if (ric == 0)
    return QPACK_ERR_DECOMPRESSION;


  if (ric > total_insert_count)
    return QPACK_ERR_DECOMPRESSION;

  *required_insert_count = ric;
  return QPACK_OK;
}
