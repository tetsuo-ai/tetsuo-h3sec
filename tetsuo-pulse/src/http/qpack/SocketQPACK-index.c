/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <stdint.h>

#include "core/SocketUtil.h"
#include "http/qpack/SocketQPACK-private.h"
#include "http/qpack/SocketQPACK.h"

const char *
SocketQPACK_result_string (SocketQPACK_Result result)
{
  static const char *const strings[QPACK_RESULT_COUNT] = {
    [QPACK_OK] = "OK",
    [QPACK_INCOMPLETE] = "Incomplete data",
    [QPACK_ERR_INVALID_INDEX] = "Invalid index",
    [QPACK_ERR_EVICTED_INDEX] = "Entry has been evicted",
    [QPACK_ERR_FUTURE_INDEX] = "Reference to not-yet-inserted entry",
    [QPACK_ERR_BASE_OVERFLOW] = "Base exceeds Insert Count",
    [QPACK_ERR_TABLE_SIZE] = "Table size limit exceeded",
    [QPACK_ERR_HEADER_SIZE] = "Header size limit exceeded",
    [QPACK_ERR_HUFFMAN] = "Huffman decoding error",
    [QPACK_ERR_INTEGER] = "Integer decoding error",
    [QPACK_ERR_DECOMPRESSION] = "Decompression failed",
    [QPACK_ERR_NULL_PARAM] = "NULL parameter passed to function",
    [QPACK_ERR_INTERNAL] = "Internal error",
    [QPACK_ERR_INVALID_BASE] = "Invalid Base calculation",
    [QPACK_ERR_0RTT_MISMATCH] = "0-RTT settings mismatch",
  };

  if (result >= 0 && (size_t)result < QPACK_RESULT_COUNT)
    return strings[result];

  return "Unknown error";
}

uint64_t
SocketQPACK_result_to_h3_error (SocketQPACK_Result result)
{
  switch (result)
    {
    case QPACK_OK:
    case QPACK_INCOMPLETE:

      return 0;

    case QPACK_ERR_HUFFMAN:
    case QPACK_ERR_INTEGER:
    case QPACK_ERR_DECOMPRESSION:
    case QPACK_ERR_INVALID_INDEX:
    case QPACK_ERR_EVICTED_INDEX:
    case QPACK_ERR_FUTURE_INDEX:
    case QPACK_ERR_INVALID_BASE:
    case QPACK_ERR_HEADER_SIZE:
    case QPACK_ERR_BASE_OVERFLOW:


      return QPACK_DECOMPRESSION_FAILED;

    case QPACK_ERR_TABLE_SIZE:


      return QPACK_ENCODER_STREAM_ERROR;

    case QPACK_ERR_0RTT_MISMATCH:


      return QPACK_DECODER_STREAM_ERROR;

    case QPACK_ERR_NULL_PARAM:
    case QPACK_ERR_INTERNAL:
    default:

      return QPACK_DECOMPRESSION_FAILED;
    }
}

size_t
SocketQPACK_estimate_capacity (size_t max_size)
{
  size_t est_entries;

  if (max_size == 0)
    return QPACK_MIN_TABLE_CAPACITY;


  est_entries = max_size / QPACK_AVERAGE_ENTRY_SIZE;
  if (est_entries < QPACK_MIN_TABLE_CAPACITY)
    est_entries = QPACK_MIN_TABLE_CAPACITY;


  return NEXT_POW2_64 (est_entries);
}

SocketQPACK_Result
SocketQPACK_abs_to_relative_encoder (uint64_t insert_count,
                                     uint64_t abs_index,
                                     uint64_t *rel_out)
{
  if (rel_out == NULL)
    return QPACK_ERR_NULL_PARAM;


  if (abs_index >= insert_count)
    return QPACK_ERR_INVALID_INDEX;


  *rel_out = insert_count - abs_index - 1;
  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_relative_to_abs_encoder (uint64_t insert_count,
                                     uint64_t rel_index,
                                     uint64_t *abs_out)
{
  if (abs_out == NULL)
    return QPACK_ERR_NULL_PARAM;


  if (rel_index >= insert_count)
    return QPACK_ERR_INVALID_INDEX;


  *abs_out = insert_count - rel_index - 1;
  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_abs_to_relative_field (uint64_t base,
                                   uint64_t abs_index,
                                   uint64_t *rel_out)
{
  if (rel_out == NULL)
    return QPACK_ERR_NULL_PARAM;


  if (base == 0 || abs_index >= base)
    return QPACK_ERR_INVALID_INDEX;


  *rel_out = base - abs_index - 1;
  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_relative_to_abs_field (uint64_t base,
                                   uint64_t rel_index,
                                   uint64_t *abs_out)
{
  if (abs_out == NULL)
    return QPACK_ERR_NULL_PARAM;


  if (base == 0 || rel_index >= base)
    return QPACK_ERR_INVALID_INDEX;


  *abs_out = base - rel_index - 1;
  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_abs_to_postbase (uint64_t base,
                             uint64_t abs_index,
                             uint64_t *pb_out)
{
  if (pb_out == NULL)
    return QPACK_ERR_NULL_PARAM;


  if (abs_index < base)
    return QPACK_ERR_INVALID_INDEX;


  *pb_out = abs_index - base;
  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_postbase_to_abs (uint64_t base,
                             uint64_t pb_index,
                             uint64_t *abs_out)
{
  if (abs_out == NULL)
    return QPACK_ERR_NULL_PARAM;


  if (pb_index > UINT64_MAX - base)
    return QPACK_ERR_INVALID_INDEX;


  *abs_out = base + pb_index;
  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_is_valid_relative_encoder (uint64_t insert_count,
                                       uint64_t dropped_count,
                                       uint64_t rel_index)
{
  uint64_t abs_index;


  if (dropped_count > insert_count)
    return QPACK_ERR_INTERNAL;


  if (rel_index >= insert_count)
    return QPACK_ERR_INVALID_INDEX;


  abs_index = insert_count - rel_index - 1;


  if (abs_index < dropped_count)
    return QPACK_ERR_EVICTED_INDEX;

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_is_valid_relative_field (uint64_t base,
                                     uint64_t dropped_count,
                                     uint64_t rel_index)
{
  uint64_t abs_index;


  if (base == 0 || rel_index >= base)
    return QPACK_ERR_INVALID_INDEX;


  abs_index = base - rel_index - 1;


  if (abs_index < dropped_count)
    return QPACK_ERR_EVICTED_INDEX;

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_is_valid_postbase (uint64_t base,
                               uint64_t insert_count,
                               uint64_t pb_index)
{
  uint64_t abs_index;


  if (pb_index > UINT64_MAX - base)
    return QPACK_ERR_INVALID_INDEX;

  abs_index = base + pb_index;


  if (abs_index >= insert_count)
    return QPACK_ERR_FUTURE_INDEX;


  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_is_valid_absolute (uint64_t insert_count,
                               uint64_t dropped_count,
                               uint64_t abs_index)
{
  if (dropped_count > insert_count)
    return QPACK_ERR_INTERNAL;


  if (abs_index >= insert_count)
    return QPACK_ERR_FUTURE_INDEX;


  if (abs_index < dropped_count)
    return QPACK_ERR_EVICTED_INDEX;

  return QPACK_OK;
}
