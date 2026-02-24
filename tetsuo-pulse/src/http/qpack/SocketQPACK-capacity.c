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


#define SET_CAPACITY_MASK 0x20


#define SET_CAPACITY_PATTERN 0x20


#define SET_CAPACITY_PREFIX 5

SocketQPACK_Result
SocketQPACK_encode_set_capacity (uint64_t capacity,
                                 unsigned char *output,
                                 size_t output_size,
                                 size_t *written)
{
  size_t encoded_len;


  if (output == NULL || written == NULL)
    return QPACK_ERR_NULL_PARAM;

  if (output_size == 0)
    return QPACK_ERR_TABLE_SIZE;


  encoded_len = SocketHPACK_int_encode (
      capacity, SET_CAPACITY_PREFIX, output, output_size);

  if (encoded_len == 0)
    return QPACK_ERR_TABLE_SIZE;


  output[0] = (output[0] & 0x1F) | SET_CAPACITY_MASK;

  *written = encoded_len;
  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_decode_set_capacity (const unsigned char *input,
                                 size_t input_len,
                                 uint64_t *capacity,
                                 size_t *consumed)
{
  SocketHPACK_Result hpack_result;


  if (capacity == NULL || consumed == NULL)
    return QPACK_ERR_NULL_PARAM;


  *capacity = 0;
  *consumed = 0;


  if (input_len == 0)
    return QPACK_INCOMPLETE;

  if (input == NULL)
    return QPACK_ERR_NULL_PARAM;


  if ((input[0] & 0xE0) != SET_CAPACITY_PATTERN)
    return QPACK_ERR_INTEGER;


  hpack_result = SocketHPACK_int_decode (
      input, input_len, SET_CAPACITY_PREFIX, capacity, consumed);

  if (hpack_result == HPACK_INCOMPLETE)
    return QPACK_INCOMPLETE;

  if (hpack_result != HPACK_OK)
    return QPACK_ERR_INTEGER;

  return QPACK_OK;
}


static void
evict_oldest_entry (SocketQPACK_Table_T table)
{
  QPACK_DynamicEntry *entry;
  size_t entry_size;

  if (table->count == 0)
    return;


  entry = &table->entries[table->head];


  entry_size = qpack_entry_size (entry->name_len, entry->value_len);
  if (entry_size == SIZE_MAX)
    entry_size = 0;


  if (table->size >= entry_size)
    table->size -= entry_size;
  else
    table->size = 0;


  entry->name = NULL;
  entry->name_len = 0;
  entry->value = NULL;
  entry->value_len = 0;
  entry->meta.abs_index = 0;
  entry->meta.insert_count = 0;
  entry->meta.ref_count = 0;


  table->head = RINGBUF_WRAP (table->head + 1, table->capacity);
  table->count--;
  table->dropped_count++;
}

bool
SocketQPACK_can_reduce_capacity (SocketQPACK_Table_T table,
                                 uint64_t new_capacity)
{
  size_t bytes_to_evict = 0;
  size_t idx;
  size_t checked = 0;


  if (table == NULL)
    return true;


  if (new_capacity >= table->size)
    return true;


  idx = table->head;
  while (checked < table->count && table->size - bytes_to_evict > new_capacity)
    {
      QPACK_DynamicEntry *entry = &table->entries[idx];
      size_t entry_size;


      if (entry->meta.ref_count > 0)
        return false;

      entry_size = qpack_entry_size (entry->name_len, entry->value_len);
      if (entry_size == SIZE_MAX)
        entry_size = 0;

      bytes_to_evict += entry_size;
      idx = RINGBUF_WRAP (idx + 1, table->capacity);
      checked++;
    }

  return true;
}

SocketQPACK_Result
SocketQPACK_apply_set_capacity (SocketQPACK_Table_T table,
                                uint64_t capacity,
                                uint64_t max_capacity)
{
  if (table == NULL)
    return QPACK_ERR_NULL_PARAM;


  if (capacity > max_capacity)
    return QPACK_ERR_TABLE_SIZE;


  while (table->count > 0 && table->size > capacity)
    {
      QPACK_DynamicEntry *oldest = &table->entries[table->head];


      if (oldest->meta.ref_count > 0)
        return QPACK_ERR_TABLE_SIZE;

      evict_oldest_entry (table);
    }


  table->max_size = (size_t)capacity;

  return QPACK_OK;
}
