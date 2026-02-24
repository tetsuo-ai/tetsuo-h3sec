/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <string.h>

#include "http/qpack/SocketQPACK-private.h"
#include "http/qpack/SocketQPACK.h"
#include "http/qpack/SocketQPACKDecoderStream.h"
#include "http/qpack/SocketQPACKEncoderStream.h"

#include "core/SocketSecurity.h"
#include "core/SocketUtil.h"
#include "http/SocketHPACK.h"


#define QPACK_INSERT_LITERAL_MASK 0x40


#define QPACK_NAME_HUFFMAN_FLAG 0x20


#define QPACK_NAME_LENGTH_PREFIX 5


#define QPACK_VALUE_HUFFMAN_FLAG 0x80


#define QPACK_VALUE_LENGTH_PREFIX 7


#define QPACK_INT_ENCODE_BUF_SIZE 16


static SocketQPACK_Result
qpack_insert_literal_to_table (SocketQPACK_Table_T table,
                               const char *name,
                               size_t name_len,
                               const char *value,
                               size_t value_len)
{
  size_t entry_size;
  size_t slot;
  QPACK_DynamicEntry *entry;

  if (table == NULL)
    return QPACK_ERR_NULL_PARAM;

  if ((name == NULL && name_len > 0) || (value == NULL && value_len > 0))
    return QPACK_ERR_NULL_PARAM;


  entry_size = qpack_entry_size (name_len, value_len);
  if (entry_size == SIZE_MAX)
    return QPACK_ERR_TABLE_SIZE;


  if (entry_size > table->max_size)
    {
      table->head = 0;
      table->tail = 0;
      table->count = 0;
      table->size = 0;

      return QPACK_OK;
    }


  while (table->count > 0 && table->size + entry_size > table->max_size)
    {
      QPACK_DynamicEntry *oldest = &table->entries[table->head];
      size_t oldest_size
          = qpack_entry_size (oldest->name_len, oldest->value_len);

      if (oldest_size > table->size)
        {
          table->head = 0;
          table->tail = 0;
          table->count = 0;
          table->size = 0;
          break;
        }

      table->size -= oldest_size;
      table->head = RINGBUF_WRAP (table->head + 1, table->capacity);
      table->count--;
      table->dropped_count++;
    }


  slot = table->tail;
  entry = &table->entries[slot];


  if (name_len > 0)
    {
      entry->name = ALLOC (table->arena, name_len + 1);
      if (entry->name == NULL)
        return QPACK_ERR_INTERNAL;
      memcpy (entry->name, name, name_len);
      entry->name[name_len] = '\0';
    }
  else
    {
      entry->name = ALLOC (table->arena, 1);
      if (entry->name == NULL)
        return QPACK_ERR_INTERNAL;
      entry->name[0] = '\0';
    }
  entry->name_len = name_len;


  if (value_len > 0)
    {
      entry->value = ALLOC (table->arena, value_len + 1);
      if (entry->value == NULL)
        return QPACK_ERR_INTERNAL;
      memcpy (entry->value, value, value_len);
      entry->value[value_len] = '\0';
    }
  else
    {
      entry->value = ALLOC (table->arena, 1);
      if (entry->value == NULL)
        return QPACK_ERR_INTERNAL;
      entry->value[0] = '\0';
    }
  entry->value_len = value_len;


  entry->meta.abs_index = table->insert_count;
  entry->meta.insert_count = table->insert_count + 1;
  entry->meta.ref_count = 0;


  table->tail = RINGBUF_WRAP (table->tail + 1, table->capacity);
  table->count++;
  table->size += entry_size;
  table->insert_count++;

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_encode_insert_literal_name (unsigned char *buf,
                                        size_t buf_size,
                                        const unsigned char *name,
                                        size_t name_len,
                                        bool name_huffman,
                                        const unsigned char *value,
                                        size_t value_len,
                                        bool value_huffman,
                                        size_t *bytes_written)
{
  size_t offset = 0;
  size_t name_encoded_len;
  size_t value_encoded_len;
  bool actually_huffman_name = false;
  bool actually_huffman_value = false;
  size_t prefix_len;

  if (buf == NULL || bytes_written == NULL)
    return QPACK_ERR_NULL_PARAM;

  if ((name == NULL && name_len > 0) || (value == NULL && value_len > 0))
    return QPACK_ERR_NULL_PARAM;

  *bytes_written = 0;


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


  if (offset >= buf_size)
    return QPACK_ERR_DECOMPRESSION;

  prefix_len = SocketHPACK_int_encode (name_encoded_len,
                                       QPACK_NAME_LENGTH_PREFIX,
                                       buf + offset,
                                       buf_size - offset);
  if (prefix_len == 0)
    return QPACK_ERR_INTEGER;


  buf[offset] |= QPACK_INSERT_LITERAL_MASK;
  if (actually_huffman_name)
    buf[offset] |= QPACK_NAME_HUFFMAN_FLAG;

  offset += prefix_len;


  if (actually_huffman_name)
    {
      if (offset + name_encoded_len > buf_size)
        return QPACK_ERR_DECOMPRESSION;
      ssize_t huff_result = SocketHPACK_huffman_encode (
          name, name_len, buf + offset, buf_size - offset);
      if (huff_result < 0)
        return QPACK_ERR_HUFFMAN;
      offset += (size_t)huff_result;
    }
  else
    {
      if (offset + name_len > buf_size)
        return QPACK_ERR_DECOMPRESSION;
      if (name_len > 0)
        memcpy (buf + offset, name, name_len);
      offset += name_len;
    }


  prefix_len = SocketHPACK_int_encode (value_encoded_len,
                                       QPACK_VALUE_LENGTH_PREFIX,
                                       buf + offset,
                                       buf_size - offset);
  if (prefix_len == 0)
    return QPACK_ERR_INTEGER;

  if (actually_huffman_value)
    buf[offset] |= QPACK_VALUE_HUFFMAN_FLAG;

  offset += prefix_len;


  if (actually_huffman_value)
    {
      if (offset + value_encoded_len > buf_size)
        return QPACK_ERR_DECOMPRESSION;
      ssize_t huff_result = SocketHPACK_huffman_encode (
          value, value_len, buf + offset, buf_size - offset);
      if (huff_result < 0)
        return QPACK_ERR_HUFFMAN;
      offset += (size_t)huff_result;
    }
  else
    {
      if (offset + value_len > buf_size)
        return QPACK_ERR_DECOMPRESSION;
      if (value_len > 0)
        memcpy (buf + offset, value, value_len);
      offset += value_len;
    }

  *bytes_written = offset;
  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_decode_insert_literal_name (const unsigned char *buf,
                                        size_t buf_len,
                                        SocketQPACK_Table_T table,
                                        unsigned char *name_out,
                                        size_t name_out_size,
                                        size_t *name_len_out,
                                        unsigned char *value_out,
                                        size_t value_out_size,
                                        size_t *value_len_out,
                                        size_t *bytes_consumed)
{
  size_t offset = 0;
  uint64_t name_len;
  uint64_t value_len;
  size_t consumed;
  bool name_huffman;
  bool value_huffman;
  SocketHPACK_Result hpack_result;
  SocketQPACK_Result qpack_result;

  if (buf == NULL || bytes_consumed == NULL)
    return QPACK_ERR_NULL_PARAM;

  if (name_out == NULL || value_out == NULL)
    return QPACK_ERR_NULL_PARAM;

  if (name_len_out == NULL || value_len_out == NULL)
    return QPACK_ERR_NULL_PARAM;

  *bytes_consumed = 0;
  *name_len_out = 0;
  *value_len_out = 0;

  if (buf_len == 0)
    return QPACK_INCOMPLETE;


  if ((buf[0] & 0xC0) != QPACK_INSERT_LITERAL_MASK)
    return QPACK_ERR_INTERNAL;


  name_huffman = (buf[0] & QPACK_NAME_HUFFMAN_FLAG) != 0;


  hpack_result = SocketHPACK_int_decode (buf + offset,
                                         buf_len - offset,
                                         QPACK_NAME_LENGTH_PREFIX,
                                         &name_len,
                                         &consumed);
  if (hpack_result == HPACK_INCOMPLETE)
    return QPACK_INCOMPLETE;
  if (hpack_result != HPACK_OK)
    return QPACK_ERR_INTEGER;

  offset += consumed;


  if (offset + name_len > buf_len)
    return QPACK_INCOMPLETE;


  if (name_huffman)
    {
      ssize_t decoded_len = SocketHPACK_huffman_decode (
          buf + offset, (size_t)name_len, name_out, name_out_size);
      if (decoded_len < 0)
        return QPACK_ERR_HUFFMAN;
      *name_len_out = (size_t)decoded_len;
    }
  else
    {
      if (name_len > name_out_size)
        return QPACK_ERR_HEADER_SIZE;
      if (name_len > 0)
        memcpy (name_out, buf + offset, (size_t)name_len);
      *name_len_out = (size_t)name_len;
    }

  offset += (size_t)name_len;


  if (offset >= buf_len)
    return QPACK_INCOMPLETE;


  value_huffman = (buf[offset] & QPACK_VALUE_HUFFMAN_FLAG) != 0;


  hpack_result = SocketHPACK_int_decode (buf + offset,
                                         buf_len - offset,
                                         QPACK_VALUE_LENGTH_PREFIX,
                                         &value_len,
                                         &consumed);
  if (hpack_result == HPACK_INCOMPLETE)
    return QPACK_INCOMPLETE;
  if (hpack_result != HPACK_OK)
    return QPACK_ERR_INTEGER;

  offset += consumed;


  if (value_len > SOCKETQPACK_MAX_HEADER_VALUE_SIZE)
    return QPACK_ERR_HEADER_SIZE;


  if (offset + value_len > buf_len)
    return QPACK_INCOMPLETE;


  if (value_huffman)
    {
      ssize_t decoded_len = SocketHPACK_huffman_decode (
          buf + offset, (size_t)value_len, value_out, value_out_size);
      if (decoded_len < 0)
        return QPACK_ERR_HUFFMAN;
      *value_len_out = (size_t)decoded_len;
    }
  else
    {
      if (value_len > value_out_size)
        return QPACK_ERR_HEADER_SIZE;
      if (value_len > 0)
        memcpy (value_out, buf + offset, (size_t)value_len);
      *value_len_out = (size_t)value_len;
    }

  offset += (size_t)value_len;


  if (table != NULL)
    {
      qpack_result = qpack_insert_literal_to_table (table,
                                                    (const char *)name_out,
                                                    *name_len_out,
                                                    (const char *)value_out,
                                                    *value_len_out);
      if (qpack_result != QPACK_OK)
        return qpack_result;
    }

  *bytes_consumed = offset;
  return QPACK_OK;
}

SocketQPACK_Table_T
SocketQPACK_Table_new (Arena_T arena, size_t max_size)
{
  SocketQPACK_Table_T table;
  size_t capacity;

  if (arena == NULL)
    return NULL;

  table = CALLOC (arena, 1, sizeof (*table));
  if (table == NULL)
    return NULL;

  capacity = SocketQPACK_estimate_capacity (max_size);

  table->entries = CALLOC (arena, capacity, sizeof (QPACK_DynamicEntry));
  if (table->entries == NULL)
    return NULL;

  table->capacity = capacity;
  table->head = 0;
  table->tail = 0;
  table->count = 0;
  table->size = 0;
  table->max_size = max_size;
  table->insert_count = 0;
  table->dropped_count = 0;
  table->known_received = 0;
  table->arena = arena;


  table->stream_refs
      = CALLOC (arena, QPACK_STREAM_REF_INIT_CAP, sizeof (QPACK_StreamRef));
  if (table->stream_refs == NULL)
    return NULL;
  table->stream_ref_count = 0;
  table->stream_ref_capacity = QPACK_STREAM_REF_INIT_CAP;

  return table;
}

SocketQPACK_Result
SocketQPACK_Table_insert_literal (SocketQPACK_Table_T table,
                                  const char *name,
                                  size_t name_len,
                                  const char *value,
                                  size_t value_len)
{
  return qpack_insert_literal_to_table (
      table, name, name_len, value, value_len);
}

size_t
SocketQPACK_Table_size (SocketQPACK_Table_T table)
{
  if (table == NULL)
    return 0;
  return table->size;
}

size_t
SocketQPACK_Table_count (SocketQPACK_Table_T table)
{
  if (table == NULL)
    return 0;
  return table->count;
}

size_t
SocketQPACK_Table_max_size (SocketQPACK_Table_T table)
{
  if (table == NULL)
    return 0;
  return table->max_size;
}

uint64_t
SocketQPACK_Table_insert_count (SocketQPACK_Table_T table)
{
  if (table == NULL)
    return 0;
  return table->insert_count;
}

uint64_t
SocketQPACK_Table_dropped_count (SocketQPACK_Table_T table)
{
  if (table == NULL)
    return 0;
  return table->dropped_count;
}

void
SocketQPACK_Table_set_max_size (SocketQPACK_Table_T table, size_t max_size)
{
  if (table == NULL)
    return;

  if (max_size > SOCKETQPACK_MAX_TABLE_SIZE)
    max_size = SOCKETQPACK_MAX_TABLE_SIZE;

  table->max_size = max_size;


  if (max_size == 0)
    {
      table->dropped_count += table->count;
      table->head = 0;
      table->tail = 0;
      table->count = 0;
      table->size = 0;
      return;
    }


  while (table->count > 0 && table->size > max_size)
    {
      QPACK_DynamicEntry *oldest = &table->entries[table->head];
      size_t entry_size
          = qpack_entry_size (oldest->name_len, oldest->value_len);

      if (entry_size > table->size)
        {
          table->head = 0;
          table->tail = 0;
          table->count = 0;
          table->size = 0;
          break;
        }

      table->size -= entry_size;
      table->head = RINGBUF_WRAP (table->head + 1, table->capacity);
      table->count--;
      table->dropped_count++;
    }
}

SocketQPACK_Result
SocketQPACK_Table_get (SocketQPACK_Table_T table,
                       uint64_t abs_index,
                       const char **name,
                       size_t *name_len,
                       const char **value,
                       size_t *value_len)
{
  SocketQPACK_Result result;
  size_t ring_offset;
  size_t slot;
  QPACK_DynamicEntry *entry;

  if (table == NULL)
    return QPACK_ERR_NULL_PARAM;

  if (name == NULL || name_len == NULL || value == NULL || value_len == NULL)
    return QPACK_ERR_NULL_PARAM;


  result = SocketQPACK_is_valid_absolute (
      table->insert_count, table->dropped_count, abs_index);
  if (result != QPACK_OK)
    return result;


  ring_offset = (size_t)(abs_index - table->dropped_count);
  slot = RINGBUF_WRAP (table->head + ring_offset, table->capacity);

  entry = &table->entries[slot];
  *name = entry->name;
  *name_len = entry->name_len;
  *value = entry->value;
  *value_len = entry->value_len;

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_Table_record_stream_ref (SocketQPACK_Table_T table,
                                     uint64_t stream_id,
                                     uint64_t abs_index)
{
  if (table == NULL)
    return QPACK_ERR_NULL_PARAM;


  if (table->stream_ref_count >= table->stream_ref_capacity)
    {
      if (table->stream_ref_capacity >= QPACK_MAX_STREAM_REFS)
        return QPACK_ERR_TABLE_SIZE;

      size_t new_cap = table->stream_ref_capacity * 2;
      if (new_cap > QPACK_MAX_STREAM_REFS)
        new_cap = QPACK_MAX_STREAM_REFS;

      QPACK_StreamRef *new_refs = Arena_alloc (
          table->arena, new_cap * sizeof (QPACK_StreamRef), __FILE__, __LINE__);
      if (new_refs == NULL)
        return QPACK_ERR_INTERNAL;

      memcpy (new_refs,
              table->stream_refs,
              table->stream_ref_count * sizeof (QPACK_StreamRef));

      table->stream_refs = new_refs;
      table->stream_ref_capacity = new_cap;
    }

  QPACK_StreamRef *ref = &table->stream_refs[table->stream_ref_count++];
  ref->stream_id = stream_id;
  ref->abs_index = abs_index;


  SocketQPACK_Result rc = SocketQPACK_is_valid_absolute (
      table->insert_count, table->dropped_count, abs_index);
  if (rc == QPACK_OK)
    {
      size_t ring_offset = (size_t)(abs_index - table->dropped_count);
      size_t slot = RINGBUF_WRAP (table->head + ring_offset, table->capacity);
      table->entries[slot].meta.ref_count++;
    }

  return QPACK_OK;
}

void
SocketQPACK_Table_release_stream_refs (SocketQPACK_Table_T table,
                                       uint64_t stream_id)
{
  if (table == NULL)
    return;

  size_t write = 0;
  for (size_t i = 0; i < table->stream_ref_count; i++)
    {
      if (table->stream_refs[i].stream_id == stream_id)
        {
          uint64_t abs = table->stream_refs[i].abs_index;
          SocketQPACK_Result rc = SocketQPACK_is_valid_absolute (
              table->insert_count, table->dropped_count, abs);
          if (rc == QPACK_OK)
            {
              size_t ring_off = (size_t)(abs - table->dropped_count);
              size_t slot
                  = RINGBUF_WRAP (table->head + ring_off, table->capacity);
              if (table->entries[slot].meta.ref_count > 0)
                table->entries[slot].meta.ref_count--;
            }
        }
      else
        {
          if (write != i)
            table->stream_refs[write] = table->stream_refs[i];
          write++;
        }
    }
  table->stream_ref_count = write;
}


struct SocketQPACK_Encoder
{
  Arena_T arena;
  SocketQPACK_Table_T table;
  SocketQPACK_AckState_T ack_state;
};

SocketQPACK_Encoder_T
SocketQPACK_Encoder_new (Arena_T arena, size_t max_table_size)
{
  SocketQPACK_Encoder_T encoder;

  if (arena == NULL)
    return NULL;

  encoder = CALLOC (arena, 1, sizeof (*encoder));
  if (encoder == NULL)
    return NULL;

  encoder->arena = arena;


  encoder->table = SocketQPACK_Table_new (arena, max_table_size);
  if (encoder->table == NULL)
    return NULL;


  encoder->ack_state = SocketQPACK_AckState_new (arena);
  if (encoder->ack_state == NULL)
    return NULL;

  return encoder;
}

uint64_t
SocketQPACK_Encoder_known_received_count (SocketQPACK_Encoder_T encoder)
{
  if (encoder == NULL)
    return 0;

  return SocketQPACK_AckState_get_known_received_count (encoder->ack_state);
}

bool
SocketQPACK_Encoder_is_acknowledged (SocketQPACK_Encoder_T encoder,
                                     uint64_t absolute_index)
{
  uint64_t krc;

  if (encoder == NULL)
    return false;

  krc = SocketQPACK_AckState_get_known_received_count (encoder->ack_state);


  return absolute_index < krc;
}

SocketQPACK_Result
SocketQPACK_Encoder_on_section_ack (SocketQPACK_Encoder_T encoder,
                                    uint64_t stream_id)
{
  SocketQPACKStream_Result result;
  uint64_t krc;

  if (encoder == NULL)
    return QPACK_ERR_NULL_PARAM;

  result = SocketQPACK_AckState_process_section_ack (
      encoder->ack_state, stream_id, encoder->table->insert_count);

  if (result == QPACK_STREAM_ERR_INVALID_INDEX)
    return QPACK_ERR_INVALID_INDEX;
  if (result != QPACK_STREAM_OK)
    return QPACK_ERR_INTERNAL;


  krc = SocketQPACK_AckState_get_known_received_count (encoder->ack_state);
  encoder->table->known_received = krc;

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_Encoder_on_insert_count_inc (SocketQPACK_Encoder_T encoder,
                                         uint64_t increment)
{
  SocketQPACKStream_Result result;
  uint64_t krc;
  uint64_t insert_count;
  uint64_t new_krc;

  if (encoder == NULL)
    return QPACK_ERR_NULL_PARAM;

  if (increment == 0)
    return QPACK_ERR_INVALID_INDEX;


  krc = SocketQPACK_AckState_get_known_received_count (encoder->ack_state);
  insert_count = encoder->table->insert_count;


  if (!SocketSecurity_check_add (krc, increment, &new_krc))
    return QPACK_ERR_INVALID_INDEX;

  if (new_krc > insert_count)
    return QPACK_ERR_INVALID_INDEX;

  result = SocketQPACK_AckState_process_insert_count_inc (encoder->ack_state,
                                                          increment);
  if (result != QPACK_STREAM_OK)
    return QPACK_ERR_INTERNAL;


  krc = SocketQPACK_AckState_get_known_received_count (encoder->ack_state);
  encoder->table->known_received = krc;

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_Encoder_on_stream_cancel (SocketQPACK_Encoder_T encoder,
                                      uint64_t stream_id)
{
  SocketQPACKStream_Result result;

  if (encoder == NULL)
    return QPACK_ERR_NULL_PARAM;

  result = SocketQPACK_AckState_process_stream_cancel (encoder->ack_state,
                                                       stream_id);
  if (result != QPACK_STREAM_OK)
    return QPACK_ERR_INTERNAL;

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_Encoder_register_section (SocketQPACK_Encoder_T encoder,
                                      uint64_t stream_id,
                                      uint64_t required_insert_count)
{
  SocketQPACKStream_Result result;

  if (encoder == NULL)
    return QPACK_ERR_NULL_PARAM;

  result = SocketQPACK_AckState_register_section (
      encoder->ack_state, stream_id, required_insert_count);
  if (result == QPACK_STREAM_ERR_BUFFER_FULL)
    return QPACK_ERR_TABLE_SIZE;
  if (result != QPACK_STREAM_OK)
    return QPACK_ERR_INTERNAL;

  return QPACK_OK;
}

SocketQPACK_Table_T
SocketQPACK_Encoder_get_table (SocketQPACK_Encoder_T encoder)
{
  if (encoder == NULL)
    return NULL;

  return encoder->table;
}

uint64_t
SocketQPACK_Encoder_insert_count (SocketQPACK_Encoder_T encoder)
{
  if (encoder == NULL)
    return 0;

  return encoder->table->insert_count;
}
