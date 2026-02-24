/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <string.h>

#include "http/qpack/SocketQPACK-private.h"
#include "http/qpack/SocketQPACKDecoderStream.h"

#include "core/SocketSecurity.h"
#include "core/SocketUtil.h"
#include "http/SocketHPACK.h"


#define QPACK_INT_ENCODE_BUF_SIZE 16


#define QPACK_BUFFER_GROWTH_FACTOR 2


struct SocketQPACK_DecoderStream
{
  Arena_T arena;
  uint64_t stream_id;
  unsigned char *buffer;
  size_t buffer_len;
  size_t buffer_cap;
  int initialized;
};


static SocketQPACKStream_Result
ensure_buffer_space (SocketQPACK_DecoderStream_T stream, size_t required_space)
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


  if (new_cap > QPACK_DECODER_STREAM_MAX_BUFSIZE)
    {
      if (needed > QPACK_DECODER_STREAM_MAX_BUFSIZE)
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
append_to_buffer (SocketQPACK_DecoderStream_T stream,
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
encode_and_append_int (SocketQPACK_DecoderStream_T stream,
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

SocketQPACK_DecoderStream_T
SocketQPACK_DecoderStream_new (Arena_T arena, uint64_t stream_id)
{
  SocketQPACK_DecoderStream_T stream;

  if (arena == NULL)
    return NULL;

  stream = CALLOC (arena, 1, sizeof (*stream));
  if (stream == NULL)
    return NULL;

  stream->arena = arena;
  stream->stream_id = stream_id;
  stream->initialized = 0;
  stream->buffer_len = 0;


  stream->buffer_cap = QPACK_DECODER_STREAM_DEFAULT_BUFSIZE;
  stream->buffer = ALLOC (arena, stream->buffer_cap);
  if (stream->buffer == NULL)
    return NULL;

  return stream;
}

SocketQPACKStream_Result
SocketQPACK_DecoderStream_init (SocketQPACK_DecoderStream_T stream)
{
  if (stream == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  if (stream->initialized)
    return QPACK_STREAM_ERR_ALREADY_INIT;

  stream->initialized = 1;
  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_DecoderStream_validate_type (uint8_t type_byte)
{
  if (type_byte == QPACK_DECODER_STREAM_TYPE)
    return QPACK_STREAM_OK;

  return QPACK_STREAM_ERR_INVALID_TYPE;
}

SocketQPACKStream_Result
SocketQPACK_DecoderStream_validate_id (SocketQPACK_DecoderStream_T stream,
                                       uint64_t stream_id)
{
  if (stream == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  if (stream->stream_id == stream_id)
    return QPACK_STREAM_OK;

  return QPACK_STREAM_ERR_INVALID_TYPE;
}

bool
SocketQPACK_DecoderStream_is_open (SocketQPACK_DecoderStream_T stream)
{
  if (stream == NULL)
    return false;

  return stream->initialized != 0;
}

uint64_t
SocketQPACK_DecoderStream_get_id (SocketQPACK_DecoderStream_T stream)
{
  if (stream == NULL)
    return 0;

  return stream->stream_id;
}

SocketQPACKStream_Result
SocketQPACK_DecoderStream_write_section_ack (SocketQPACK_DecoderStream_T stream,
                                             uint64_t stream_id)
{
  if (stream == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  if (!stream->initialized)
    return QPACK_STREAM_ERR_NOT_INIT;

  return encode_and_append_int (stream,
                                stream_id,
                                QPACK_DINSTR_SECTION_ACK_PREFIX,
                                QPACK_DINSTR_SECTION_ACK_MASK);
}

SocketQPACKStream_Result
SocketQPACK_DecoderStream_write_stream_cancel (
    SocketQPACK_DecoderStream_T stream, uint64_t stream_id)
{
  if (stream == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  if (!stream->initialized)
    return QPACK_STREAM_ERR_NOT_INIT;

  return encode_and_append_int (stream,
                                stream_id,
                                QPACK_DINSTR_STREAM_CANCEL_PREFIX,
                                QPACK_DINSTR_STREAM_CANCEL_MASK);
}

SocketQPACKStream_Result
SocketQPACK_DecoderStream_write_insert_count_inc (
    SocketQPACK_DecoderStream_T stream, uint64_t increment)
{
  if (stream == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  if (!stream->initialized)
    return QPACK_STREAM_ERR_NOT_INIT;


  if (increment == 0)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  return encode_and_append_int (stream,
                                increment,
                                QPACK_DINSTR_INSERT_COUNT_INC_PREFIX,
                                QPACK_DINSTR_INSERT_COUNT_INC_MASK);
}

const unsigned char *
SocketQPACK_DecoderStream_get_buffer (SocketQPACK_DecoderStream_T stream,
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
SocketQPACK_DecoderStream_reset_buffer (SocketQPACK_DecoderStream_T stream)
{
  if (stream == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  stream->buffer_len = 0;
  return QPACK_STREAM_OK;
}

size_t
SocketQPACK_DecoderStream_buffer_size (SocketQPACK_DecoderStream_T stream)
{
  if (stream == NULL)
    return 0;

  return stream->buffer_len;
}

SocketQPACK_DecoderInstrType
SocketQPACK_identify_decoder_instruction (uint8_t first_byte)
{
  if ((first_byte & 0x80) != 0)
    return QPACK_DINSTR_TYPE_SECTION_ACK;

  if ((first_byte & 0xC0) == 0x40)
    return QPACK_DINSTR_TYPE_STREAM_CANCEL;

  if ((first_byte & 0xC0) == 0x00)
    return QPACK_DINSTR_TYPE_INSERT_COUNT_INC;

  return QPACK_DINSTR_TYPE_UNKNOWN;
}

SocketQPACKStream_Result
SocketQPACK_decode_section_ack (const unsigned char *input,
                                size_t input_len,
                                uint64_t *stream_id,
                                size_t *consumed)
{
  SocketHPACK_Result hpack_result;

  if (input == NULL || stream_id == NULL || consumed == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  *consumed = 0;


  if (input_len < 1)
    return QPACK_STREAM_ERR_BUFFER_FULL;


  if ((input[0] & QPACK_DINSTR_SECTION_ACK_MASK)
      != QPACK_DINSTR_SECTION_ACK_MASK)
    return QPACK_STREAM_ERR_INTERNAL;


  hpack_result = SocketHPACK_int_decode (
      input, input_len, QPACK_DINSTR_SECTION_ACK_PREFIX, stream_id, consumed);

  if (hpack_result == HPACK_INCOMPLETE)
    return QPACK_STREAM_ERR_BUFFER_FULL;

  if (hpack_result != HPACK_OK)
    return QPACK_STREAM_ERR_INTERNAL;

  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_decode_stream_cancel (const unsigned char *input,
                                  size_t input_len,
                                  uint64_t *stream_id,
                                  size_t *consumed)
{
  SocketHPACK_Result hpack_result;

  if (input == NULL || stream_id == NULL || consumed == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  *consumed = 0;


  if (input_len < 1)
    return QPACK_STREAM_ERR_BUFFER_FULL;


  if ((input[0] & 0xC0) != QPACK_DINSTR_STREAM_CANCEL_MASK)
    return QPACK_STREAM_ERR_INTERNAL;


  hpack_result = SocketHPACK_int_decode (
      input, input_len, QPACK_DINSTR_STREAM_CANCEL_PREFIX, stream_id, consumed);

  if (hpack_result == HPACK_INCOMPLETE)
    return QPACK_STREAM_ERR_BUFFER_FULL;

  if (hpack_result != HPACK_OK)
    return QPACK_STREAM_ERR_INTERNAL;

  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_stream_cancel_validate_id (uint64_t stream_id)
{
  if (stream_id == 0)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_stream_cancel_release_refs (SocketQPACK_Table_T table,
                                        uint64_t stream_id)
{
  if (table == NULL)
    return QPACK_STREAM_OK;

  SocketQPACK_Table_release_stream_refs (table, stream_id);

  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_decode_insert_count_inc (const unsigned char *input,
                                     size_t input_len,
                                     uint64_t *increment,
                                     size_t *consumed)
{
  SocketHPACK_Result hpack_result;

  if (input == NULL || increment == NULL || consumed == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  *consumed = 0;


  if (input_len < 1)
    return QPACK_STREAM_ERR_BUFFER_FULL;


  if ((input[0] & 0xC0) != 0x00)
    return QPACK_STREAM_ERR_INTERNAL;


  hpack_result = SocketHPACK_int_decode (input,
                                         input_len,
                                         QPACK_DINSTR_INSERT_COUNT_INC_PREFIX,
                                         increment,
                                         consumed);

  if (hpack_result == HPACK_INCOMPLETE)
    return QPACK_STREAM_ERR_BUFFER_FULL;

  if (hpack_result != HPACK_OK)
    return QPACK_STREAM_ERR_INTERNAL;


  if (*increment == 0)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_encode_insert_count_inc (unsigned char *output,
                                     size_t output_size,
                                     uint64_t increment,
                                     size_t *bytes_written)
{
  size_t int_len;

  if (output == NULL || bytes_written == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  *bytes_written = 0;

  if (increment == 0)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  int_len = SocketHPACK_int_encode (
      increment, QPACK_DINSTR_INSERT_COUNT_INC_PREFIX, output, output_size);
  if (int_len == 0)
    return QPACK_STREAM_ERR_BUFFER_FULL;

  *bytes_written = int_len;
  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_apply_insert_count_inc (uint64_t *known_received_count,
                                    uint64_t insert_count,
                                    uint64_t increment)
{
  uint64_t new_count;

  if (known_received_count == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  if (increment == 0)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  if (increment > UINT64_MAX - *known_received_count)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  new_count = *known_received_count + increment;

  if (new_count > insert_count)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  *known_received_count = new_count;
  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_validate_insert_count_inc (uint64_t known_received_count,
                                       uint64_t insert_count,
                                       uint64_t increment)
{
  uint64_t new_count;

  if (increment == 0)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  if (increment > UINT64_MAX - known_received_count)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  new_count = known_received_count + increment;

  if (new_count > insert_count)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_decode_decoder_instruction (const unsigned char *input,
                                        size_t input_len,
                                        SocketQPACK_DecoderInstruction *instr,
                                        size_t *consumed)
{
  SocketQPACK_DecoderInstrType type;
  SocketQPACKStream_Result result;

  if (instr == NULL || consumed == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  *consumed = 0;
  instr->type = QPACK_DINSTR_TYPE_UNKNOWN;
  instr->value = 0;

  if (input_len < 1)
    return QPACK_STREAM_ERR_BUFFER_FULL;

  type = SocketQPACK_identify_decoder_instruction (input[0]);

  switch (type)
    {
    case QPACK_DINSTR_TYPE_SECTION_ACK:
      result = SocketQPACK_decode_section_ack (
          input, input_len, &instr->value, consumed);
      break;

    case QPACK_DINSTR_TYPE_STREAM_CANCEL:
      result = SocketQPACK_decode_stream_cancel (
          input, input_len, &instr->value, consumed);
      break;

    case QPACK_DINSTR_TYPE_INSERT_COUNT_INC:
      result = SocketQPACK_decode_insert_count_inc (
          input, input_len, &instr->value, consumed);
      break;

    default:
      return QPACK_STREAM_ERR_INTERNAL;
    }

  if (result == QPACK_STREAM_OK)
    instr->type = type;

  return result;
}


#define QPACK_ACK_STATE_DEFAULT_CAPACITY 64


#define QPACK_ACK_STATE_MAX_PENDING 4096


typedef struct
{
  uint64_t stream_id;
  uint64_t required_insert_count;
  int occupied;
} QPACKPendingEntry;


struct SocketQPACK_AckState
{
  Arena_T arena;
  uint64_t known_received_count;
  QPACKPendingEntry *pending;
  size_t pending_capacity;
  size_t pending_count;
};


static inline size_t
hash_stream_id (uint64_t stream_id, size_t capacity)
{
  uint64_t hash = stream_id * 0x9E3779B97F4A7C15ULL;
  return (size_t)(hash & (capacity - 1));
}


#define QPACK_ACK_STATE_MAX_PROBES 16


static bool
find_pending_slot (SocketQPACK_AckState_T state,
                   uint64_t stream_id,
                   size_t *idx)
{
  size_t start = hash_stream_id (stream_id, state->pending_capacity);
  size_t i = start;
  size_t probes = 0;

  do
    {
      if (++probes > QPACK_ACK_STATE_MAX_PROBES)
        {
          *idx = start;
          return false;
        }

      QPACKPendingEntry *entry = &state->pending[i];

      if (!entry->occupied)
        {
          *idx = i;
          return false;
        }

      if (entry->stream_id == stream_id)
        {
          *idx = i;
          return true;
        }

      i = (i + 1) & (state->pending_capacity - 1);
    }
  while (i != start);

  *idx = start;
  return false;
}

SocketQPACK_AckState_T
SocketQPACK_AckState_new (Arena_T arena)
{
  SocketQPACK_AckState_T state;

  if (arena == NULL)
    return NULL;

  state = CALLOC (arena, 1, sizeof (*state));
  if (state == NULL)
    return NULL;

  state->arena = arena;
  state->known_received_count = 0;
  state->pending_count = 0;

  state->pending_capacity = QPACK_ACK_STATE_DEFAULT_CAPACITY;
  state->pending
      = CALLOC (arena, state->pending_capacity, sizeof (QPACKPendingEntry));
  if (state->pending == NULL)
    return NULL;

  return state;
}

SocketQPACKStream_Result
SocketQPACK_AckState_register_section (SocketQPACK_AckState_T state,
                                       uint64_t stream_id,
                                       uint64_t required_insert_count)
{
  size_t idx;
  bool found;

  if (state == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  if (required_insert_count == 0)
    return QPACK_STREAM_OK;

  if (state->pending_count >= (state->pending_capacity * 3 / 4))
    {
      if (state->pending_capacity >= QPACK_ACK_STATE_MAX_PENDING)
        return QPACK_STREAM_ERR_BUFFER_FULL;
    }

  found = find_pending_slot (state, stream_id, &idx);

  if (found)
    {
      if (required_insert_count > state->pending[idx].required_insert_count)
        state->pending[idx].required_insert_count = required_insert_count;
    }
  else
    {
      state->pending[idx].stream_id = stream_id;
      state->pending[idx].required_insert_count = required_insert_count;
      state->pending[idx].occupied = 1;
      state->pending_count++;
    }

  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_AckState_process_section_ack (SocketQPACK_AckState_T state,
                                          uint64_t stream_id,
                                          uint64_t insert_count)
{
  size_t idx;
  bool found;
  uint64_t ric;

  if (state == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  found = find_pending_slot (state, stream_id, &idx);

  if (!found)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  ric = state->pending[idx].required_insert_count;


  if (ric > insert_count)
    ric = insert_count;

  if (ric > state->known_received_count)
    state->known_received_count = ric;

  state->pending[idx].occupied = 0;
  state->pending[idx].stream_id = 0;
  state->pending[idx].required_insert_count = 0;
  state->pending_count--;

  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_AckState_process_stream_cancel (SocketQPACK_AckState_T state,
                                            uint64_t stream_id)
{
  size_t idx;
  bool found;

  if (state == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  found = find_pending_slot (state, stream_id, &idx);

  if (found)
    {
      state->pending[idx].occupied = 0;
      state->pending[idx].stream_id = 0;
      state->pending[idx].required_insert_count = 0;
      state->pending_count--;
    }

  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_AckState_process_insert_count_inc (SocketQPACK_AckState_T state,
                                               uint64_t increment)
{
  uint64_t new_krc;

  if (state == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  if (increment == 0)
    return QPACK_STREAM_ERR_INVALID_INDEX;


  if (!SocketSecurity_check_add (
          state->known_received_count, increment, &new_krc))
    {
      return QPACK_STREAM_ERR_INVALID_INDEX;
    }

  state->known_received_count = new_krc;

  return QPACK_STREAM_OK;
}

uint64_t
SocketQPACK_AckState_get_known_received_count (SocketQPACK_AckState_T state)
{
  if (state == NULL)
    return 0;

  return state->known_received_count;
}

bool
SocketQPACK_AckState_can_evict (SocketQPACK_AckState_T state,
                                uint64_t abs_index)
{
  if (state == NULL)
    return false;

  return abs_index < state->known_received_count;
}


#define QPACK_DECODER_SYNC_DEFAULT_THRESHOLD 1


struct SocketQPACK_DecoderSync
{
  Arena_T arena;
  SocketQPACK_DecoderStream_T decoder_stream;


  uint64_t local_insert_count;
  uint64_t last_communicated_count;
  uint64_t coalesce_threshold;
};

SocketQPACK_DecoderSync_T
SocketQPACK_DecoderSync_new (Arena_T arena,
                             SocketQPACK_DecoderStream_T decoder_stream)
{
  SocketQPACK_DecoderSync_T sync;

  if (arena == NULL || decoder_stream == NULL)
    return NULL;

  sync = CALLOC (arena, 1, sizeof (*sync));
  if (sync == NULL)
    return NULL;

  sync->arena = arena;
  sync->decoder_stream = decoder_stream;
  sync->local_insert_count = 0;
  sync->last_communicated_count = 0;
  sync->coalesce_threshold = QPACK_DECODER_SYNC_DEFAULT_THRESHOLD;

  return sync;
}

SocketQPACKStream_Result
SocketQPACK_DecoderSync_on_section_decoded (SocketQPACK_DecoderSync_T sync,
                                            uint64_t stream_id,
                                            uint64_t required_insert_count)
{
  if (sync == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;


  if (required_insert_count == 0)
    return QPACK_STREAM_OK;

  return SocketQPACK_DecoderStream_write_section_ack (sync->decoder_stream,
                                                      stream_id);
}

SocketQPACKStream_Result
SocketQPACK_DecoderSync_on_stream_reset (SocketQPACK_DecoderSync_T sync,
                                         uint64_t stream_id)
{
  if (sync == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  return SocketQPACK_DecoderStream_write_stream_cancel (sync->decoder_stream,
                                                        stream_id);
}

SocketQPACKStream_Result
SocketQPACK_DecoderSync_on_insert_received (SocketQPACK_DecoderSync_T sync,
                                            uint64_t count)
{
  uint64_t pending;
  SocketQPACKStream_Result result;

  if (sync == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;


  if (!SocketSecurity_check_add (
          sync->local_insert_count, count, &sync->local_insert_count))
    {
      sync->local_insert_count = UINT64_MAX;
    }


  pending = sync->local_insert_count - sync->last_communicated_count;
  if (pending >= sync->coalesce_threshold)
    {
      result = SocketQPACK_DecoderStream_write_insert_count_inc (
          sync->decoder_stream, pending);
      if (result != QPACK_STREAM_OK)
        return result;

      sync->last_communicated_count = sync->local_insert_count;
    }

  return QPACK_STREAM_OK;
}

SocketQPACKStream_Result
SocketQPACK_DecoderSync_flush (SocketQPACK_DecoderSync_T sync)
{
  uint64_t pending;
  SocketQPACKStream_Result result;

  if (sync == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;

  pending = sync->local_insert_count - sync->last_communicated_count;
  if (pending == 0)
    return QPACK_STREAM_OK;

  result = SocketQPACK_DecoderStream_write_insert_count_inc (
      sync->decoder_stream, pending);
  if (result != QPACK_STREAM_OK)
    return result;

  sync->last_communicated_count = sync->local_insert_count;

  return QPACK_STREAM_OK;
}

uint64_t
SocketQPACK_DecoderSync_get_insert_count (SocketQPACK_DecoderSync_T sync)
{
  if (sync == NULL)
    return 0;

  return sync->local_insert_count;
}

uint64_t
SocketQPACK_DecoderSync_get_acknowledged_count (SocketQPACK_DecoderSync_T sync)
{
  if (sync == NULL)
    return 0;

  return sync->last_communicated_count;
}

SocketQPACKStream_Result
SocketQPACK_DecoderSync_set_coalesce_threshold (SocketQPACK_DecoderSync_T sync,
                                                uint64_t threshold)
{
  if (sync == NULL)
    return QPACK_STREAM_ERR_NULL_PARAM;


  if (threshold == 0)
    return QPACK_STREAM_ERR_INVALID_INDEX;

  sync->coalesce_threshold = threshold;

  return QPACK_STREAM_OK;
}

uint64_t
SocketQPACK_DecoderSync_get_coalesce_threshold (SocketQPACK_DecoderSync_T sync)
{
  if (sync == NULL)
    return 0;

  return sync->coalesce_threshold;
}
