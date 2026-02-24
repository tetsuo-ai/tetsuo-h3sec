/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "deflate/SocketDeflate.h"

#include "core/Arena.h"
#include "core/SocketUtil.h"

#include <string.h>


#define DEFLATE_REFILL_THRESHOLD 32


struct SocketDeflate_BitReader
{
  uint64_t bits;
  int bits_avail;


  const uint8_t *input;
  size_t input_len;
  size_t in_pos;
};


static inline void
refill_bits (SocketDeflate_BitReader_T reader)
{
  while (reader->bits_avail <= DEFLATE_REFILL_THRESHOLD
         && reader->in_pos < reader->input_len)
    {
      reader->bits |= (uint64_t)reader->input[reader->in_pos++]
                      << reader->bits_avail;
      reader->bits_avail += 8;
    }
}


SocketDeflate_BitReader_T
SocketDeflate_BitReader_new (Arena_T arena)
{
  SocketDeflate_BitReader_T reader;

  reader = ALLOC (arena, sizeof (*reader));
  reader->bits = 0;
  reader->bits_avail = 0;
  reader->input = NULL;
  reader->input_len = 0;
  reader->in_pos = 0;

  return reader;
}

void
SocketDeflate_BitReader_init (SocketDeflate_BitReader_T reader,
                              const uint8_t *data,
                              size_t size)
{
  reader->bits = 0;
  reader->bits_avail = 0;
  reader->input = data;
  reader->input_len = size;
  reader->in_pos = 0;
}

SocketDeflate_Result
SocketDeflate_BitReader_read (SocketDeflate_BitReader_T reader,
                              unsigned int n,
                              uint32_t *value)
{
  if (n == 0 || n > DEFLATE_MAX_BITS_READ)
    return DEFLATE_ERROR;


  refill_bits (reader);

  if (reader->bits_avail < (int)n)
    return DEFLATE_INCOMPLETE;


  *value = (uint32_t)(reader->bits & BITMASK64 (n));


  reader->bits >>= n;
  reader->bits_avail -= n;

  return DEFLATE_OK;
}

SocketDeflate_Result
SocketDeflate_BitReader_peek (SocketDeflate_BitReader_T reader,
                              unsigned int n,
                              uint32_t *value)
{
  if (n == 0 || n > DEFLATE_MAX_BITS_READ)
    return DEFLATE_ERROR;


  refill_bits (reader);

  if (reader->bits_avail < (int)n)
    return DEFLATE_INCOMPLETE;


  *value = (uint32_t)(reader->bits & BITMASK64 (n));

  return DEFLATE_OK;
}

void
SocketDeflate_BitReader_consume (SocketDeflate_BitReader_T reader,
                                 unsigned int n)
{
  if ((int)n > reader->bits_avail)
    n = reader->bits_avail;

  reader->bits >>= n;
  reader->bits_avail -= n;
}

void
SocketDeflate_BitReader_align (SocketDeflate_BitReader_T reader)
{
  int discard = reader->bits_avail & 7;

  if (discard > 0)
    {
      reader->bits >>= discard;
      reader->bits_avail -= discard;
    }
}

SocketDeflate_Result
SocketDeflate_BitReader_read_bytes (SocketDeflate_BitReader_T reader,
                                    uint8_t *dest,
                                    size_t count)
{
  size_t i;


  while (count > 0 && reader->bits_avail >= 8)
    {
      *dest++ = (uint8_t)(reader->bits & 0xFF);
      reader->bits >>= 8;
      reader->bits_avail -= 8;
      count--;
    }


  if (count > 0)
    {
      size_t remaining = reader->input_len - reader->in_pos;
      if (remaining < count)
        return DEFLATE_INCOMPLETE;

      for (i = 0; i < count; i++)
        {
          dest[i] = reader->input[reader->in_pos++];
        }
    }

  return DEFLATE_OK;
}

size_t
SocketDeflate_BitReader_bits_available (SocketDeflate_BitReader_T reader)
{
  size_t remaining_bytes = reader->input_len - reader->in_pos;
  return (size_t)reader->bits_avail + (remaining_bytes * 8);
}

size_t
SocketDeflate_BitReader_bytes_remaining (SocketDeflate_BitReader_T reader)
{
  return reader->input_len - reader->in_pos;
}

size_t
SocketDeflate_BitReader_bytes_consumed (SocketDeflate_BitReader_T reader)
{
  size_t bytes_in_buffer = (size_t)(reader->bits_avail / 8);
  return reader->in_pos - bytes_in_buffer;
}

int
SocketDeflate_BitReader_at_end (SocketDeflate_BitReader_T reader)
{
  return (reader->bits_avail == 0) && (reader->in_pos >= reader->input_len);
}


uint32_t
SocketDeflate_reverse_bits (uint32_t value, unsigned int nbits)
{
  uint32_t result = 0;
  unsigned int i;


  if (nbits == 0 || nbits > DEFLATE_MAX_BITS)
    return 0;

  for (i = 0; i < nbits; i++)
    {
      result = (result << 1) | (value & 1);
      value >>= 1;
    }

  return result;
}


struct SocketDeflate_BitWriter
{
  uint8_t *data;
  size_t capacity;
  size_t pos;


  uint64_t bits;
  int bits_pending;
};


static inline SocketDeflate_Result
flush_bytes (SocketDeflate_BitWriter_T writer)
{
  while (writer->bits_pending >= 8)
    {
      if (writer->pos >= writer->capacity)
        return DEFLATE_ERROR;


      writer->data[writer->pos++] = (uint8_t)(writer->bits & 0xFF);


      writer->bits >>= 8;
      writer->bits_pending -= 8;
    }

  return DEFLATE_OK;
}


SocketDeflate_BitWriter_T
SocketDeflate_BitWriter_new (Arena_T arena)
{
  SocketDeflate_BitWriter_T writer;

  writer = ALLOC (arena, sizeof (*writer));
  writer->data = NULL;
  writer->capacity = 0;
  writer->pos = 0;
  writer->bits = 0;
  writer->bits_pending = 0;

  return writer;
}

void
SocketDeflate_BitWriter_init (SocketDeflate_BitWriter_T writer,
                              uint8_t *data,
                              size_t capacity)
{
  writer->data = data;
  writer->capacity = capacity;
  writer->pos = 0;
  writer->bits = 0;
  writer->bits_pending = 0;
}

SocketDeflate_Result
SocketDeflate_BitWriter_write (SocketDeflate_BitWriter_T writer,
                               uint32_t value,
                               unsigned int n)
{
  if (n == 0 || n > DEFLATE_MAX_BITS_READ)
    return DEFLATE_ERROR;


  if (writer->bits_pending + (int)n > 64)
    return DEFLATE_OUTPUT_FULL;


  value &= BITMASK32 (n);


  writer->bits |= (uint64_t)value << writer->bits_pending;
  writer->bits_pending += n;


  return flush_bytes (writer);
}

SocketDeflate_Result
SocketDeflate_BitWriter_write_huffman (SocketDeflate_BitWriter_T writer,
                                       uint32_t code,
                                       unsigned int len)
{
  if (len == 0 || len > DEFLATE_MAX_BITS)
    return DEFLATE_ERROR;

  uint32_t reversed = SocketDeflate_reverse_bits (code, len);
  return SocketDeflate_BitWriter_write (writer, reversed, len);
}

size_t
SocketDeflate_BitWriter_flush (SocketDeflate_BitWriter_T writer)
{
  if (writer->bits_pending > 0)
    {
      if (writer->pos < writer->capacity)
        {
          writer->data[writer->pos++] = (uint8_t)(writer->bits & 0xFF);
        }
      writer->bits = 0;
      writer->bits_pending = 0;
    }

  return writer->pos;
}

void
SocketDeflate_BitWriter_align (SocketDeflate_BitWriter_T writer)
{
  if (writer->bits_pending > 0)
    {
      if (writer->pos < writer->capacity)
        {
          writer->data[writer->pos++] = (uint8_t)(writer->bits & 0xFF);
        }
      writer->bits = 0;
      writer->bits_pending = 0;
    }
}

size_t
SocketDeflate_BitWriter_sync_flush (SocketDeflate_BitWriter_T writer)
{
  SocketDeflate_BitWriter_write (writer, 0, 3);


  SocketDeflate_BitWriter_align (writer);


  SocketDeflate_BitWriter_write (writer, 0x0000, 16);


  SocketDeflate_BitWriter_write (writer, 0xFFFF, 16);


  return SocketDeflate_BitWriter_flush (writer);
}

size_t
SocketDeflate_BitWriter_size (SocketDeflate_BitWriter_T writer)
{
  return writer->pos;
}

size_t
SocketDeflate_BitWriter_capacity_remaining (SocketDeflate_BitWriter_T writer)
{
  return writer->capacity - writer->pos;
}

int
SocketDeflate_BitWriter_bits_pending (SocketDeflate_BitWriter_T writer)
{
  return writer->bits_pending;
}
