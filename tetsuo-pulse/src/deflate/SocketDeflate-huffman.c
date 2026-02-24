/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "deflate/SocketDeflate.h"

#include "core/Arena.h"
#include "core/SocketUtil.h"

#include <pthread.h>
#include <string.h>


#define HUFFMAN_FAST_BITS 9
#define HUFFMAN_FAST_SIZE (1 << HUFFMAN_FAST_BITS)
#define HUFFMAN_FAST_MASK (HUFFMAN_FAST_SIZE - 1)


#define HUFFMAN_SECONDARY_MARKER 16


#define HUFFMAN_MAX_SECONDARY_BITS (DEFLATE_MAX_BITS - HUFFMAN_FAST_BITS)
#define HUFFMAN_MAX_SECONDARY_SIZE (1 << HUFFMAN_MAX_SECONDARY_BITS)


typedef struct
{
  uint16_t symbol;
  uint8_t bits;
} HuffmanEntry;


struct SocketDeflate_HuffmanTable
{
  HuffmanEntry *primary;
  HuffmanEntry *secondary;
  unsigned int secondary_count;
  unsigned int secondary_size;
  unsigned int max_bits;
  unsigned int num_codes;
  Arena_T arena;
};


static SocketDeflate_HuffmanTable_T fixed_litlen_table = NULL;
static SocketDeflate_HuffmanTable_T fixed_dist_table = NULL;
static int fixed_tables_initialized = 0;
static pthread_once_t fixed_tables_once = PTHREAD_ONCE_INIT;
static Arena_T fixed_tables_arena = NULL;


static void
count_code_lengths (const uint8_t *lengths,
                    unsigned int count,
                    unsigned int bl_count[DEFLATE_MAX_BITS + 1])
{
  unsigned int i;

  memset (bl_count, 0, (DEFLATE_MAX_BITS + 1) * sizeof (unsigned int));

  for (i = 0; i < count; i++)
    {
      if (lengths[i] <= DEFLATE_MAX_BITS)
        bl_count[lengths[i]]++;
    }
}


static SocketDeflate_Result
validate_huffman_tree (const unsigned int bl_count[DEFLATE_MAX_BITS + 1],
                       unsigned int max_bits)
{
  unsigned int left;
  unsigned int bits;


  left = 1;

  for (bits = 1; bits <= max_bits; bits++)
    {
      left <<= 1;


      if (bl_count[bits] > left)
        {
          return DEFLATE_ERROR_HUFFMAN_TREE;
        }
      left -= bl_count[bits];
    }


  return DEFLATE_OK;
}


static void
compute_first_codes (const unsigned int bl_count[DEFLATE_MAX_BITS + 1],
                     unsigned int max_bits,
                     unsigned int next_code[DEFLATE_MAX_BITS + 1])
{
  unsigned int code = 0;
  unsigned int bits;

  next_code[0] = 0;

  for (bits = 1; bits <= max_bits; bits++)
    {
      code = (code + bl_count[bits - 1]) << 1;
      next_code[bits] = code;
    }
}


static void
fill_primary_entry (SocketDeflate_HuffmanTable_T table,
                    unsigned int code,
                    unsigned int bits,
                    unsigned int symbol)
{
  unsigned int reversed;
  unsigned int fill;
  unsigned int step;
  unsigned int i;


  reversed = SocketDeflate_reverse_bits (code, bits);


  fill = 1U << bits;
  step = fill;

  for (i = reversed; i < HUFFMAN_FAST_SIZE; i += step)
    {
      table->primary[i].symbol = (uint16_t)symbol;
      table->primary[i].bits = (uint8_t)bits;
    }
}


static HuffmanEntry *
get_or_create_secondary (SocketDeflate_HuffmanTable_T table,
                         unsigned int prefix)
{
  unsigned int secondary_idx;
  unsigned int i;
  HuffmanEntry *secondary_table;

  if (table->primary[prefix].bits == HUFFMAN_SECONDARY_MARKER)
    {
      secondary_idx = table->primary[prefix].symbol;
    }
  else
    {
      secondary_idx = table->secondary_count++;
      table->primary[prefix].symbol = (uint16_t)secondary_idx;
      table->primary[prefix].bits = HUFFMAN_SECONDARY_MARKER;


      secondary_table
          = &table->secondary[secondary_idx * HUFFMAN_MAX_SECONDARY_SIZE];
      for (i = 0; i < HUFFMAN_MAX_SECONDARY_SIZE; i++)
        {
          secondary_table[i].symbol = 0;
          secondary_table[i].bits = 0;
        }
    }

  return &table->secondary[secondary_idx * HUFFMAN_MAX_SECONDARY_SIZE];
}


static void
fill_secondary_entry (HuffmanEntry *secondary_table,
                      unsigned int reversed_code,
                      unsigned int bits,
                      unsigned int symbol)
{
  unsigned int secondary_bits = bits - HUFFMAN_FAST_BITS;
  unsigned int secondary_index = reversed_code >> HUFFMAN_FAST_BITS;
  unsigned int step = 1U << secondary_bits;
  unsigned int i;

  for (i = secondary_index; i < HUFFMAN_MAX_SECONDARY_SIZE; i += step)
    {
      secondary_table[i].symbol = (uint16_t)symbol;
      secondary_table[i].bits = (uint8_t)bits;
    }
}


SocketDeflate_HuffmanTable_T
SocketDeflate_HuffmanTable_new (Arena_T arena)
{
  SocketDeflate_HuffmanTable_T table;

  table = ALLOC (arena, sizeof (*table));


  table->primary = ALLOC (arena, HUFFMAN_FAST_SIZE * sizeof (HuffmanEntry));


  table->secondary = ALLOC (arena,
                            HUFFMAN_FAST_SIZE * HUFFMAN_MAX_SECONDARY_SIZE
                                * sizeof (HuffmanEntry));

  table->secondary_count = 0;
  table->secondary_size = HUFFMAN_FAST_SIZE * HUFFMAN_MAX_SECONDARY_SIZE;
  table->max_bits = 0;
  table->num_codes = 0;
  table->arena = arena;

  return table;
}

SocketDeflate_Result
SocketDeflate_HuffmanTable_build (SocketDeflate_HuffmanTable_T table,
                                  const uint8_t *lengths,
                                  unsigned int count,
                                  unsigned int max_bits)
{
  unsigned int bl_count[DEFLATE_MAX_BITS + 1];
  unsigned int next_code[DEFLATE_MAX_BITS + 1];
  SocketDeflate_Result result;
  unsigned int i;
  unsigned int symbol;
  unsigned int code;
  unsigned int len;
  unsigned int prefix;


  if (max_bits > DEFLATE_MAX_BITS)
    max_bits = DEFLATE_MAX_BITS;


  count_code_lengths (lengths, count, bl_count);


  bl_count[0] = 0;


  result = validate_huffman_tree (bl_count, max_bits);
  if (result != DEFLATE_OK)
    return result;


  for (i = 0; i < HUFFMAN_FAST_SIZE; i++)
    {
      table->primary[i].symbol = 0;
      table->primary[i].bits = 0;
    }


  table->secondary_count = 0;


  compute_first_codes (bl_count, max_bits, next_code);


  table->max_bits = 0;
  table->num_codes = 0;

  for (symbol = 0; symbol < count; symbol++)
    {
      len = lengths[symbol];

      if (len == 0)
        continue;

      if (len > max_bits)
        return DEFLATE_ERROR_HUFFMAN_TREE;


      code = next_code[len]++;
      if (code >= (1U << len))
        return DEFLATE_ERROR_HUFFMAN_TREE;


      if (len > table->max_bits)
        table->max_bits = len;

      table->num_codes++;

      if (len <= HUFFMAN_FAST_BITS)
        {
          fill_primary_entry (table, code, len, symbol);
        }
      else
        {
          unsigned int reversed_code = SocketDeflate_reverse_bits (code, len);
          prefix = reversed_code & HUFFMAN_FAST_MASK;
          HuffmanEntry *sec = get_or_create_secondary (table, prefix);
          fill_secondary_entry (sec, reversed_code, len, symbol);
        }
    }


  if (table->max_bits == 0)
    table->max_bits = 1;

  return DEFLATE_OK;
}

SocketDeflate_Result
SocketDeflate_HuffmanTable_decode (SocketDeflate_HuffmanTable_T table,
                                   SocketDeflate_BitReader_T reader,
                                   uint16_t *symbol)
{
  uint32_t bits;
  HuffmanEntry entry;
  SocketDeflate_Result result;
  unsigned int primary_idx;
  unsigned int secondary_idx;
  HuffmanEntry *secondary_table;
  unsigned int remaining_bits;


  result = SocketDeflate_BitReader_peek (reader, table->max_bits, &bits);
  if (result == DEFLATE_INCOMPLETE)
    {
      size_t avail = SocketDeflate_BitReader_bits_available (reader);
      if (avail == 0)
        return DEFLATE_INCOMPLETE;

      result
          = SocketDeflate_BitReader_peek (reader, (unsigned int)avail, &bits);
      if (result != DEFLATE_OK)
        return result;
    }


  primary_idx = bits & HUFFMAN_FAST_MASK;
  entry = table->primary[primary_idx];

  if (entry.bits > 0 && entry.bits <= DEFLATE_MAX_BITS)
    {
      *symbol = entry.symbol;
      SocketDeflate_BitReader_consume (reader, entry.bits);
      return DEFLATE_OK;
    }

  if (entry.bits == HUFFMAN_SECONDARY_MARKER)
    {
      secondary_idx = entry.symbol;
      secondary_table
          = &table->secondary[secondary_idx * HUFFMAN_MAX_SECONDARY_SIZE];


      remaining_bits
          = (bits >> HUFFMAN_FAST_BITS) & (HUFFMAN_MAX_SECONDARY_SIZE - 1);
      entry = secondary_table[remaining_bits];

      if (entry.bits > 0)
        {
          *symbol = entry.symbol;
          SocketDeflate_BitReader_consume (reader, entry.bits);
          return DEFLATE_OK;
        }
    }


  return DEFLATE_ERROR_INVALID_CODE;
}

void
SocketDeflate_HuffmanTable_reset (SocketDeflate_HuffmanTable_T table)
{
  unsigned int i;


  for (i = 0; i < HUFFMAN_FAST_SIZE; i++)
    {
      table->primary[i].symbol = 0;
      table->primary[i].bits = 0;
    }

  table->secondary_count = 0;
  table->max_bits = 0;
  table->num_codes = 0;
}


static void
fixed_tables_init_once (void)
{
  Arena_T arena = fixed_tables_arena;
  SocketDeflate_Result result;


  fixed_litlen_table = SocketDeflate_HuffmanTable_new (arena);
  result = SocketDeflate_HuffmanTable_build (fixed_litlen_table,
                                             deflate_fixed_litlen_lengths,
                                             DEFLATE_LITLEN_CODES,
                                             DEFLATE_MAX_BITS);
  if (result != DEFLATE_OK)
    return;


  fixed_dist_table = SocketDeflate_HuffmanTable_new (arena);
  result = SocketDeflate_HuffmanTable_build (fixed_dist_table,
                                             deflate_fixed_dist_lengths,
                                             DEFLATE_DIST_CODES,
                                             DEFLATE_MAX_BITS);
  if (result != DEFLATE_OK)
    return;

  fixed_tables_initialized = 1;
}

SocketDeflate_Result
SocketDeflate_fixed_tables_init (Arena_T arena)
{
  if (!fixed_tables_initialized)
    {
      fixed_tables_arena = arena;
      pthread_once (&fixed_tables_once, fixed_tables_init_once);
    }

  return fixed_tables_initialized ? DEFLATE_OK : DEFLATE_ERROR;
}

SocketDeflate_HuffmanTable_T
SocketDeflate_get_fixed_litlen_table (void)
{
  return fixed_litlen_table;
}

SocketDeflate_HuffmanTable_T
SocketDeflate_get_fixed_dist_table (void)
{
  return fixed_dist_table;
}
