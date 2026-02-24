/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "deflate/SocketDeflate.h"

#include "core/Arena.h"

#include <stdlib.h>
#include <string.h>


#define PM_MASK_WORDS 9


typedef struct
{
  uint64_t cost;
  uint32_t symbol_mask[PM_MASK_WORDS];
} PackageItem;


typedef struct
{
  PackageItem *items;
  unsigned int count;
} MergeList;


static inline void
mask_clear (uint32_t *mask)
{
  for (int i = 0; i < PM_MASK_WORDS; i++)
    mask[i] = 0;
}

static inline void
mask_set (uint32_t *mask, unsigned int sym)
{
  mask[sym / 32] |= (1U << (sym % 32));
}

static inline int
mask_test (const uint32_t *mask, unsigned int sym)
{
  return (mask[sym / 32] >> (sym % 32)) & 1;
}


static int
pm_compare (const void *va, const void *vb)
{
  const PackageItem *a = va;
  const PackageItem *b = vb;

  if (a->cost < b->cost)
    return -1;
  if (a->cost > b->cost)
    return 1;
  return 0;
}


static void
pm_build_levels (MergeList *levels,
                 unsigned int max_bits,
                 const uint32_t *sorted_freq,
                 unsigned int num_symbols,
                 Arena_T arena)
{
  unsigned int max_items = 2 * num_symbols;


  for (unsigned int L = 1; L <= max_bits; L++)
    {
      levels[L].items = ALLOC (arena, max_items * sizeof (PackageItem));
      levels[L].count = 0;
    }


  for (unsigned int L = max_bits; L >= 1; L--)
    {
      MergeList *cur = &levels[L];


      for (unsigned int i = 0; i < num_symbols; i++)
        {
          PackageItem *item = &cur->items[cur->count++];
          item->cost = sorted_freq[i];
          mask_clear (item->symbol_mask);
          mask_set (item->symbol_mask, i);
        }


      if (L < max_bits)
        {
          MergeList *below = &levels[L + 1];


          for (unsigned int i = 0; i + 1 < below->count; i += 2)
            {
              const PackageItem *a = &below->items[i];
              const PackageItem *b = &below->items[i + 1];
              PackageItem *dst = &cur->items[cur->count++];

              dst->cost = a->cost + b->cost;
              for (int k = 0; k < PM_MASK_WORDS; k++)
                dst->symbol_mask[k] = a->symbol_mask[k] | b->symbol_mask[k];
            }
        }


      qsort (cur->items, cur->count, sizeof (PackageItem), pm_compare);
    }
}


static void
pm_extract_lengths (const MergeList *level1,
                    uint8_t *lengths,
                    const unsigned int *sorted_idx,
                    unsigned int num_symbols)
{
  unsigned int need = 2 * (num_symbols - 1);


  unsigned int symbol_count[DEFLATE_LITLEN_CODES] = { 0 };

  for (unsigned int i = 0; i < need && i < level1->count; i++)
    {
      const PackageItem *item = &level1->items[i];


      for (unsigned int s = 0; s < num_symbols; s++)
        {
          if (mask_test (item->symbol_mask, s))
            symbol_count[s]++;
        }
    }


  for (unsigned int i = 0; i < num_symbols; i++)
    {
      unsigned int orig_sym = sorted_idx[i];
      lengths[orig_sym] = (uint8_t)symbol_count[i];
    }
}


static unsigned int
collect_nonzero_symbols (const uint32_t *freqs,
                         uint8_t *lengths,
                         unsigned int count,
                         uint32_t *sorted_freq,
                         unsigned int *sorted_idx)
{
  unsigned int num_symbols = 0;

  for (unsigned int i = 0; i < count; i++)
    {
      lengths[i] = 0;
      if (freqs[i] > 0)
        {
          sorted_freq[num_symbols] = freqs[i];
          sorted_idx[num_symbols] = i;
          num_symbols++;
        }
    }

  return num_symbols;
}


static void
sort_by_frequency (uint32_t *sorted_freq,
                   unsigned int *sorted_idx,
                   unsigned int num_symbols)
{
  for (unsigned int i = 0; i < num_symbols - 1; i++)
    {
      for (unsigned int j = i + 1; j < num_symbols; j++)
        {
          if (sorted_freq[j] < sorted_freq[i])
            {
              uint32_t tmp_freq = sorted_freq[i];
              sorted_freq[i] = sorted_freq[j];
              sorted_freq[j] = tmp_freq;

              unsigned int tmp_idx = sorted_idx[i];
              sorted_idx[i] = sorted_idx[j];
              sorted_idx[j] = tmp_idx;
            }
        }
    }
}


static void
build_lengths_limited (const uint32_t *freqs,
                       uint8_t *lengths,
                       unsigned int count,
                       unsigned int max_bits,
                       Arena_T arena)
{
  unsigned int num_symbols;
  uint32_t sorted_freq[DEFLATE_LITLEN_CODES];
  unsigned int sorted_idx[DEFLATE_LITLEN_CODES];
  MergeList levels[DEFLATE_MAX_BITS + 1];

  num_symbols = collect_nonzero_symbols (
      freqs, lengths, count, sorted_freq, sorted_idx);


  if (num_symbols == 0)
    return;

  if (num_symbols == 1)
    {
      lengths[sorted_idx[0]] = 1;
      return;
    }

  if (num_symbols == 2)
    {
      lengths[sorted_idx[0]] = 1;
      lengths[sorted_idx[1]] = 1;
      return;
    }


  sort_by_frequency (sorted_freq, sorted_idx, num_symbols);


  memset (levels, 0, sizeof (levels));


  pm_build_levels (levels, max_bits, sorted_freq, num_symbols, arena);


  pm_extract_lengths (&levels[1], lengths, sorted_idx, num_symbols);
}


SocketDeflate_Result
SocketDeflate_build_code_lengths (const uint32_t *freqs,
                                  uint8_t *lengths,
                                  unsigned int count,
                                  unsigned int max_bits,
                                  Arena_T arena)
{
  if (max_bits > DEFLATE_MAX_BITS)
    max_bits = DEFLATE_MAX_BITS;

  build_lengths_limited (freqs, lengths, count, max_bits, arena);

  return DEFLATE_OK;
}

void
SocketDeflate_generate_codes (const uint8_t *lengths,
                              SocketDeflate_HuffmanCode *codes,
                              unsigned int count)
{
  unsigned int bl_count[DEFLATE_MAX_BITS + 1] = { 0 };
  unsigned int next_code[DEFLATE_MAX_BITS + 1];
  unsigned int i;
  unsigned int bits;
  unsigned int code;


  for (i = 0; i < count; i++)
    {
      if (lengths[i] > 0 && lengths[i] <= DEFLATE_MAX_BITS)
        bl_count[lengths[i]]++;
    }


  code = 0;
  bl_count[0] = 0;
  for (bits = 1; bits <= DEFLATE_MAX_BITS; bits++)
    {
      code = (code + bl_count[bits - 1]) << 1;
      next_code[bits] = code;
    }


  for (i = 0; i < count; i++)
    {
      codes[i].code = 0;
      codes[i].len = 0;

      if (lengths[i] > 0)
        {
          codes[i].code = next_code[lengths[i]]++;
          codes[i].len = lengths[i];
        }
    }
}


static unsigned int
count_zero_run (const uint8_t *lengths, unsigned int count, unsigned int i)
{
  unsigned int run = 1;

  while (i + run < count && lengths[i + run] == 0 && run < 138)
    run++;

  return run;
}


static unsigned int
count_repeat_run (const uint8_t *lengths,
                  unsigned int count,
                  unsigned int i,
                  uint8_t prev_len,
                  unsigned int max_run)
{
  unsigned int run = 0;

  while (i + run < count && lengths[i + run] == prev_len && run < max_run)
    run++;

  return run;
}


static void
encode_zero_run (uint8_t *output,
                 size_t *out_pos,
                 size_t output_capacity,
                 unsigned int *i,
                 unsigned int run)
{
  if (run >= 11)
    {
      output[(*out_pos)++] = DEFLATE_CODELEN_REPEAT_11;
      if (*out_pos < output_capacity)
        output[(*out_pos)++] = run - 11;
      *i += run;
    }
  else if (run >= 3)
    {
      output[(*out_pos)++] = DEFLATE_CODELEN_REPEAT_3;
      if (*out_pos < output_capacity)
        output[(*out_pos)++] = run - 3;
      *i += run;
    }
  else
    {
      while (run > 0 && *out_pos < output_capacity)
        {
          output[(*out_pos)++] = 0;
          run--;
          (*i)++;
        }
    }
}


static void
encode_repeat_run (uint8_t *output,
                   size_t *out_pos,
                   size_t output_capacity,
                   unsigned int *i,
                   uint8_t len,
                   unsigned int run)
{
  if (run >= 3)
    {
      output[(*out_pos)++] = DEFLATE_CODELEN_COPY_PREV;
      if (*out_pos < output_capacity)
        output[(*out_pos)++] = run - 3;
      *i += run;
    }
  else
    {
      while (run > 0 && *out_pos < output_capacity)
        {
          output[(*out_pos)++] = len;
          run--;
          (*i)++;
        }
    }
}

size_t
SocketDeflate_encode_code_lengths (const uint8_t *lengths,
                                   unsigned int count,
                                   uint8_t *output,
                                   size_t output_capacity)
{
  size_t out_pos = 0;
  unsigned int i = 0;
  uint8_t prev_len = 0;

  while (i < count && out_pos < output_capacity)
    {
      uint8_t len = lengths[i];

      if (len == 0)
        {
          unsigned int run = count_zero_run (lengths, count, i);
          encode_zero_run (output, &out_pos, output_capacity, &i, run);
          prev_len = 0;
        }
      else if (len == prev_len && prev_len > 0)
        {
          unsigned int run = count_repeat_run (lengths, count, i, prev_len, 6);
          if (run == 0)
            run = 1;
          encode_repeat_run (output, &out_pos, output_capacity, &i, len, run);
        }
      else
        {
          output[out_pos++] = len;
          prev_len = len;
          i++;


          if (out_pos < output_capacity && i < count && lengths[i] == len)
            {
              unsigned int run = count_repeat_run (lengths, count, i, len, 6);
              if (run >= 3)
                {
                  output[out_pos++] = DEFLATE_CODELEN_COPY_PREV;
                  if (out_pos < output_capacity)
                    output[out_pos++] = run - 3;
                  i += run;
                }
            }
        }
    }

  return out_pos;
}


static const struct
{
  uint16_t min_len;
  uint16_t code;
  uint8_t extra_bits;
} length_encode_table[] = {
  { 3, 257, 0 },   { 4, 258, 0 },   { 5, 259, 0 },   { 6, 260, 0 },
  { 7, 261, 0 },   { 8, 262, 0 },   { 9, 263, 0 },   { 10, 264, 0 },
  { 11, 265, 1 },  { 13, 266, 1 },  { 15, 267, 1 },  { 17, 268, 1 },
  { 19, 269, 2 },  { 23, 270, 2 },  { 27, 271, 2 },  { 31, 272, 2 },
  { 35, 273, 3 },  { 43, 274, 3 },  { 51, 275, 3 },  { 59, 276, 3 },
  { 67, 277, 4 },  { 83, 278, 4 },  { 99, 279, 4 },  { 115, 280, 4 },
  { 131, 281, 5 }, { 163, 282, 5 }, { 195, 283, 5 }, { 227, 284, 5 },
  { 258, 285, 0 },
};

#define LENGTH_ENCODE_TABLE_SIZE \
  (sizeof (length_encode_table) / sizeof (length_encode_table[0]))

void
SocketDeflate_encode_length (unsigned int length,
                             unsigned int *code_out,
                             unsigned int *extra_out,
                             unsigned int *extra_bits_out)
{
  unsigned int i;


  if (length < DEFLATE_MIN_MATCH)
    length = DEFLATE_MIN_MATCH;
  if (length > DEFLATE_MAX_MATCH)
    length = DEFLATE_MAX_MATCH;


  for (i = LENGTH_ENCODE_TABLE_SIZE - 1; i > 0; i--)
    {
      if (length >= length_encode_table[i].min_len)
        break;
    }

  *code_out = length_encode_table[i].code;
  *extra_bits_out = length_encode_table[i].extra_bits;
  *extra_out = length - length_encode_table[i].min_len;
}


static const struct
{
  uint16_t min_dist;
  uint8_t code;
  uint8_t extra_bits;
} distance_encode_table[] = {
  { 1, 0, 0 },       { 2, 1, 0 },       { 3, 2, 0 },      { 4, 3, 0 },
  { 5, 4, 1 },       { 7, 5, 1 },       { 9, 6, 2 },      { 13, 7, 2 },
  { 17, 8, 3 },      { 25, 9, 3 },      { 33, 10, 4 },    { 49, 11, 4 },
  { 65, 12, 5 },     { 97, 13, 5 },     { 129, 14, 6 },   { 193, 15, 6 },
  { 257, 16, 7 },    { 385, 17, 7 },    { 513, 18, 8 },   { 769, 19, 8 },
  { 1025, 20, 9 },   { 1537, 21, 9 },   { 2049, 22, 10 }, { 3073, 23, 10 },
  { 4097, 24, 11 },  { 6145, 25, 11 },  { 8193, 26, 12 }, { 12289, 27, 12 },
  { 16385, 28, 13 }, { 24577, 29, 13 },
};

#define DISTANCE_ENCODE_TABLE_SIZE \
  (sizeof (distance_encode_table) / sizeof (distance_encode_table[0]))

void
SocketDeflate_encode_distance (unsigned int distance,
                               unsigned int *code_out,
                               unsigned int *extra_out,
                               unsigned int *extra_bits_out)
{
  unsigned int i;


  if (distance < 1)
    distance = 1;
  if (distance > DEFLATE_WINDOW_SIZE)
    distance = DEFLATE_WINDOW_SIZE;


  for (i = DISTANCE_ENCODE_TABLE_SIZE - 1; i > 0; i--)
    {
      if (distance >= distance_encode_table[i].min_dist)
        break;
    }

  *code_out = distance_encode_table[i].code;
  *extra_bits_out = distance_encode_table[i].extra_bits;
  *extra_out = distance - distance_encode_table[i].min_dist;
}
