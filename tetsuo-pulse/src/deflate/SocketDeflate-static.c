/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "deflate/SocketDeflate.h"


const Except_T SocketDeflate_Failed
    = { &SocketDeflate_Failed, "DEFLATE operation failed" };


const SocketDeflate_CodeEntry deflate_length_table[DEFLATE_LENGTH_CODES] = {

  { 3, 0 },   { 4, 0 },   { 5, 0 },   { 6, 0 },
  { 7, 0 },   { 8, 0 },   { 9, 0 },   { 10, 0 },

  { 11, 1 },  { 13, 1 },  { 15, 1 },  { 17, 1 },

  { 19, 2 },  { 23, 2 },  { 27, 2 },  { 31, 2 },

  { 35, 3 },  { 43, 3 },  { 51, 3 },  { 59, 3 },

  { 67, 4 },  { 83, 4 },  { 99, 4 },  { 115, 4 },

  { 131, 5 }, { 163, 5 }, { 195, 5 }, { 227, 5 },

  { 258, 0 }
};


const SocketDeflate_CodeEntry deflate_distance_table[DEFLATE_DISTANCE_CODES] = {

  { 1, 0 },      { 2, 0 },      { 3, 0 }, { 4, 0 },

  { 5, 1 },      { 7, 1 },

  { 9, 2 },      { 13, 2 },

  { 17, 3 },     { 25, 3 },

  { 33, 4 },     { 49, 4 },

  { 65, 5 },     { 97, 5 },

  { 129, 6 },    { 193, 6 },

  { 257, 7 },    { 385, 7 },

  { 513, 8 },    { 769, 8 },

  { 1025, 9 },   { 1537, 9 },

  { 2049, 10 },  { 3073, 10 },

  { 4097, 11 },  { 6145, 11 },

  { 8193, 12 },  { 12289, 12 },

  { 16385, 13 }, { 24577, 13 }
};


const uint8_t deflate_fixed_litlen_lengths[DEFLATE_LITLEN_CODES] = {

  8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
  8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
  8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
  8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
  8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
  8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,

  9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
  9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
  9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
  9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
  9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,

  7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,

  8, 8, 8, 8, 8, 8, 8, 8
};


const uint8_t deflate_fixed_dist_lengths[DEFLATE_DIST_CODES]
    = { 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
        5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5 };


const uint8_t deflate_codelen_order[DEFLATE_CODELEN_CODES]
    = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };


int
SocketDeflate_is_valid_litlen_code (unsigned int code)
{
  return code <= DEFLATE_LITLEN_MAX_DECODE;
}

int
SocketDeflate_is_valid_distance_code (unsigned int code)
{
  return code <= DEFLATE_DIST_MAX_DECODE;
}


SocketDeflate_Result
SocketDeflate_get_length_extra_bits (unsigned int code, unsigned int *extra_out)
{
  unsigned int index;


  if (code < DEFLATE_LENGTH_CODE_MIN || code > DEFLATE_LENGTH_CODE_MAX)
    return DEFLATE_ERROR_INVALID_CODE;

  index = code - DEFLATE_LENGTH_CODE_MIN;
  *extra_out = deflate_length_table[index].extra_bits;

  return DEFLATE_OK;
}

SocketDeflate_Result
SocketDeflate_get_distance_extra_bits (unsigned int code,
                                       unsigned int *extra_out)
{
  if (code > DEFLATE_DISTANCE_CODE_MAX)
    return DEFLATE_ERROR_INVALID_DISTANCE;

  *extra_out = deflate_distance_table[code].extra_bits;

  return DEFLATE_OK;
}


SocketDeflate_Result
SocketDeflate_decode_length (unsigned int code,
                             unsigned int extra,
                             unsigned int *length_out)
{
  unsigned int index;
  const SocketDeflate_CodeEntry *entry;
  unsigned int extra_mask;


  if (code < DEFLATE_LENGTH_CODE_MIN || code > DEFLATE_LENGTH_CODE_MAX)
    return DEFLATE_ERROR_INVALID_CODE;


  index = code - DEFLATE_LENGTH_CODE_MIN;
  entry = &deflate_length_table[index];


  extra_mask = (1U << entry->extra_bits) - 1;
  extra &= extra_mask;


  *length_out = entry->base + extra;

  return DEFLATE_OK;
}

SocketDeflate_Result
SocketDeflate_decode_distance (unsigned int code,
                               unsigned int extra,
                               unsigned int *distance_out)
{
  const SocketDeflate_CodeEntry *entry;
  unsigned int extra_mask;


  if (code > DEFLATE_DISTANCE_CODE_MAX)
    return DEFLATE_ERROR_INVALID_DISTANCE;

  entry = &deflate_distance_table[code];


  extra_mask = (1U << entry->extra_bits) - 1;
  extra &= extra_mask;


  *distance_out = entry->base + extra;

  return DEFLATE_OK;
}
