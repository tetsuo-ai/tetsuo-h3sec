/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "deflate/SocketDeflate.h"

#include <string.h>


static SocketDeflate_Result
decode_length_value (SocketDeflate_BitReader_T reader,
                     uint16_t code,
                     unsigned int *length_out)
{
  unsigned int extra_bits;
  uint32_t extra_val;
  SocketDeflate_Result result;


  result = SocketDeflate_get_length_extra_bits (code, &extra_bits);
  if (result != DEFLATE_OK)
    return result;


  extra_val = 0;
  if (extra_bits > 0)
    {
      result = SocketDeflate_BitReader_read (reader, extra_bits, &extra_val);
      if (result != DEFLATE_OK)
        return result;
    }


  return SocketDeflate_decode_length (code, extra_val, length_out);
}


static SocketDeflate_Result
decode_distance_value (SocketDeflate_BitReader_T reader,
                       SocketDeflate_HuffmanTable_T dist_table,
                       unsigned int *distance_out)
{
  uint16_t dist_code;
  unsigned int extra_bits;
  uint32_t extra_val;
  SocketDeflate_Result result;


  result = SocketDeflate_HuffmanTable_decode (dist_table, reader, &dist_code);
  if (result != DEFLATE_OK)
    return result;


  if (!SocketDeflate_is_valid_distance_code (dist_code))
    return DEFLATE_ERROR_INVALID_DISTANCE;


  result = SocketDeflate_get_distance_extra_bits (dist_code, &extra_bits);
  if (result != DEFLATE_OK)
    return result;


  extra_val = 0;
  if (extra_bits > 0)
    {
      result = SocketDeflate_BitReader_read (reader, extra_bits, &extra_val);
      if (result != DEFLATE_OK)
        return result;
    }


  return SocketDeflate_decode_distance (dist_code, extra_val, distance_out);
}


static SocketDeflate_Result
copy_from_history (uint8_t *output,
                   size_t *out_pos,
                   size_t out_len,
                   unsigned int length,
                   unsigned int distance)
{
  size_t src;
  size_t dst;
  unsigned int i;


  if (distance > *out_pos)
    return DEFLATE_ERROR_DISTANCE_TOO_FAR;

  dst = *out_pos;
  src = dst - distance;


  for (i = 0; i < length && dst < out_len; i++)
    {
      output[dst++] = output[src++];
    }

  *out_pos = dst;

  return DEFLATE_OK;
}


SocketDeflate_Result
inflate_lz77 (SocketDeflate_BitReader_T reader,
              SocketDeflate_HuffmanTable_T litlen_table,
              SocketDeflate_HuffmanTable_T dist_table,
              uint8_t *output,
              size_t output_len,
              size_t *written)
{
  size_t out_pos = 0;
  uint16_t symbol;
  unsigned int length;
  unsigned int distance;
  SocketDeflate_Result result;

  while (out_pos < output_len)
    {
      result
          = SocketDeflate_HuffmanTable_decode (litlen_table, reader, &symbol);
      if (result != DEFLATE_OK)
        {
          *written = out_pos;
          return result;
        }

      if (symbol < DEFLATE_END_OF_BLOCK)
        {
          output[out_pos++] = (uint8_t)symbol;
        }
      else if (symbol == DEFLATE_END_OF_BLOCK)
        {
          *written = out_pos;
          return DEFLATE_OK;
        }
      else
        {
          if (!SocketDeflate_is_valid_litlen_code (symbol))
            {
              *written = out_pos;
              return DEFLATE_ERROR_INVALID_CODE;
            }


          result = decode_length_value (reader, symbol, &length);
          if (result != DEFLATE_OK)
            {
              *written = out_pos;
              return result;
            }


          result = decode_distance_value (reader, dist_table, &distance);
          if (result != DEFLATE_OK)
            {
              *written = out_pos;
              return result;
            }


          result = copy_from_history (
              output, &out_pos, output_len, length, distance);
          if (result != DEFLATE_OK)
            {
              *written = out_pos;
              return result;
            }
        }
    }


  *written = out_pos;
  return DEFLATE_ERROR;
}


SocketDeflate_Result
SocketDeflate_decode_fixed_block (SocketDeflate_BitReader_T reader,
                                  uint8_t *output,
                                  size_t output_len,
                                  size_t *written)
{
  SocketDeflate_HuffmanTable_T litlen_table;
  SocketDeflate_HuffmanTable_T dist_table;

  *written = 0;


  litlen_table = SocketDeflate_get_fixed_litlen_table ();
  dist_table = SocketDeflate_get_fixed_dist_table ();


  if (litlen_table == NULL || dist_table == NULL)
    return DEFLATE_ERROR;


  return inflate_lz77 (
      reader, litlen_table, dist_table, output, output_len, written);
}
