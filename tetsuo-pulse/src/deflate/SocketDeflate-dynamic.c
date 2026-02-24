/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "deflate/SocketDeflate.h"


static SocketDeflate_Result
decode_block_header (SocketDeflate_BitReader_T reader,
                     unsigned int *hlit_out,
                     unsigned int *hdist_out,
                     unsigned int *hclen_out)
{
  uint32_t val;
  SocketDeflate_Result result;


  result = SocketDeflate_BitReader_read (reader, 5, &val);
  if (result != DEFLATE_OK)
    return result;
  *hlit_out = val + 257;


  result = SocketDeflate_BitReader_read (reader, 5, &val);
  if (result != DEFLATE_OK)
    return result;
  *hdist_out = val + 1;


  result = SocketDeflate_BitReader_read (reader, 4, &val);
  if (result != DEFLATE_OK)
    return result;
  *hclen_out = val + 4;


  if (*hlit_out > DEFLATE_LITLEN_MAX_HLIT || *hdist_out > DEFLATE_DIST_CODES)
    return DEFLATE_ERROR;

  return DEFLATE_OK;
}


static SocketDeflate_Result
build_codelen_table (SocketDeflate_BitReader_T reader,
                     unsigned int hclen,
                     SocketDeflate_HuffmanTable_T codelen_table)
{
  uint8_t codelen_lengths[DEFLATE_CODELEN_CODES] = { 0 };
  uint32_t val;
  unsigned int i;
  SocketDeflate_Result result;


  for (i = 0; i < hclen; i++)
    {
      result = SocketDeflate_BitReader_read (reader, 3, &val);
      if (result != DEFLATE_OK)
        return result;
      codelen_lengths[deflate_codelen_order[i]] = (uint8_t)val;
    }


  return SocketDeflate_HuffmanTable_build (
      codelen_table, codelen_lengths, DEFLATE_CODELEN_CODES, 7);
}


static SocketDeflate_Result
decode_code_lengths (SocketDeflate_BitReader_T reader,
                     SocketDeflate_HuffmanTable_T codelen_table,
                     uint8_t *lengths,
                     unsigned int count)
{
  unsigned int i = 0;
  uint16_t symbol;
  uint32_t extra;
  unsigned int repeat;
  uint8_t prev;
  SocketDeflate_Result result;

  while (i < count)
    {
      result
          = SocketDeflate_HuffmanTable_decode (codelen_table, reader, &symbol);
      if (result != DEFLATE_OK)
        return result;

      if (symbol < 16)
        {
          lengths[i++] = (uint8_t)symbol;
        }
      else if (symbol == 16)
        {
          if (i == 0)
            return DEFLATE_ERROR;

          result = SocketDeflate_BitReader_read (reader, 2, &extra);
          if (result != DEFLATE_OK)
            return result;

          repeat = 3 + extra;
          prev = lengths[i - 1];

          while (repeat-- > 0 && i < count)
            lengths[i++] = prev;
        }
      else if (symbol == 17)
        {
          result = SocketDeflate_BitReader_read (reader, 3, &extra);
          if (result != DEFLATE_OK)
            return result;

          repeat = 3 + extra;

          while (repeat-- > 0 && i < count)
            lengths[i++] = 0;
        }
      else if (symbol == 18)
        {
          result = SocketDeflate_BitReader_read (reader, 7, &extra);
          if (result != DEFLATE_OK)
            return result;

          repeat = 11 + extra;

          while (repeat-- > 0 && i < count)
            lengths[i++] = 0;
        }
      else
        {
          return DEFLATE_ERROR_INVALID_CODE;
        }
    }

  return DEFLATE_OK;
}


SocketDeflate_Result
SocketDeflate_decode_dynamic_block (SocketDeflate_BitReader_T reader,
                                    Arena_T arena,
                                    uint8_t *output,
                                    size_t output_len,
                                    size_t *written)
{
  unsigned int hlit, hdist, hclen;

  uint8_t lengths[DEFLATE_LITLEN_CODES + DEFLATE_DIST_CODES];
  SocketDeflate_HuffmanTable_T codelen_table;
  SocketDeflate_HuffmanTable_T litlen_table;
  SocketDeflate_HuffmanTable_T dist_table;
  unsigned int total_lengths;
  SocketDeflate_Result result;

  *written = 0;


  result = decode_block_header (reader, &hlit, &hdist, &hclen);
  if (result != DEFLATE_OK)
    return result;


  codelen_table = SocketDeflate_HuffmanTable_new (arena);
  result = build_codelen_table (reader, hclen, codelen_table);
  if (result != DEFLATE_OK)
    return result;


  total_lengths = hlit + hdist;
  result = decode_code_lengths (reader, codelen_table, lengths, total_lengths);
  if (result != DEFLATE_OK)
    return result;


  litlen_table = SocketDeflate_HuffmanTable_new (arena);
  result = SocketDeflate_HuffmanTable_build (
      litlen_table, lengths, hlit, DEFLATE_MAX_BITS);
  if (result != DEFLATE_OK)
    return result;


  dist_table = SocketDeflate_HuffmanTable_new (arena);
  result = SocketDeflate_HuffmanTable_build (
      dist_table, lengths + hlit, hdist, DEFLATE_MAX_BITS);
  if (result != DEFLATE_OK)
    return result;


  return inflate_lz77 (
      reader, litlen_table, dist_table, output, output_len, written);
}
