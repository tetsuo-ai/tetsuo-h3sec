/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "deflate/SocketDeflate.h"

SocketDeflate_Result
SocketDeflate_decode_stored_block (SocketDeflate_BitReader_T reader,
                                   uint8_t *output,
                                   size_t output_len,
                                   size_t *written)
{
  uint32_t len_val;
  uint32_t nlen_val;
  uint16_t len;
  uint16_t nlen;
  SocketDeflate_Result result;

  *written = 0;


  SocketDeflate_BitReader_align (reader);


  result = SocketDeflate_BitReader_read (reader, 16, &len_val);
  if (result != DEFLATE_OK)
    return result;
  len = (uint16_t)len_val;


  result = SocketDeflate_BitReader_read (reader, 16, &nlen_val);
  if (result != DEFLATE_OK)
    return result;
  nlen = (uint16_t)nlen_val;


  if ((len ^ nlen) != 0xFFFF)
    return DEFLATE_ERROR;


  if (len > output_len)
    return DEFLATE_ERROR;


  if (len > 0)
    {
      result = SocketDeflate_BitReader_read_bytes (reader, output, len);
      if (result != DEFLATE_OK)
        return result;
    }

  *written = len;
  return DEFLATE_OK;
}
