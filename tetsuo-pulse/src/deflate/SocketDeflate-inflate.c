/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "deflate/SocketDeflate.h"

#include <string.h>


#define DEFLATE_MAX_RATIO 1000


typedef enum
{
  INFLATE_STATE_HEADER,
  INFLATE_STATE_BLOCK,
  INFLATE_STATE_DONE
} InflateState;


struct SocketDeflate_Inflater
{
  Arena_T arena;
  SocketDeflate_BitReader_T reader;


  InflateState state;


  int final_block;
  int block_type;


  size_t stored_len;
  int stored_header_read;


  uint8_t *window;
  size_t window_pos;
  size_t total_output;


  size_t max_output;
  size_t total_input;
};


SocketDeflate_Inflater_T
SocketDeflate_Inflater_new (Arena_T arena, size_t max_output)
{
  SocketDeflate_Inflater_T inf;

  if (arena == NULL)
    return NULL;

  inf = Arena_alloc (arena, sizeof (*inf), __FILE__, __LINE__);
  if (inf == NULL)
    return NULL;

  inf->arena = arena;
  inf->reader = SocketDeflate_BitReader_new (arena);
  if (inf->reader == NULL)
    return NULL;


  inf->window = Arena_alloc (arena, DEFLATE_WINDOW_SIZE, __FILE__, __LINE__);
  if (inf->window == NULL)
    return NULL;

  inf->state = INFLATE_STATE_HEADER;
  inf->final_block = 0;
  inf->block_type = 0;
  inf->stored_len = 0;
  inf->stored_header_read = 0;
  inf->window_pos = 0;
  inf->total_output = 0;
  inf->max_output = max_output;
  inf->total_input = 0;

  return inf;
}


void
SocketDeflate_Inflater_reset (SocketDeflate_Inflater_T inf)
{
  if (inf == NULL)
    return;

  inf->state = INFLATE_STATE_HEADER;
  inf->final_block = 0;
  inf->block_type = 0;
  inf->stored_len = 0;
  inf->stored_header_read = 0;
  inf->window_pos = 0;
  inf->total_output = 0;
  inf->total_input = 0;


  memset (inf->window, 0, DEFLATE_WINDOW_SIZE);
}


int
SocketDeflate_Inflater_finished (SocketDeflate_Inflater_T inf)
{
  if (inf == NULL)
    return 0;

  return inf->state == INFLATE_STATE_DONE;
}


size_t
SocketDeflate_Inflater_total_out (SocketDeflate_Inflater_T inf)
{
  if (inf == NULL)
    return 0;

  return inf->total_output;
}


size_t
SocketDeflate_Inflater_total_in (SocketDeflate_Inflater_T inf)
{
  if (inf == NULL)
    return 0;

  return inf->total_input;
}


size_t
SocketDeflate_Inflater_actual_consumed (SocketDeflate_Inflater_T inf)
{
  if (inf == NULL || inf->reader == NULL)
    return 0;

  return SocketDeflate_BitReader_bytes_consumed (inf->reader);
}


static void
output_byte (SocketDeflate_Inflater_T inf,
             uint8_t *output,
             size_t *out_pos,
             uint8_t byte)
{
  output[*out_pos] = byte;
  (*out_pos)++;


  inf->window[inf->window_pos] = byte;
  inf->window_pos = (inf->window_pos + 1) & (DEFLATE_WINDOW_SIZE - 1);
  inf->total_output++;
}


static SocketDeflate_Result
copy_from_window (SocketDeflate_Inflater_T inf,
                  uint8_t *output,
                  size_t *out_pos,
                  size_t out_len,
                  unsigned int length,
                  unsigned int distance)
{
  size_t src_pos;
  unsigned int i;


  if (distance > inf->total_output)
    return DEFLATE_ERROR_DISTANCE_TOO_FAR;


  src_pos = (inf->window_pos + DEFLATE_WINDOW_SIZE - distance)
            & (DEFLATE_WINDOW_SIZE - 1);


  for (i = 0; i < length && *out_pos < out_len; i++)
    {
      uint8_t byte = inf->window[src_pos];
      output_byte (inf, output, out_pos, byte);
      src_pos = (src_pos + 1) & (DEFLATE_WINDOW_SIZE - 1);
    }

  return DEFLATE_OK;
}


static SocketDeflate_Result
decode_length_value (SocketDeflate_BitReader_T reader,
                     uint16_t symbol,
                     unsigned int *length_out)
{
  unsigned int extra_bits;
  uint32_t extra_val = 0;
  SocketDeflate_Result result;

  result = SocketDeflate_get_length_extra_bits (symbol, &extra_bits);
  if (result != DEFLATE_OK)
    return result;

  if (extra_bits > 0)
    {
      result = SocketDeflate_BitReader_read (reader, extra_bits, &extra_val);
      if (result != DEFLATE_OK)
        return result;
    }

  return SocketDeflate_decode_length (symbol, extra_val, length_out);
}


static SocketDeflate_Result
decode_distance_value (SocketDeflate_BitReader_T reader,
                       uint16_t dist_code,
                       unsigned int *distance_out)
{
  unsigned int extra_bits;
  uint32_t extra_val = 0;
  SocketDeflate_Result result;

  if (!SocketDeflate_is_valid_distance_code (dist_code))
    return DEFLATE_ERROR_INVALID_DISTANCE;

  result = SocketDeflate_get_distance_extra_bits (dist_code, &extra_bits);
  if (result != DEFLATE_OK)
    return result;

  if (extra_bits > 0)
    {
      result = SocketDeflate_BitReader_read (reader, extra_bits, &extra_val);
      if (result != DEFLATE_OK)
        return result;
    }

  return SocketDeflate_decode_distance (dist_code, extra_val, distance_out);
}


static SocketDeflate_Result
decode_backref (SocketDeflate_Inflater_T inf,
                SocketDeflate_HuffmanTable_T dist_table,
                uint16_t length_symbol,
                uint8_t *output,
                size_t *out_pos,
                size_t out_len)
{
  unsigned int length, distance;
  uint16_t dist_code;
  SocketDeflate_Result result;


  result = decode_length_value (inf->reader, length_symbol, &length);
  if (result != DEFLATE_OK)
    return result;


  result
      = SocketDeflate_HuffmanTable_decode (dist_table, inf->reader, &dist_code);
  if (result != DEFLATE_OK)
    return result;


  result = decode_distance_value (inf->reader, dist_code, &distance);
  if (result != DEFLATE_OK)
    return result;


  return copy_from_window (inf, output, out_pos, out_len, length, distance);
}


static SocketDeflate_Result
lz77_decode_loop (SocketDeflate_Inflater_T inf,
                  SocketDeflate_HuffmanTable_T litlen_table,
                  SocketDeflate_HuffmanTable_T dist_table,
                  uint8_t *output,
                  size_t out_len,
                  size_t *written)
{
  size_t out_pos = 0;
  SocketDeflate_Result result;

  while (out_pos < out_len)
    {
      uint16_t symbol;
      result = SocketDeflate_HuffmanTable_decode (
          litlen_table, inf->reader, &symbol);
      if (result != DEFLATE_OK)
        {
          *written = out_pos;
          return result;
        }

      if (symbol < DEFLATE_END_OF_BLOCK)
        {
          output_byte (inf, output, &out_pos, (uint8_t)symbol);
        }
      else if (symbol == DEFLATE_END_OF_BLOCK)
        {
          *written = out_pos;
          return DEFLATE_OK;
        }
      else
        {
          result = decode_backref (
              inf, dist_table, symbol, output, &out_pos, out_len);
          if (result != DEFLATE_OK)
            {
              *written = out_pos;
              return result;
            }
        }
    }


  *written = out_pos;
  return DEFLATE_OUTPUT_FULL;
}


static SocketDeflate_Result
decode_code_lengths (SocketDeflate_BitReader_T reader,
                     SocketDeflate_HuffmanTable_T codelen_table,
                     uint8_t *code_lengths,
                     size_t total_codes)
{
  size_t code_idx = 0;
  SocketDeflate_Result result;

  while (code_idx < total_codes)
    {
      uint16_t symbol;
      result
          = SocketDeflate_HuffmanTable_decode (codelen_table, reader, &symbol);
      if (result != DEFLATE_OK)
        return result;

      if (symbol < DEFLATE_CODELEN_COPY_PREV)
        {
          code_lengths[code_idx++] = (uint8_t)symbol;
        }
      else if (symbol == DEFLATE_CODELEN_COPY_PREV)
        {
          uint32_t count;
          result = SocketDeflate_BitReader_read (reader, 2, &count);
          if (result != DEFLATE_OK)
            return result;
          count += 3;

          if (code_idx == 0)
            return DEFLATE_ERROR;

          uint8_t prev = code_lengths[code_idx - 1];
          for (unsigned int i = 0; i < count && code_idx < total_codes; i++)
            code_lengths[code_idx++] = prev;
        }
      else if (symbol == DEFLATE_CODELEN_REPEAT_3)
        {
          uint32_t count;
          result = SocketDeflate_BitReader_read (reader, 3, &count);
          if (result != DEFLATE_OK)
            return result;
          count += 3;

          for (unsigned int i = 0; i < count && code_idx < total_codes; i++)
            code_lengths[code_idx++] = 0;
        }
      else if (symbol == DEFLATE_CODELEN_REPEAT_11)
        {
          uint32_t count;
          result = SocketDeflate_BitReader_read (reader, 7, &count);
          if (result != DEFLATE_OK)
            return result;
          count += 11;

          for (unsigned int i = 0; i < count && code_idx < total_codes; i++)
            code_lengths[code_idx++] = 0;
        }
      else
        {
          return DEFLATE_ERROR_INVALID_CODE;
        }
    }

  return DEFLATE_OK;
}


static SocketDeflate_Result
check_bomb_limits (SocketDeflate_Inflater_T inf, size_t bytes_consumed)
{
  if (inf->max_output > 0 && inf->total_output > inf->max_output)
    return DEFLATE_ERROR_BOMB;


  size_t total_input = inf->total_input + bytes_consumed;
  if (total_input > 0)
    {
      size_t safe_limit;
      if (__builtin_mul_overflow (total_input, DEFLATE_MAX_RATIO, &safe_limit))
        safe_limit = SIZE_MAX;
      if (inf->total_output > safe_limit)
        return DEFLATE_ERROR_BOMB;
    }

  return DEFLATE_OK;
}


static SocketDeflate_Result
inflate_stored (SocketDeflate_Inflater_T inf,
                uint8_t *output,
                size_t out_len,
                size_t *written)
{
  size_t out_pos = 0;
  SocketDeflate_Result result;


  if (!inf->stored_header_read)
    {
      uint32_t len, nlen;


      SocketDeflate_BitReader_align (inf->reader);


      result = SocketDeflate_BitReader_read (inf->reader, 16, &len);
      if (result != DEFLATE_OK)
        return result;


      result = SocketDeflate_BitReader_read (inf->reader, 16, &nlen);
      if (result != DEFLATE_OK)
        return result;


      if ((len ^ nlen) != 0xFFFF)
        return DEFLATE_ERROR;

      inf->stored_len = len;
      inf->stored_header_read = 1;
    }


  while (inf->stored_len > 0 && out_pos < out_len)
    {
      uint8_t byte;
      result = SocketDeflate_BitReader_read_bytes (inf->reader, &byte, 1);
      if (result != DEFLATE_OK)
        {
          *written = out_pos;
          return result;
        }
      output_byte (inf, output, &out_pos, byte);
      inf->stored_len--;
    }

  *written = out_pos;


  if (inf->stored_len > 0)
    return DEFLATE_OUTPUT_FULL;


  inf->stored_header_read = 0;
  return DEFLATE_OK;
}


static SocketDeflate_Result
inflate_fixed (SocketDeflate_Inflater_T inf,
               uint8_t *output,
               size_t out_len,
               size_t *written)
{
  SocketDeflate_HuffmanTable_T litlen_table;
  SocketDeflate_HuffmanTable_T dist_table;


  litlen_table = SocketDeflate_get_fixed_litlen_table ();
  dist_table = SocketDeflate_get_fixed_dist_table ();

  if (litlen_table == NULL || dist_table == NULL)
    return DEFLATE_ERROR;

  return lz77_decode_loop (
      inf, litlen_table, dist_table, output, out_len, written);
}


static SocketDeflate_Result
read_dynamic_counts (SocketDeflate_BitReader_T reader,
                     uint32_t *hlit,
                     uint32_t *hdist,
                     uint32_t *hclen)
{
  SocketDeflate_Result result;

  result = SocketDeflate_BitReader_read (reader, 5, hlit);
  if (result != DEFLATE_OK)
    return result;
  *hlit += 257;

  result = SocketDeflate_BitReader_read (reader, 5, hdist);
  if (result != DEFLATE_OK)
    return result;
  *hdist += 1;

  result = SocketDeflate_BitReader_read (reader, 4, hclen);
  if (result != DEFLATE_OK)
    return result;
  *hclen += 4;

  return DEFLATE_OK;
}


static SocketDeflate_Result
read_codelen_lengths (SocketDeflate_BitReader_T reader,
                      uint8_t *codelen_lengths,
                      uint32_t hclen)
{
  SocketDeflate_Result result;

  memset (codelen_lengths, 0, DEFLATE_CODELEN_CODES);

  for (unsigned int i = 0; i < hclen; i++)
    {
      uint32_t len;
      result = SocketDeflate_BitReader_read (reader, 3, &len);
      if (result != DEFLATE_OK)
        return result;
      codelen_lengths[deflate_codelen_order[i]] = (uint8_t)len;
    }

  return DEFLATE_OK;
}


static SocketDeflate_Result
build_huffman_table (Arena_T arena,
                     SocketDeflate_HuffmanTable_T *table_out,
                     const uint8_t *code_lengths,
                     size_t num_codes,
                     unsigned int max_bits)
{
  SocketDeflate_HuffmanTable_T table;

  table = SocketDeflate_HuffmanTable_new (arena);
  if (table == NULL)
    return DEFLATE_ERROR;

  SocketDeflate_Result result = SocketDeflate_HuffmanTable_build (
      table, code_lengths, num_codes, max_bits);
  if (result != DEFLATE_OK)
    return result;

  *table_out = table;
  return DEFLATE_OK;
}


static SocketDeflate_Result
inflate_dynamic (SocketDeflate_Inflater_T inf,
                 uint8_t *output,
                 size_t out_len,
                 size_t *written)
{
  uint32_t hlit, hdist, hclen;
  uint8_t codelen_lengths[DEFLATE_CODELEN_CODES];
  uint8_t code_lengths[DEFLATE_LITLEN_CODES + DEFLATE_DIST_CODES];
  SocketDeflate_HuffmanTable_T codelen_table;
  SocketDeflate_HuffmanTable_T litlen_table;
  SocketDeflate_HuffmanTable_T dist_table;
  SocketDeflate_Result result;


  result = read_dynamic_counts (inf->reader, &hlit, &hdist, &hclen);
  if (result != DEFLATE_OK)
    return result;


  result = read_codelen_lengths (inf->reader, codelen_lengths, hclen);
  if (result != DEFLATE_OK)
    return result;


  result = build_huffman_table (
      inf->arena, &codelen_table, codelen_lengths, DEFLATE_CODELEN_CODES, 7);
  if (result != DEFLATE_OK)
    return result;


  memset (code_lengths, 0, sizeof (code_lengths));
  result = decode_code_lengths (
      inf->reader, codelen_table, code_lengths, hlit + hdist);
  if (result != DEFLATE_OK)
    return result;


  result = build_huffman_table (
      inf->arena, &litlen_table, code_lengths, hlit, DEFLATE_MAX_BITS);
  if (result != DEFLATE_OK)
    return result;


  result = build_huffman_table (
      inf->arena, &dist_table, code_lengths + hlit, hdist, DEFLATE_MAX_BITS);
  if (result != DEFLATE_OK)
    return result;


  return lz77_decode_loop (
      inf, litlen_table, dist_table, output, out_len, written);
}


static size_t
get_bytes_consumed (SocketDeflate_BitReader_T reader, size_t input_len)
{
  return input_len - SocketDeflate_BitReader_bytes_remaining (reader);
}


static void
finalize_output (SocketDeflate_Inflater_T inf,
                 size_t input_len,
                 size_t *consumed,
                 size_t *written,
                 size_t total_written)
{
  *consumed = get_bytes_consumed (inf->reader, input_len);
  inf->total_input += *consumed;
  *written = total_written;
}


static SocketDeflate_Result
read_block_header (SocketDeflate_Inflater_T inf,
                   size_t input_len,
                   size_t *consumed,
                   size_t *written,
                   size_t total_written)
{
  uint32_t header;
  SocketDeflate_Result result;

  result = SocketDeflate_BitReader_read (inf->reader, 3, &header);
  if (result != DEFLATE_OK)
    {
      finalize_output (inf, input_len, consumed, written, total_written);
      return result;
    }

  inf->final_block = header & 1;
  inf->block_type = (header >> 1) & 3;

  if (inf->block_type == DEFLATE_BLOCK_RESERVED)
    {
      finalize_output (inf, input_len, consumed, written, total_written);
      return DEFLATE_ERROR_INVALID_BTYPE;
    }

  inf->state = INFLATE_STATE_BLOCK;
  return DEFLATE_OK;
}


static SocketDeflate_Result
dispatch_block_decoder (SocketDeflate_Inflater_T inf,
                        uint8_t *output,
                        size_t output_len,
                        size_t *block_written)
{
  switch (inf->block_type)
    {
    case DEFLATE_BLOCK_STORED:
      return inflate_stored (inf, output, output_len, block_written);

    case DEFLATE_BLOCK_FIXED:
      return inflate_fixed (inf, output, output_len, block_written);

    case DEFLATE_BLOCK_DYNAMIC:
      return inflate_dynamic (inf, output, output_len, block_written);

    default:
      return DEFLATE_ERROR;
    }
}


static void
update_state_after_block (SocketDeflate_Inflater_T inf)
{
  if (inf->final_block)
    inf->state = INFLATE_STATE_DONE;
  else
    inf->state = INFLATE_STATE_HEADER;
}


SocketDeflate_Result
SocketDeflate_Inflater_inflate (SocketDeflate_Inflater_T inf,
                                const uint8_t *input,
                                size_t input_len,
                                size_t *consumed,
                                uint8_t *output,
                                size_t output_len,
                                size_t *written)
{
  SocketDeflate_Result result;
  size_t total_written = 0;


  if (inf == NULL || consumed == NULL || written == NULL)
    return DEFLATE_ERROR;
  if (input == NULL && input_len > 0)
    return DEFLATE_ERROR;
  if (output == NULL && output_len > 0)
    return DEFLATE_ERROR;

  *consumed = 0;
  *written = 0;


  if (inf->state == INFLATE_STATE_DONE)
    return DEFLATE_OK;


  SocketDeflate_BitReader_init (inf->reader, input, input_len);


  while (inf->state != INFLATE_STATE_DONE && total_written < output_len)
    {
      if (inf->state == INFLATE_STATE_HEADER)
        {
          result = read_block_header (
              inf, input_len, consumed, written, total_written);
          if (result != DEFLATE_OK)
            return result;
        }


      if (inf->state == INFLATE_STATE_BLOCK)
        {
          size_t block_written = 0;

          result = dispatch_block_decoder (inf,
                                           output + total_written,
                                           output_len - total_written,
                                           &block_written);
          total_written += block_written;


          size_t bytes_consumed = get_bytes_consumed (inf->reader, input_len);
          if (check_bomb_limits (inf, bytes_consumed) == DEFLATE_ERROR_BOMB)
            {
              finalize_output (
                  inf, input_len, consumed, written, total_written);
              return DEFLATE_ERROR_BOMB;
            }


          if (result == DEFLATE_OK)
            {
              update_state_after_block (inf);
            }
          else
            {
              finalize_output (
                  inf, input_len, consumed, written, total_written);
              return result;
            }
        }
    }

  finalize_output (inf, input_len, consumed, written, total_written);
  return (inf->state == INFLATE_STATE_DONE) ? DEFLATE_OK : DEFLATE_INCOMPLETE;
}


const char *
SocketDeflate_result_string (SocketDeflate_Result result)
{
  switch (result)
    {
    case DEFLATE_OK:
      return "OK";
    case DEFLATE_INCOMPLETE:
      return "Incomplete (need more input)";
    case DEFLATE_OUTPUT_FULL:
      return "Output buffer full";
    case DEFLATE_ERROR:
      return "General error";
    case DEFLATE_ERROR_INVALID_BTYPE:
      return "Invalid block type (BTYPE=11 reserved)";
    case DEFLATE_ERROR_INVALID_CODE:
      return "Invalid Huffman code";
    case DEFLATE_ERROR_INVALID_DISTANCE:
      return "Invalid distance code";
    case DEFLATE_ERROR_DISTANCE_TOO_FAR:
      return "Distance exceeds available history";
    case DEFLATE_ERROR_HUFFMAN_TREE:
      return "Invalid Huffman tree";
    case DEFLATE_ERROR_BOMB:
      return "Decompression bomb detected";
    case DEFLATE_ERROR_GZIP_MAGIC:
      return "Invalid gzip magic bytes";
    case DEFLATE_ERROR_GZIP_METHOD:
      return "Unsupported gzip compression method";
    case DEFLATE_ERROR_GZIP_CRC:
      return "gzip CRC-32 mismatch";
    case DEFLATE_ERROR_GZIP_SIZE:
      return "gzip ISIZE mismatch";
    case DEFLATE_ERROR_GZIP_HCRC:
      return "gzip header CRC16 mismatch";
    case DEFLATE_ERROR_GZIP_OS:
      return "Invalid/unknown gzip OS code";
    default:
      return "Unknown error";
    }
}
