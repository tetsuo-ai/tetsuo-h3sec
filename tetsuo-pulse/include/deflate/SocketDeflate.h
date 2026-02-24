/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDEFLATE_INCLUDED
#define SOCKETDEFLATE_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "core/Arena.h"
#include "core/Except.h"


#define DEFLATE_MAX_BITS 15
#define DEFLATE_WINDOW_SIZE 32768
#define DEFLATE_MIN_MATCH 3
#define DEFLATE_MAX_MATCH 258


#define DEFLATE_LITLEN_CODES 288
#define DEFLATE_LITLEN_MAX_HLIT 286
#define DEFLATE_DIST_CODES 32
#define DEFLATE_CODELEN_CODES 19


#define DEFLATE_LENGTH_CODE_MIN 257
#define DEFLATE_LENGTH_CODE_MAX 285
#define DEFLATE_LENGTH_CODES 29


#define DEFLATE_DISTANCE_CODE_MIN 0
#define DEFLATE_DISTANCE_CODE_MAX 29
#define DEFLATE_DISTANCE_CODES 30


#define DEFLATE_LITLEN_MAX_DECODE 285
#define DEFLATE_DIST_MAX_DECODE 29


#define DEFLATE_END_OF_BLOCK 256


#define DEFLATE_CODELEN_COPY_PREV 16
#define DEFLATE_CODELEN_REPEAT_3 17
#define DEFLATE_CODELEN_REPEAT_11 18


typedef enum
{
  DEFLATE_BLOCK_STORED = 0,
  DEFLATE_BLOCK_FIXED = 1,
  DEFLATE_BLOCK_DYNAMIC = 2,
  DEFLATE_BLOCK_RESERVED = 3
} SocketDeflate_BlockType;


typedef enum
{
  DEFLATE_OK = 0,
  DEFLATE_INCOMPLETE,
  DEFLATE_OUTPUT_FULL,
  DEFLATE_ERROR,
  DEFLATE_ERROR_INVALID_BTYPE,
  DEFLATE_ERROR_INVALID_CODE,
  DEFLATE_ERROR_INVALID_DISTANCE,
  DEFLATE_ERROR_DISTANCE_TOO_FAR,
  DEFLATE_ERROR_HUFFMAN_TREE,
  DEFLATE_ERROR_BOMB,
  DEFLATE_ERROR_GZIP_MAGIC,
  DEFLATE_ERROR_GZIP_METHOD,
  DEFLATE_ERROR_GZIP_CRC,
  DEFLATE_ERROR_GZIP_SIZE,
  DEFLATE_ERROR_GZIP_HCRC,
  DEFLATE_ERROR_GZIP_OS
} SocketDeflate_Result;


extern const Except_T SocketDeflate_Failed;


typedef struct
{
  uint16_t base;
  uint8_t extra_bits;
} SocketDeflate_CodeEntry;


extern const SocketDeflate_CodeEntry deflate_length_table[DEFLATE_LENGTH_CODES];


extern const SocketDeflate_CodeEntry
    deflate_distance_table[DEFLATE_DISTANCE_CODES];


extern const uint8_t deflate_fixed_litlen_lengths[DEFLATE_LITLEN_CODES];


extern const uint8_t deflate_fixed_dist_lengths[DEFLATE_DIST_CODES];


extern const uint8_t deflate_codelen_order[DEFLATE_CODELEN_CODES];


extern int SocketDeflate_is_valid_litlen_code (unsigned int code);


extern int SocketDeflate_is_valid_distance_code (unsigned int code);


extern SocketDeflate_Result
SocketDeflate_get_length_extra_bits (unsigned int code,
                                     unsigned int *extra_out);


extern SocketDeflate_Result
SocketDeflate_get_distance_extra_bits (unsigned int code,
                                       unsigned int *extra_out);


extern SocketDeflate_Result
SocketDeflate_decode_length (unsigned int code,
                             unsigned int extra,
                             unsigned int *length_out);


extern SocketDeflate_Result
SocketDeflate_decode_distance (unsigned int code,
                               unsigned int extra,
                               unsigned int *distance_out);


#define DEFLATE_MAX_BITS_READ 25


typedef struct SocketDeflate_BitReader *SocketDeflate_BitReader_T;


extern SocketDeflate_BitReader_T SocketDeflate_BitReader_new (Arena_T arena);


extern void SocketDeflate_BitReader_init (SocketDeflate_BitReader_T reader,
                                          const uint8_t *data,
                                          size_t size);


extern SocketDeflate_Result
SocketDeflate_BitReader_read (SocketDeflate_BitReader_T reader,
                              unsigned int n,
                              uint32_t *value);


extern SocketDeflate_Result
SocketDeflate_BitReader_peek (SocketDeflate_BitReader_T reader,
                              unsigned int n,
                              uint32_t *value);


extern void SocketDeflate_BitReader_consume (SocketDeflate_BitReader_T reader,
                                             unsigned int n);


extern void SocketDeflate_BitReader_align (SocketDeflate_BitReader_T reader);


extern SocketDeflate_Result
SocketDeflate_BitReader_read_bytes (SocketDeflate_BitReader_T reader,
                                    uint8_t *dest,
                                    size_t count);


extern size_t
SocketDeflate_BitReader_bits_available (SocketDeflate_BitReader_T reader);


extern size_t
SocketDeflate_BitReader_bytes_remaining (SocketDeflate_BitReader_T reader);


extern size_t
SocketDeflate_BitReader_bytes_consumed (SocketDeflate_BitReader_T reader);


extern int SocketDeflate_BitReader_at_end (SocketDeflate_BitReader_T reader);


extern uint32_t SocketDeflate_reverse_bits (uint32_t value, unsigned int nbits);


typedef struct SocketDeflate_BitWriter *SocketDeflate_BitWriter_T;


extern SocketDeflate_BitWriter_T SocketDeflate_BitWriter_new (Arena_T arena);


extern void SocketDeflate_BitWriter_init (SocketDeflate_BitWriter_T writer,
                                          uint8_t *data,
                                          size_t capacity);


extern SocketDeflate_Result
SocketDeflate_BitWriter_write (SocketDeflate_BitWriter_T writer,
                               uint32_t value,
                               unsigned int n);


extern SocketDeflate_Result
SocketDeflate_BitWriter_write_huffman (SocketDeflate_BitWriter_T writer,
                                       uint32_t code,
                                       unsigned int len);


extern size_t SocketDeflate_BitWriter_flush (SocketDeflate_BitWriter_T writer);


extern void SocketDeflate_BitWriter_align (SocketDeflate_BitWriter_T writer);


extern size_t
SocketDeflate_BitWriter_sync_flush (SocketDeflate_BitWriter_T writer);


extern size_t SocketDeflate_BitWriter_size (SocketDeflate_BitWriter_T writer);


extern size_t
SocketDeflate_BitWriter_capacity_remaining (SocketDeflate_BitWriter_T writer);


extern int
SocketDeflate_BitWriter_bits_pending (SocketDeflate_BitWriter_T writer);


#define DEFLATE_HASH_BITS 15
#define DEFLATE_HASH_SIZE (1U << DEFLATE_HASH_BITS)
#define DEFLATE_CHAIN_LIMIT 128
#define DEFLATE_GOOD_LENGTH 32
#define DEFLATE_NICE_LENGTH 258


typedef struct SocketDeflate_Matcher *SocketDeflate_Matcher_T;


typedef struct
{
  uint16_t length;
  uint16_t distance;
} SocketDeflate_Match;


extern SocketDeflate_Matcher_T SocketDeflate_Matcher_new (Arena_T arena);


extern void SocketDeflate_Matcher_init (SocketDeflate_Matcher_T matcher,
                                        const uint8_t *data,
                                        size_t size);


extern void SocketDeflate_Matcher_set_limits (SocketDeflate_Matcher_T matcher,
                                              int chain_limit,
                                              int good_len,
                                              int nice_len);


extern void
SocketDeflate_Matcher_insert (SocketDeflate_Matcher_T matcher, size_t pos);


extern int SocketDeflate_Matcher_find (SocketDeflate_Matcher_T matcher,
                                       size_t pos,
                                       SocketDeflate_Match *match);


extern int SocketDeflate_Matcher_should_defer (SocketDeflate_Matcher_T matcher,
                                               size_t pos,
                                               unsigned int cur_len);


typedef struct
{
  uint16_t code;
  uint8_t len;
} SocketDeflate_HuffmanCode;


extern SocketDeflate_Result
SocketDeflate_build_code_lengths (const uint32_t *freqs,
                                  uint8_t *lengths,
                                  unsigned int count,
                                  unsigned int max_bits,
                                  Arena_T arena);


extern void SocketDeflate_generate_codes (const uint8_t *lengths,
                                          SocketDeflate_HuffmanCode *codes,
                                          unsigned int count);


extern size_t SocketDeflate_encode_code_lengths (const uint8_t *lengths,
                                                 unsigned int count,
                                                 uint8_t *output,
                                                 size_t output_capacity);


extern void SocketDeflate_encode_length (unsigned int length,
                                         unsigned int *code_out,
                                         unsigned int *extra_out,
                                         unsigned int *extra_bits_out);


extern void SocketDeflate_encode_distance (unsigned int distance,
                                           unsigned int *code_out,
                                           unsigned int *extra_out,
                                           unsigned int *extra_bits_out);


typedef struct SocketDeflate_HuffmanTable *SocketDeflate_HuffmanTable_T;


extern SocketDeflate_HuffmanTable_T
SocketDeflate_HuffmanTable_new (Arena_T arena);


extern SocketDeflate_Result
SocketDeflate_HuffmanTable_build (SocketDeflate_HuffmanTable_T table,
                                  const uint8_t *lengths,
                                  unsigned int count,
                                  unsigned int max_bits);


extern SocketDeflate_Result
SocketDeflate_HuffmanTable_decode (SocketDeflate_HuffmanTable_T table,
                                   SocketDeflate_BitReader_T reader,
                                   uint16_t *symbol);


extern void
SocketDeflate_HuffmanTable_reset (SocketDeflate_HuffmanTable_T table);


extern SocketDeflate_Result SocketDeflate_fixed_tables_init (Arena_T arena);


extern SocketDeflate_HuffmanTable_T SocketDeflate_get_fixed_litlen_table (void);


extern SocketDeflate_HuffmanTable_T SocketDeflate_get_fixed_dist_table (void);


extern SocketDeflate_Result
SocketDeflate_decode_stored_block (SocketDeflate_BitReader_T reader,
                                   uint8_t *output,
                                   size_t output_len,
                                   size_t *written);


extern SocketDeflate_Result
SocketDeflate_decode_fixed_block (SocketDeflate_BitReader_T reader,
                                  uint8_t *output,
                                  size_t output_len,
                                  size_t *written);


extern SocketDeflate_Result
SocketDeflate_decode_dynamic_block (SocketDeflate_BitReader_T reader,
                                    Arena_T arena,
                                    uint8_t *output,
                                    size_t output_len,
                                    size_t *written);


extern SocketDeflate_Result
inflate_lz77 (SocketDeflate_BitReader_T reader,
              SocketDeflate_HuffmanTable_T litlen_table,
              SocketDeflate_HuffmanTable_T dist_table,
              uint8_t *output,
              size_t output_len,
              size_t *written);


typedef struct SocketDeflate_Inflater *SocketDeflate_Inflater_T;


extern SocketDeflate_Inflater_T
SocketDeflate_Inflater_new (Arena_T arena, size_t max_output);


extern SocketDeflate_Result
SocketDeflate_Inflater_inflate (SocketDeflate_Inflater_T inf,
                                const uint8_t *input,
                                size_t input_len,
                                size_t *consumed,
                                uint8_t *output,
                                size_t output_len,
                                size_t *written);


extern int SocketDeflate_Inflater_finished (SocketDeflate_Inflater_T inf);


extern void SocketDeflate_Inflater_reset (SocketDeflate_Inflater_T inf);


extern size_t SocketDeflate_Inflater_total_out (SocketDeflate_Inflater_T inf);


extern size_t SocketDeflate_Inflater_total_in (SocketDeflate_Inflater_T inf);


extern size_t
SocketDeflate_Inflater_actual_consumed (SocketDeflate_Inflater_T inf);


extern const char *SocketDeflate_result_string (SocketDeflate_Result result);


extern uint32_t
SocketDeflate_crc32 (uint32_t crc, const uint8_t *data, size_t len);


extern uint32_t
SocketDeflate_crc32_combine (uint32_t crc1, uint32_t crc2, size_t len2);


#define GZIP_MAGIC_0 0x1F
#define GZIP_MAGIC_1 0x8B


#define GZIP_METHOD_DEFLATE 8


#define GZIP_FLAG_FTEXT 0x01
#define GZIP_FLAG_FHCRC 0x02
#define GZIP_FLAG_FEXTRA 0x04
#define GZIP_FLAG_FNAME 0x08
#define GZIP_FLAG_FCOMMENT 0x10


#define GZIP_OS_FAT 0
#define GZIP_OS_AMIGA 1
#define GZIP_OS_VMS 2
#define GZIP_OS_UNIX 3
#define GZIP_OS_VM_CMS 4
#define GZIP_OS_ATARI_TOS 5
#define GZIP_OS_HPFS 6
#define GZIP_OS_MACINTOSH 7
#define GZIP_OS_Z_SYSTEM 8
#define GZIP_OS_CP_M 9
#define GZIP_OS_TOPS_20 10
#define GZIP_OS_NTFS 11
#define GZIP_OS_QDOS 12
#define GZIP_OS_ACORN_RISCOS 13
#define GZIP_OS_UNKNOWN 255


#define GZIP_HEADER_MIN_SIZE 10


#define GZIP_TRAILER_SIZE 8


typedef struct
{
  uint8_t method;
  uint8_t flags;
  uint32_t mtime;
  uint8_t xfl;
  uint8_t os;
  const uint8_t *filename;
  const uint8_t *comment;
  size_t header_size;
} SocketDeflate_GzipHeader;


extern SocketDeflate_Result
SocketDeflate_gzip_parse_header (const uint8_t *data,
                                 size_t len,
                                 SocketDeflate_GzipHeader *header);


extern SocketDeflate_Result
SocketDeflate_gzip_verify_trailer (const uint8_t *trailer,
                                   uint32_t computed_crc,
                                   uint32_t computed_size);


extern int SocketDeflate_gzip_is_valid_os (uint8_t os);


extern const char *SocketDeflate_gzip_os_string (uint8_t os);


typedef enum
{
  DEFLATE_LEVEL_STORE = 0,
  DEFLATE_LEVEL_FASTEST = 1,
  DEFLATE_LEVEL_FAST = 3,
  DEFLATE_LEVEL_DEFAULT = 6,
  DEFLATE_LEVEL_BEST = 9
} SocketDeflate_Level;


typedef struct SocketDeflate_Deflater *SocketDeflate_Deflater_T;


extern SocketDeflate_Deflater_T
SocketDeflate_Deflater_new (Arena_T arena, int level);


extern SocketDeflate_Result
SocketDeflate_Deflater_deflate (SocketDeflate_Deflater_T def,
                                const uint8_t *input,
                                size_t input_len,
                                size_t *consumed,
                                uint8_t *output,
                                size_t output_len,
                                size_t *written);


extern SocketDeflate_Result
SocketDeflate_Deflater_finish (SocketDeflate_Deflater_T def,
                               uint8_t *output,
                               size_t output_len,
                               size_t *written);


extern SocketDeflate_Result
SocketDeflate_Deflater_sync_flush (SocketDeflate_Deflater_T def,
                                   uint8_t *output,
                                   size_t output_len,
                                   size_t *written);


extern int SocketDeflate_Deflater_finished (SocketDeflate_Deflater_T def);


extern void SocketDeflate_Deflater_reset (SocketDeflate_Deflater_T def);


extern size_t SocketDeflate_Deflater_total_out (SocketDeflate_Deflater_T def);


extern size_t SocketDeflate_Deflater_total_in (SocketDeflate_Deflater_T def);


extern size_t SocketDeflate_compress_bound (size_t input_len);


#endif
