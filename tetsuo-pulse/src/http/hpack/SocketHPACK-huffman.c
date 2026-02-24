/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "http/SocketHPACK-private.h"
#include "http/SocketHPACK.h"

#include "core/SocketSecurity.h"
#include "core/SocketUtil.h"

#define HUFFMAN_MIN_CODE_BITS 5
#define HUFFMAN_MAX_PAD_BITS 7


#define HUFFMAN_REFILL_THRESHOLD 32
#define HUFFMAN_BITS_PER_BYTE 8
#define HUFFMAN_LONG_CODE_MIN_BITS 9


#define DECODE_ERROR (-1)
#define DECODE_NO_MATCH 0
#define DECODE_SYMBOL 1
#define DECODE_EOS 2


typedef struct
{
  uint64_t bits;
  int bits_avail;
} HuffmanBitState;


typedef struct
{
  HuffmanBitState bit;
  unsigned char *output;
  size_t output_size;
  size_t out_pos;
  const unsigned char *input;
  size_t in_pos;
  size_t input_len;
} HuffmanDecodeState;


typedef struct
{
  const unsigned char *input;
  size_t input_len;
  unsigned char *output;
  size_t output_size;
  size_t out_pos;
  uint64_t bits;
  int bits_avail;
} HuffmanEncodeState;


const HPACK_HuffmanSymbol hpack_huffman_encode[HPACK_HUFFMAN_SYMBOLS] = {

  { 0x1ff8, 13 },     { 0x7fffd8, 23 },   { 0xfffffe2, 28 },  { 0xfffffe3, 28 },
  { 0xfffffe4, 28 },  { 0xfffffe5, 28 },  { 0xfffffe6, 28 },  { 0xfffffe7, 28 },
  { 0xfffffe8, 28 },  { 0xffffea, 24 },   { 0x3ffffffc, 30 }, { 0xfffffe9, 28 },
  { 0xfffffea, 28 },  { 0x3ffffffd, 30 }, { 0xfffffeb, 28 },  { 0xfffffec, 28 },

  { 0xfffffed, 28 },  { 0xfffffee, 28 },  { 0xfffffef, 28 },  { 0xffffff0, 28 },
  { 0xffffff1, 28 },  { 0xffffff2, 28 },  { 0x3ffffffe, 30 }, { 0xffffff3, 28 },
  { 0xffffff4, 28 },  { 0xffffff5, 28 },  { 0xffffff6, 28 },  { 0xffffff7, 28 },
  { 0xffffff8, 28 },  { 0xffffff9, 28 },  { 0xffffffa, 28 },  { 0xffffffb, 28 },

  { 0x14, 6 },        { 0x3f8, 10 },      { 0x3f9, 10 },      { 0xffa, 12 },
  { 0x1ff9, 13 },     { 0x15, 6 },        { 0xf8, 8 },        { 0x7fa, 11 },
  { 0x3fa, 10 },      { 0x3fb, 10 },      { 0xf9, 8 },        { 0x7fb, 11 },
  { 0xfa, 8 },        { 0x16, 6 },        { 0x17, 6 },        { 0x18, 6 },

  { 0x0, 5 },         { 0x1, 5 },         { 0x2, 5 },         { 0x19, 6 },
  { 0x1a, 6 },        { 0x1b, 6 },        { 0x1c, 6 },        { 0x1d, 6 },
  { 0x1e, 6 },        { 0x1f, 6 },        { 0x5c, 7 },        { 0xfb, 8 },
  { 0x7ffc, 15 },     { 0x20, 6 },        { 0xffb, 12 },      { 0x3fc, 10 },

  { 0x1ffa, 13 },     { 0x21, 6 },        { 0x5d, 7 },        { 0x5e, 7 },
  { 0x5f, 7 },        { 0x60, 7 },        { 0x61, 7 },        { 0x62, 7 },
  { 0x63, 7 },        { 0x64, 7 },        { 0x65, 7 },        { 0x66, 7 },
  { 0x67, 7 },        { 0x68, 7 },        { 0x69, 7 },        { 0x6a, 7 },

  { 0x6b, 7 },        { 0x6c, 7 },        { 0x6d, 7 },        { 0x6e, 7 },
  { 0x6f, 7 },        { 0x70, 7 },        { 0x71, 7 },        { 0x72, 7 },
  { 0xfc, 8 },        { 0x73, 7 },        { 0xfd, 8 },        { 0x1ffb, 13 },
  { 0x7fff0, 19 },    { 0x1ffc, 13 },     { 0x3ffc, 14 },     { 0x22, 6 },

  { 0x7ffd, 15 },     { 0x3, 5 },         { 0x23, 6 },        { 0x4, 5 },
  { 0x24, 6 },        { 0x5, 5 },         { 0x25, 6 },        { 0x26, 6 },
  { 0x27, 6 },        { 0x6, 5 },         { 0x74, 7 },        { 0x75, 7 },
  { 0x28, 6 },        { 0x29, 6 },        { 0x2a, 6 },        { 0x7, 5 },

  { 0x2b, 6 },        { 0x76, 7 },        { 0x2c, 6 },        { 0x8, 5 },
  { 0x9, 5 },         { 0x2d, 6 },        { 0x77, 7 },        { 0x78, 7 },
  { 0x79, 7 },        { 0x7a, 7 },        { 0x7b, 7 },        { 0x7ffe, 15 },
  { 0x7fc, 11 },      { 0x3ffd, 14 },     { 0x1ffd, 13 },     { 0xffffffc, 28 },

  { 0xfffe6, 20 },    { 0x3fffd2, 22 },   { 0xfffe7, 20 },    { 0xfffe8, 20 },
  { 0x3fffd3, 22 },   { 0x3fffd4, 22 },   { 0x3fffd5, 22 },   { 0x7fffd9, 23 },
  { 0x3fffd6, 22 },   { 0x7fffda, 23 },   { 0x7fffdb, 23 },   { 0x7fffdc, 23 },
  { 0x7fffdd, 23 },   { 0x7fffde, 23 },   { 0xffffeb, 24 },   { 0x7fffdf, 23 },

  { 0xffffec, 24 },   { 0xffffed, 24 },   { 0x3fffd7, 22 },   { 0x7fffe0, 23 },
  { 0xffffee, 24 },   { 0x7fffe1, 23 },   { 0x7fffe2, 23 },   { 0x7fffe3, 23 },
  { 0x7fffe4, 23 },   { 0x1fffdc, 21 },   { 0x3fffd8, 22 },   { 0x7fffe5, 23 },
  { 0x3fffd9, 22 },   { 0x7fffe6, 23 },   { 0x7fffe7, 23 },   { 0xffffef, 24 },

  { 0x3fffda, 22 },   { 0x1fffdd, 21 },   { 0xfffe9, 20 },    { 0x3fffdb, 22 },
  { 0x3fffdc, 22 },   { 0x7fffe8, 23 },   { 0x7fffe9, 23 },   { 0x1fffde, 21 },
  { 0x7fffea, 23 },   { 0x3fffdd, 22 },   { 0x3fffde, 22 },   { 0xfffff0, 24 },
  { 0x1fffdf, 21 },   { 0x3fffdf, 22 },   { 0x7fffeb, 23 },   { 0x7fffec, 23 },

  { 0x1fffe0, 21 },   { 0x1fffe1, 21 },   { 0x3fffe0, 22 },   { 0x1fffe2, 21 },
  { 0x7fffed, 23 },   { 0x3fffe1, 22 },   { 0x7fffee, 23 },   { 0x7fffef, 23 },
  { 0xfffea, 20 },    { 0x3fffe2, 22 },   { 0x3fffe3, 22 },   { 0x3fffe4, 22 },
  { 0x7ffff0, 23 },   { 0x3fffe5, 22 },   { 0x3fffe6, 22 },   { 0x7ffff1, 23 },

  { 0x3ffffe0, 26 },  { 0x3ffffe1, 26 },  { 0xfffeb, 20 },    { 0x7fff1, 19 },
  { 0x3fffe7, 22 },   { 0x7ffff2, 23 },   { 0x3fffe8, 22 },   { 0x1ffffec, 25 },
  { 0x3ffffe2, 26 },  { 0x3ffffe3, 26 },  { 0x3ffffe4, 26 },  { 0x7ffffde, 27 },
  { 0x7ffffdf, 27 },  { 0x3ffffe5, 26 },  { 0xfffff1, 24 },   { 0x1ffffed, 25 },

  { 0x7fff2, 19 },    { 0x1fffe3, 21 },   { 0x3ffffe6, 26 },  { 0x7ffffe0, 27 },
  { 0x7ffffe1, 27 },  { 0x3ffffe7, 26 },  { 0x7ffffe2, 27 },  { 0xfffff2, 24 },
  { 0x1fffe4, 21 },   { 0x1fffe5, 21 },   { 0x3ffffe8, 26 },  { 0x3ffffe9, 26 },
  { 0xffffffd, 28 },  { 0x7ffffe3, 27 },  { 0x7ffffe4, 27 },  { 0x7ffffe5, 27 },

  { 0xfffec, 20 },    { 0xfffff3, 24 },   { 0xfffed, 20 },    { 0x1fffe6, 21 },
  { 0x3fffe9, 22 },   { 0x1fffe7, 21 },   { 0x1fffe8, 21 },   { 0x7ffff3, 23 },
  { 0x3fffea, 22 },   { 0x3fffeb, 22 },   { 0x1ffffee, 25 },  { 0x1ffffef, 25 },
  { 0xfffff4, 24 },   { 0xfffff5, 24 },   { 0x3ffffea, 26 },  { 0x7ffff4, 23 },

  { 0x3ffffeb, 26 },  { 0x7ffffe6, 27 },  { 0x3ffffec, 26 },  { 0x3ffffed, 26 },
  { 0x7ffffe7, 27 },  { 0x7ffffe8, 27 },  { 0x7ffffe9, 27 },  { 0x7ffffea, 27 },
  { 0x7ffffeb, 27 },  { 0xffffffe, 28 },  { 0x7ffffec, 27 },  { 0x7ffffed, 27 },
  { 0x7ffffee, 27 },  { 0x7ffffef, 27 },  { 0x7fffff0, 27 },  { 0x3ffffee, 26 },

  { 0x3fffffff, 30 },
};


_Static_assert (ARRAY_SIZE (hpack_huffman_encode) == 257,
                "Huffman encode table must have exactly 257 entries");
_Static_assert (HPACK_HUFFMAN_SYMBOLS == 257,
                "HPACK_HUFFMAN_SYMBOLS must be 257 for unsigned char safety");

static const uint16_t hpack_decode_symbols[] = {

  '0', '1', '2', 'a', 'c', 'e', 'i', 'o', 's', 't',

  ' ', '%', '-', '.', '/', '3', '4', '5', '6', '7', '8', '9', '=',
  'A', '_', 'b', 'd', 'f', 'g', 'h', 'l', 'm', 'n', 'p', 'r', 'u',

  ':', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M',
  'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'Y', 'j', 'k',
  'q', 'v', 'w', 'x', 'y', 'z',

  '&', '*', ',', ';', 'X', 'Z',
};


_Static_assert (ARRAY_SIZE (hpack_decode_symbols) == 74,
                "Huffman decode symbol table must have exactly 74 entries");

typedef struct
{
  int bitlen;
  uint32_t mask;
  uint32_t first_code;
  uint32_t last_code;
  size_t symbol_offset;
} HuffmanDecodeConfig;


#define HPACK_DECODE_5BIT_MASK 0x1Fu
#define HPACK_DECODE_5BIT_FIRST 0x00u
#define HPACK_DECODE_5BIT_LAST 0x09u
#define HPACK_DECODE_5BIT_COUNT 10u
#define HPACK_DECODE_5BIT_OFFSET 0u

#define HPACK_DECODE_6BIT_MASK 0x3Fu
#define HPACK_DECODE_6BIT_FIRST 0x14u
#define HPACK_DECODE_6BIT_LAST 0x2Du
#define HPACK_DECODE_6BIT_COUNT 26u
#define HPACK_DECODE_6BIT_OFFSET 10u

#define HPACK_DECODE_7BIT_MASK 0x7Fu
#define HPACK_DECODE_7BIT_FIRST 0x5Cu
#define HPACK_DECODE_7BIT_LAST 0x7Bu
#define HPACK_DECODE_7BIT_COUNT 32u
#define HPACK_DECODE_7BIT_OFFSET 36u

#define HPACK_DECODE_8BIT_MASK 0xFFu
#define HPACK_DECODE_8BIT_FIRST 0xF8u
#define HPACK_DECODE_8BIT_LAST 0xFDu
#define HPACK_DECODE_8BIT_COUNT 6u
#define HPACK_DECODE_8BIT_OFFSET 68u


_Static_assert (HPACK_DECODE_5BIT_COUNT + HPACK_DECODE_6BIT_COUNT
                        + HPACK_DECODE_7BIT_COUNT + HPACK_DECODE_8BIT_COUNT
                    == 74,
                "Decode config symbol counts must sum to 74");

static const HuffmanDecodeConfig hpack_decode_configs[]
    = { { 5,
          HPACK_DECODE_5BIT_MASK,
          HPACK_DECODE_5BIT_FIRST,
          HPACK_DECODE_5BIT_LAST,
          HPACK_DECODE_5BIT_OFFSET },
        { 6,
          HPACK_DECODE_6BIT_MASK,
          HPACK_DECODE_6BIT_FIRST,
          HPACK_DECODE_6BIT_LAST,
          HPACK_DECODE_6BIT_OFFSET },
        { 7,
          HPACK_DECODE_7BIT_MASK,
          HPACK_DECODE_7BIT_FIRST,
          HPACK_DECODE_7BIT_LAST,
          HPACK_DECODE_7BIT_OFFSET },
        { 8,
          HPACK_DECODE_8BIT_MASK,
          HPACK_DECODE_8BIT_FIRST,
          HPACK_DECODE_8BIT_LAST,
          HPACK_DECODE_8BIT_OFFSET } };

#define NUM_DECODE_CONFIGS ARRAY_SIZE (hpack_decode_configs)

static inline int
validate_buffer (const void *buf, size_t len)
{
  return buf != NULL || len == 0;
}


static int
is_valid_eos_padding (uint64_t bits, int bits_avail)
{
  uint32_t pad_mask;
  uint32_t padding;

  if (bits_avail <= 0 || bits_avail >= 8)
    return 0;

  pad_mask = BITMASK32 (bits_avail);
  padding = (uint32_t)(bits & pad_mask);

  return padding == pad_mask;
}


static inline int
is_valid_termination (uint64_t bits, int bits_avail)
{
  return bits_avail <= HUFFMAN_MAX_PAD_BITS
         && is_valid_eos_padding (bits, bits_avail);
}


#define LONG_CODE_HASH_SIZE 512
#define LONG_CODE_MAX_PROBE 16

typedef struct
{
  uint64_t code;
  uint8_t bitlen;
  int16_t symbol;
} LongCodeHashEntry;


static const LongCodeHashEntry long_code_hash[LONG_CODE_HASH_SIZE]
    = { { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0xffffff3, 28, 23 },
        { 0xfffff3, 24, 225 },  { 0x7ffff3, 23, 231 },
        { 0xfffffe6, 28, 6 },   { 0xfffe6, 20, 128 },
        { 0x7fffe6, 23, 157 },  { 0x7fffd9, 23, 135 },
        { 0x3fffd9, 22, 156 },  { 0x3fffe6, 22, 190 },
        { 0x3ffffe6, 26, 210 }, { 0x1fffe6, 21, 227 },
        { 0x7ffffe6, 27, 241 }, { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0xffffff9, 28, 29 },
        { 0x3f9, 10, 34 },      { 0x1ff9, 13, 36 },
        { 0xfffffec, 28, 15 },  { 0xffffec, 24, 144 },
        { 0x7fffec, 23, 175 },  { 0x7fffdf, 23, 143 },
        { 0x1fffdf, 21, 172 },  { 0x3fffdf, 22, 173 },
        { 0x3fffd2, 22, 129 },  { 0x1ffffec, 25, 199 },
        { 0x7ffffdf, 27, 204 }, { 0xfffec, 20, 224 },
        { 0x3ffffec, 26, 242 }, { 0x7ffffec, 27, 250 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0x3fffffff, 30, 256 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0xffffff2, 28, 21 },  { 0x7ffff2, 23, 197 },
        { 0x7fff2, 19, 208 },   { 0xfffffe5, 28, 5 },
        { 0x7fffe5, 23, 155 },  { 0x3fffe5, 22, 189 },
        { 0x7fffd8, 23, 1 },    { 0x3fffd8, 22, 154 },
        { 0x3ffffe5, 26, 205 }, { 0xfffff2, 24, 215 },
        { 0x1fffe5, 21, 217 },  { 0x7ffffe5, 27, 223 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0x1ff8, 13, 0 },      { 0xffffff8, 28, 28 },
        { 0x3f8, 10, 33 },      { 0xfffffeb, 28, 14 },
        { 0xffffeb, 24, 142 },  { 0x7fffeb, 23, 174 },
        { 0x7fffde, 23, 141 },  { 0x1fffde, 21, 167 },
        { 0x3fffde, 22, 170 },  { 0xfffeb, 20, 194 },
        { 0x7ffffde, 27, 203 }, { 0x3fffeb, 22, 233 },
        { 0x3ffffeb, 26, 240 }, { 0x7ffffeb, 27, 248 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0x3ffffffe, 30, 22 }, { 0x7ffe, 15, 123 },
        { 0xffffffe, 28, 249 }, { 0xffffff1, 28, 20 },
        { 0x7ffff1, 23, 191 },  { 0x7fff1, 19, 195 },
        { 0xfffffe4, 28, 4 },   { 0x7fffe4, 23, 152 },
        { 0x3fffe4, 22, 187 },  { 0x3fffd7, 22, 146 },
        { 0x3ffffe4, 26, 202 }, { 0xfffff1, 24, 206 },
        { 0x1fffe4, 21, 216 },  { 0x7ffffe4, 27, 222 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0xffffff7, 28, 27 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0xffffea, 24, 9 },    { 0xfffffea, 28, 12 },
        { 0x7fffea, 23, 168 },  { 0x7fffdd, 23, 140 },
        { 0x1fffdd, 21, 161 },  { 0x3fffdd, 22, 169 },
        { 0xfffea, 20, 184 },   { 0x3fffea, 22, 232 },
        { 0x3ffffea, 26, 238 }, { 0x7ffffea, 27, 247 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0x3ffffffd, 30, 13 },
        { 0x7ffd, 15, 96 },     { 0x3ffd, 14, 125 },
        { 0xffffff0, 28, 19 },  { 0x7fff0, 19, 92 },
        { 0x1ffd, 13, 126 },    { 0xfffffe3, 28, 3 },
        { 0x7fffe3, 23, 151 },  { 0xfffff0, 24, 171 },
        { 0x3fffd6, 22, 136 },  { 0x3fffe3, 22, 186 },
        { 0x7ffff0, 23, 188 },  { 0x3ffffe3, 26, 201 },
        { 0x1fffe3, 21, 209 },  { 0xffffffd, 28, 220 },
        { 0x7ffffe3, 27, 221 }, { 0x7fffff0, 27, 254 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0xffffff6, 28, 26 },  { 0, 0, -1 },
        { 0, 0, -1 },           { 0xfffffe9, 28, 11 },
        { 0xfffe9, 20, 162 },   { 0x7fffe9, 23, 166 },
        { 0x7fffdc, 23, 139 },  { 0x1fffdc, 21, 153 },
        { 0x3fffdc, 22, 164 },  { 0x3ffffe9, 26, 219 },
        { 0x3fffe9, 22, 228 },  { 0x7ffffe9, 27, 246 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0x3ffffffc, 30, 10 }, { 0x7ffc, 15, 60 },
        { 0x3fc, 10, 63 },      { 0xfffffef, 28, 18 },
        { 0x1ffc, 13, 93 },     { 0x3ffc, 14, 94 },
        { 0xfffffe2, 28, 2 },   { 0x7fc, 11, 124 },
        { 0xffffffc, 28, 127 }, { 0x3fffd5, 22, 134 },
        { 0x7fffe2, 23, 150 },  { 0xffffef, 24, 159 },
        { 0x1fffe2, 21, 179 },  { 0x7fffef, 23, 183 },
        { 0x3fffe2, 22, 185 },  { 0x3ffffe2, 26, 200 },
        { 0x7ffffe2, 27, 214 }, { 0x1ffffef, 25, 235 },
        { 0x7ffffef, 27, 253 }, { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0xffffff5, 28, 25 },
        { 0xfffff5, 24, 237 },  { 0, 0, -1 },
        { 0xfffffe8, 28, 8 },   { 0xfffe8, 20, 131 },
        { 0x7fffe8, 23, 165 },  { 0x7fffdb, 23, 138 },
        { 0x3fffdb, 22, 163 },  { 0x3fffe8, 22, 198 },
        { 0x3ffffe8, 26, 218 }, { 0x1fffe8, 21, 230 },
        { 0x7ffffe8, 27, 245 }, { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0xffffffb, 28, 31 },
        { 0x3fb, 10, 41 },      { 0x7fb, 11, 43 },
        { 0xfffffee, 28, 17 },  { 0xffb, 12, 62 },
        { 0x1ffb, 13, 91 },     { 0xffffee, 24, 148 },
        { 0x7fffe1, 23, 149 },  { 0x1fffe1, 21, 177 },
        { 0x3fffd4, 22, 133 },  { 0x3fffe1, 22, 181 },
        { 0x7fffee, 23, 182 },  { 0x3ffffe1, 26, 193 },
        { 0x7ffffe1, 27, 212 }, { 0x1ffffee, 25, 234 },
        { 0x7ffffee, 27, 252 }, { 0x3ffffee, 26, 255 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0xffffff4, 28, 24 },  { 0xfffff4, 24, 236 },
        { 0x7ffff4, 23, 239 },  { 0xfffffe7, 28, 7 },
        { 0xfffe7, 20, 130 },   { 0x7fffe7, 23, 158 },
        { 0x7fffda, 23, 137 },  { 0x3fffda, 22, 160 },
        { 0x3fffe7, 22, 196 },  { 0x3ffffe7, 26, 213 },
        { 0x1fffe7, 21, 229 },  { 0x7ffffe7, 27, 244 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0xffffffa, 28, 30 },  { 0xffa, 12, 35 },
        { 0x7fa, 11, 39 },      { 0xfffffed, 28, 16 },
        { 0x3fa, 10, 40 },      { 0x1ffa, 13, 64 },
        { 0xffffed, 24, 145 },  { 0x7fffe0, 23, 147 },
        { 0x1fffe0, 21, 176 },  { 0x3fffd3, 22, 132 },
        { 0x3fffe0, 22, 178 },  { 0x7fffed, 23, 180 },
        { 0x3ffffe0, 26, 192 }, { 0x1ffffed, 25, 207 },
        { 0x7ffffe0, 27, 211 }, { 0xfffed, 20, 226 },
        { 0x3ffffed, 26, 243 }, { 0x7ffffed, 27, 251 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 },
        { 0, 0, -1 },           { 0, 0, -1 } };


_Static_assert (ARRAY_SIZE (long_code_hash) == LONG_CODE_HASH_SIZE,
                "Long code hash table size mismatch");

static inline uint64_t
extract_code_bits (uint64_t bits, int bits_avail, int code_len)
{
  return BITS_EXTRACT_TOP (bits, bits_avail, code_len) & BITMASK64 (code_len);
}


static inline uint32_t
hash_long_code (int bitlen, uint64_t code)
{
  uint64_t key = HASH_KEY64 (bitlen, code);
  return (uint32_t)((key * (uint64_t)HASH_GOLDEN_RATIO) % LONG_CODE_HASH_SIZE);
}


static int
find_symbol_by_code (int bitlen, uint64_t code)
{
  uint32_t hash;
  int probe;


  if (bitlen < 9)
    return -1;

  hash = hash_long_code (bitlen, code);


  for (probe = 0; probe < LONG_CODE_MAX_PROBE; probe++)
    {
      uint32_t idx = (hash + probe) % LONG_CODE_HASH_SIZE;
      const LongCodeHashEntry *entry = &long_code_hash[idx];


      if (entry->symbol < 0)
        return -1;


      if (entry->bitlen == (uint8_t)bitlen && entry->code == code)
        return entry->symbol;
    }


  return -1;
}

static int
emit_decoded_byte (HuffmanDecodeState *state, unsigned char byte)
{
  if (state->out_pos >= state->output_size)
    return -1;

  state->output[state->out_pos++] = byte;
  return 0;
}


static int
emit_short_code_symbol (const HuffmanDecodeConfig *cfg,
                        HuffmanDecodeState *state,
                        uint32_t code)
{
  size_t idx = cfg->symbol_offset + (code - cfg->first_code);

  if (idx >= ARRAY_SIZE (hpack_decode_symbols))
    return -1;

  if (emit_decoded_byte (state, (unsigned char)hpack_decode_symbols[idx]) < 0)
    return -1;

  return 1;
}


static int
try_decode_nbit (const HuffmanDecodeConfig *cfg, HuffmanDecodeState *state)
{
  if (state->bit.bits_avail < cfg->bitlen)
    return 0;

  uint32_t code = (uint32_t)BITS_EXTRACT_TOP (
                      state->bit.bits, state->bit.bits_avail, cfg->bitlen)
                  & cfg->mask;

  if (code >= cfg->first_code && code <= cfg->last_code)
    return emit_short_code_symbol (cfg, state, code);

  return 0;
}

static int
handle_huffman_eos (HuffmanDecodeState *state, int sym, int code_len)
{
  if (sym != HPACK_HUFFMAN_EOS)
    return -1;

  int pad_bits = state->bit.bits_avail - code_len;
  if (pad_bits < 0 || pad_bits > HUFFMAN_MAX_PAD_BITS)
    return DECODE_ERROR;
  if (pad_bits > 0 && !is_valid_eos_padding (state->bit.bits, pad_bits))
    return DECODE_ERROR;

  state->bit.bits_avail = 0;
  return DECODE_EOS;
}

static int
process_huffman_code (HuffmanDecodeState *state, int code_len)
{
  uint64_t code
      = extract_code_bits (state->bit.bits, state->bit.bits_avail, code_len);
  int sym = find_symbol_by_code (code_len, code);

  if (sym < 0)
    return 0;

  int eos_result = handle_huffman_eos (state, sym, code_len);
  if (eos_result >= 0)
    return eos_result;

  if (emit_decoded_byte (state, (unsigned char)sym) < 0)
    return -1;

  state->bit.bits_avail -= code_len;
  return 1;
}


static int
try_full_decode (HuffmanDecodeState *state)
{
  int max_code_len = (state->bit.bits_avail > HPACK_HUFFMAN_MAX_BITS)
                         ? HPACK_HUFFMAN_MAX_BITS
                         : state->bit.bits_avail;

  for (int code_len = HUFFMAN_LONG_CODE_MIN_BITS; code_len <= max_code_len;
       code_len++)
    {
      int res = process_huffman_code (state, code_len);
      if (res != 0)
        return res;
    }

  return 0;
}


static int
try_decode_short_code (HuffmanDecodeState *state)
{
  for (size_t i = 0; i < NUM_DECODE_CONFIGS; i++)
    {
      const HuffmanDecodeConfig *cfg = &hpack_decode_configs[i];
      int res = try_decode_nbit (cfg, state);
      if (res != 0)
        {
          if (res > 0)
            state->bit.bits_avail -= cfg->bitlen;
          return res;
        }
    }
  return 0;
}


static int
try_decode_symbol (HuffmanDecodeState *state)
{
  int res = try_decode_short_code (state);
  if (res != 0)
    return res;

  if (state->bit.bits_avail >= HUFFMAN_LONG_CODE_MIN_BITS)
    return try_full_decode (state);

  return 0;
}


static inline void
refill_bit_buffer (HuffmanDecodeState *state)
{
  while (state->bit.bits_avail < HUFFMAN_REFILL_THRESHOLD
         && state->in_pos < state->input_len)
    {
      BITS_APPEND (state->bit.bits,
                   state->input[state->in_pos++],
                   HUFFMAN_BITS_PER_BYTE);
      state->bit.bits_avail += HUFFMAN_BITS_PER_BYTE;
    }
}


static inline void
clear_consumed_bits (uint64_t *bits, int bits_avail)
{
  *bits &= BITMASK64 (bits_avail);
}


static int
validate_decode_termination (const HuffmanDecodeState *state)
{
  if (state->bit.bits_avail > 0
      && !is_valid_termination (state->bit.bits, state->bit.bits_avail))
    return 0;

  if (state->in_pos < state->input_len)
    return 0;

  return 1;
}

static int
validate_huffman_inputs (const unsigned char *input,
                         size_t input_len,
                         unsigned char *output,
                         size_t output_size)
{
  if (!validate_buffer (input, input_len)
      || !validate_buffer (output, output_size))
    return 0;
  return 1;
}

static int
process_next_huffman_symbol (HuffmanDecodeState *state)
{
  refill_bit_buffer (state);

  if (state->bit.bits_avail < HUFFMAN_MIN_CODE_BITS)
    return DECODE_NO_MATCH;

  int result = try_decode_symbol (state);
  if (result == DECODE_ERROR)
    return DECODE_ERROR;

  if (result != DECODE_SYMBOL)
    {
      if (is_valid_termination (state->bit.bits, state->bit.bits_avail))
        return DECODE_EOS;
      return DECODE_ERROR;
    }

  clear_consumed_bits (&state->bit.bits, state->bit.bits_avail);
  return DECODE_SYMBOL;
}

static size_t
calculate_total_bits (const unsigned char *input, size_t input_len)
{
  size_t total_bits = 0;
  for (size_t i = 0; i < input_len; i++)
    {
      size_t sym_bits = hpack_huffman_encode[input[i]].bits;
      size_t next_bits;
      if (!SocketSecurity_check_add (total_bits, sym_bits, &next_bits))
        return SIZE_MAX;
      total_bits = next_bits;
    }
  return total_bits;
}

static int
flush_bits_to_output (HuffmanEncodeState *state)
{
  while (state->bits_avail >= HUFFMAN_BITS_PER_BYTE)
    {
      if (state->out_pos >= state->output_size)
        return -1;

      state->bits_avail -= HUFFMAN_BITS_PER_BYTE;
      state->output[state->out_pos++]
          = BITS_TOP_BYTE (state->bits, state->bits_avail);
    }
  return 0;
}

static int
encode_huffman_symbol (HuffmanEncodeState *state, size_t i)
{
  const HPACK_HuffmanSymbol *sym = &hpack_huffman_encode[state->input[i]];
  BITS_APPEND (state->bits, sym->code, sym->bits);
  state->bits_avail += sym->bits;

  return flush_bits_to_output (state);
}

static int
encode_huffman_string (HuffmanEncodeState *state)
{
  for (size_t i = 0; i < state->input_len; i++)
    {
      if (encode_huffman_symbol (state, i) < 0)
        return -1;
    }
  return 0;
}


static int
flush_remaining_bits (HuffmanEncodeState *state)
{
  if (state->bits_avail > 0)
    {
      int pad_bits = HUFFMAN_BITS_PER_BYTE - state->bits_avail;

      if (state->out_pos >= state->output_size)
        return -1;

      state->output[state->out_pos++]
          = (unsigned char)BITS_PAD_EOS (state->bits, pad_bits);
    }
  return 0;
}

static int
process_huffman_symbols (HuffmanDecodeState *state)
{
  while (state->in_pos < state->input_len
         || state->bit.bits_avail >= HUFFMAN_MIN_CODE_BITS)
    {
      int res = process_next_huffman_symbol (state);
      if (res == DECODE_ERROR)
        return -1;
      if (res != DECODE_SYMBOL)
        break;
    }
  return 0;
}


size_t
SocketHPACK_huffman_encoded_size (const unsigned char *input, size_t input_len)
{
  if (!validate_buffer (input, input_len))
    return 0;

  size_t total_bits = calculate_total_bits (input, input_len);
  if (total_bits == SIZE_MAX)
    return SIZE_MAX;

  return (total_bits + (HUFFMAN_BITS_PER_BYTE - 1)) / HUFFMAN_BITS_PER_BYTE;
}


ssize_t
SocketHPACK_huffman_encode (const unsigned char *input,
                            size_t input_len,
                            unsigned char *output,
                            size_t output_size)
{
  if (!validate_buffer (input, input_len))
    return -1;
  if (output == NULL && output_size > 0)
    return -1;

  HuffmanEncodeState state = { .input = input,
                               .input_len = input_len,
                               .output = output,
                               .output_size = output_size,
                               .out_pos = 0,
                               .bits = 0,
                               .bits_avail = 0 };

  if (encode_huffman_string (&state) < 0)
    return -1;

  if (flush_remaining_bits (&state) < 0)
    return -1;

  return (ssize_t)state.out_pos;
}

ssize_t
SocketHPACK_huffman_decode (const unsigned char *input,
                            size_t input_len,
                            unsigned char *output,
                            size_t output_size)
{
  if (!validate_huffman_inputs (input, input_len, output, output_size))
    return -1;

  if (input_len == 0)
    return 0;

  HuffmanDecodeState state = { .bit = { .bits = 0, .bits_avail = 0 },
                               .output = output,
                               .output_size = output_size,
                               .out_pos = 0,
                               .input = input,
                               .in_pos = 0,
                               .input_len = input_len };

  if (process_huffman_symbols (&state) < 0)
    return -1;

  if (!validate_decode_termination (&state))
    return -1;

  return (ssize_t)state.out_pos;
}
