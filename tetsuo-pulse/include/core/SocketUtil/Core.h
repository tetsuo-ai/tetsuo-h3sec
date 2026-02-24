/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETUTIL_CORE_H
#define SOCKETUTIL_CORE_H


#include <stdint.h>


#define ARRAY_LENGTH(arr) (sizeof (arr) / sizeof ((arr)[0]))


#define BITMASK32(n) ((n) == 0 ? 0U : ~0U >> (32 - (n)))


#define BITMASK64(n) ((n) == 0 ? 0ULL : ~0ULL >> (64 - (n)))


#define BITS_APPEND(acc, value, n) ((acc) = ((acc) << (n)) | (value))


#define BITS_EXTRACT_TOP(bits, bits_avail, n) ((bits) >> ((bits_avail) - (n)))


#define BITS_TOP_BYTE(bits, bits_avail) \
  ((unsigned char)((bits) >> (bits_avail)))


#define BITS_PAD_EOS(bits, pad_bits) \
  (((bits) << (pad_bits)) | BITMASK32 (pad_bits))


#define HASH_KEY64(hi, lo) (((uint64_t)(hi) << 32) | (uint64_t)(lo))


#define RINGBUF_WRAP(index, capacity) ((index) & ((capacity) - 1))


#define ASCII_CASE_OFFSET 32


#define ASCII_TOLOWER(c) ((c) + (((unsigned)(c) - 'A' < 26U) << 5))


#define DJB2_STEP(hash, c) (((hash) << 5) + (hash) + (c))


#define DJB2_STEP_XOR(hash, c) ((((hash) << 5) + (hash)) ^ (c))


#define HEX_NIBBLES_TO_BYTE(hi, lo) (((hi) << 4) | (lo))


#define HASH_PRIME_31 31


#define IS_POWER_OF_2(x) ((x) != 0 && (((x) & ((x) - 1)) == 0))


#define ALIGN_UP(x, align) (((x) + ((align) - 1)) & ~((align) - 1))


#define ALIGN_DOWN(x, align) ((x) & ~((align) - 1))

#if defined(__GNUC__) || defined(__clang__)


#define CLZ32(x) __builtin_clz (x)


#define CLZ64(x) __builtin_clzll (x)


#define CTZ32(x) __builtin_ctz (x)


#define CTZ64(x) __builtin_ctzll (x)


#define POPCOUNT32(x) __builtin_popcount (x)


#define POPCOUNT64(x) __builtin_popcountll (x)


#define NEXT_POW2_32(x) ((x) <= 1 ? 1U : 1U << (32 - CLZ32 ((x) - 1)))


#define NEXT_POW2_64(x) ((x) <= 1 ? 1ULL : 1ULL << (64 - CLZ64 ((x) - 1)))

#endif


#define ROTL32(x, n) \
  ((uint32_t)(x) << ((n) & 31) | (uint32_t)(x) >> (32 - ((n) & 31)))


#define ROTR32(x, n) \
  ((uint32_t)(x) >> ((n) & 31) | (uint32_t)(x) << (32 - ((n) & 31)))


#define ROTL64(x, n) \
  ((uint64_t)(x) << ((n) & 63) | (uint64_t)(x) >> (64 - ((n) & 63)))


#define ROTR64(x, n) \
  ((uint64_t)(x) >> ((n) & 63) | (uint64_t)(x) << (64 - ((n) & 63)))


#define BYTE0(x) ((uint8_t)((x) & 0xFF))


#define BYTE1(x) ((uint8_t)(((x) >> 8) & 0xFF))


#define BYTE2(x) ((uint8_t)(((x) >> 16) & 0xFF))


#define BYTE3(x) ((uint8_t)(((x) >> 24) & 0xFF))


#define SIGN_EXTEND(x, bits) \
  (((int32_t)((uint32_t)(x) << (32 - (bits)))) >> (32 - (bits)))


#define SIGN_EXTEND64(x, bits) \
  (((int64_t)((uint64_t)(x) << (64 - (bits)))) >> (64 - (bits)))


#ifndef MIN
#define MIN(a, b)            \
  ({                         \
    __typeof__ (a) _a = (a); \
    __typeof__ (b) _b = (b); \
    _a < _b ? _a : _b;       \
  })
#endif


#ifndef MAX
#define MAX(a, b)            \
  ({                         \
    __typeof__ (a) _a = (a); \
    __typeof__ (b) _b = (b); \
    _a > _b ? _a : _b;       \
  })
#endif


#ifndef STRLEN_LIT
#define STRLEN_LIT(s) (sizeof (s) - 1)
#endif

#endif
