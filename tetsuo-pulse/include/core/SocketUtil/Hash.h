/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETUTIL_HASH_H
#define SOCKETUTIL_HASH_H


#include <stddef.h>
#include <stdint.h>

#include "core/SocketConfig.h"
#include "core/SocketUtil/Core.h"


static inline unsigned
socket_util_hash_fd (int fd, unsigned table_size)
{
  return ((unsigned)fd * HASH_GOLDEN_RATIO) % table_size;
}


static inline unsigned
socket_util_hash_ptr (const void *ptr, unsigned table_size)
{
  return ((unsigned)(uintptr_t)ptr * HASH_GOLDEN_RATIO) % table_size;
}


static inline unsigned
socket_util_hash_uint (unsigned value, unsigned table_size)
{
  return (value * HASH_GOLDEN_RATIO) % table_size;
}


static inline unsigned
socket_util_hash_uint_seeded (unsigned value,
                              unsigned table_size,
                              uint32_t seed)
{
  uint64_t h = (uint64_t)value * HASH_GOLDEN_RATIO + (uint64_t)seed;
  return (unsigned)(h % table_size);
}


#define SOCKET_UTIL_DJB2_SEED 5381u


static inline unsigned
socket_util_hash_djb2 (const char *str, unsigned table_size)
{
  unsigned hash = SOCKET_UTIL_DJB2_SEED;
  int c;

  while ((c = *str++) != '\0')
    hash = DJB2_STEP (hash, (unsigned)c);

  return hash % table_size;
}


static inline unsigned
socket_util_hash_djb2_len (const char *str, size_t len, unsigned table_size)
{
  unsigned hash = SOCKET_UTIL_DJB2_SEED;
  size_t i;

  for (i = 0; i < len; i++)
    hash = DJB2_STEP (hash, (unsigned char)str[i]);

  return hash % table_size;
}


static inline unsigned
socket_util_hash_djb2_ci (const char *str, unsigned table_size)
{
  unsigned hash = SOCKET_UTIL_DJB2_SEED;
  int c;

  while ((c = *str++) != '\0')
    {
      c = ASCII_TOLOWER (c);
      hash = DJB2_STEP (hash, (unsigned)c);
    }

  return hash % table_size;
}


static inline unsigned
socket_util_hash_djb2_ci_len (const char *str, size_t len, unsigned table_size)
{
  unsigned hash = SOCKET_UTIL_DJB2_SEED;
  size_t i;

  for (i = 0; i < len; i++)
    {
      unsigned char c = ASCII_TOLOWER ((unsigned char)str[i]);
      hash = DJB2_STEP (hash, c);
    }

  return hash % table_size;
}


static inline unsigned
socket_util_hash_djb2_seeded (const char *str,
                              unsigned table_size,
                              uint32_t seed)
{
  unsigned hash = SOCKET_UTIL_DJB2_SEED;


  hash = DJB2_STEP_XOR (hash, seed);


  for (const char *p = str; *p; p++)
    hash = DJB2_STEP_XOR (hash, (unsigned char)*p);

  return hash % table_size;
}


static inline unsigned
socket_util_hash_djb2_seeded_ci (const char *str,
                                 unsigned table_size,
                                 uint32_t seed)
{
  unsigned hash = SOCKET_UTIL_DJB2_SEED;


  hash = DJB2_STEP_XOR (hash, seed);


  for (const char *p = str; *p; p++)
    {
      unsigned char c = ASCII_TOLOWER ((unsigned char)*p);
      hash = DJB2_STEP_XOR (hash, c);
    }

  return hash % table_size;
}


static inline unsigned
socket_util_hash_djb2_seeded_ci_len (const char *str,
                                     size_t len,
                                     unsigned table_size,
                                     uint32_t seed)
{
  unsigned hash = SOCKET_UTIL_DJB2_SEED ^ seed;


  for (size_t i = 0; i < len; i++)
    {
      unsigned char c = ASCII_TOLOWER ((unsigned char)str[i]);
      hash = DJB2_STEP_XOR (hash, c);
    }

  return hash % table_size;
}


static inline unsigned
socket_util_hash_bytes_prime31 (const unsigned char *data,
                                size_t len,
                                size_t max_len)
{
  unsigned hash = 0;
  size_t limit = (len < max_len) ? len : max_len;
  size_t i = 0;


  for (; i + 4 <= limit; i += 4)
    {
      hash = hash * HASH_PRIME_31 + data[i];
      hash = hash * HASH_PRIME_31 + data[i + 1];
      hash = hash * HASH_PRIME_31 + data[i + 2];
      hash = hash * HASH_PRIME_31 + data[i + 3];
    }


  for (; i < limit; i++)
    hash = hash * HASH_PRIME_31 + data[i];

  return hash;
}


static inline void
socket_util_normalize_hostname (char *dest, const char *src, size_t max_len)
{
  size_t i;
  for (i = 0; src[i] && i < max_len - 1; i++)
    dest[i] = (char)ASCII_TOLOWER ((unsigned char)src[i]);
  dest[i] = '\0';
}


static inline size_t
socket_util_round_up_pow2 (size_t n)
{
#if defined(__GNUC__) || defined(__clang__)

#if SIZE_MAX > 0xFFFFFFFF
  return (size_t)NEXT_POW2_64 (n);
#else
  return (size_t)NEXT_POW2_32 (n);
#endif

#else

  if (n <= 1)
    return 1;
  n--;
  n |= n >> 1;
  n |= n >> 2;
  n |= n >> 4;
  n |= n >> 8;
  n |= n >> 16;
#if SIZE_MAX > 0xFFFFFFFF
  n |= n >> 32;
#endif
  return n + 1;
#endif
}

#endif
