/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <stddef.h>
#include <stdint.h>
#include <pthread.h>

#include "deflate/SocketDeflate.h"


static uint32_t crc32_table[256];
static pthread_once_t crc32_init_once = PTHREAD_ONCE_INIT;


static void
crc32_init_table (void)
{
  uint32_t poly = 0xEDB88320U;

  for (int i = 0; i < 256; i++)
    {
      uint32_t crc = (uint32_t)i;
      for (int j = 0; j < 8; j++)
        {
          if (crc & 1)
            crc = (crc >> 1) ^ poly;
          else
            crc >>= 1;
        }
      crc32_table[i] = crc;
    }
}


uint32_t
SocketDeflate_crc32 (uint32_t crc, const uint8_t *data, size_t len)
{
  if (data == NULL || len == 0)
    return crc;


  pthread_once (&crc32_init_once, crc32_init_table);


  crc = ~crc;


  for (size_t i = 0; i < len; i++)
    {
      uint8_t index = (crc ^ data[i]) & 0xFF;
      crc = crc32_table[index] ^ (crc >> 8);
    }


  return ~crc;
}


static uint32_t
gf2_matrix_times (const uint32_t *mat, uint32_t vec)
{
  uint32_t sum = 0;

  while (vec)
    {
      if (vec & 1)
        sum ^= *mat;
      vec >>= 1;
      mat++;
    }

  return sum;
}


static void
gf2_matrix_square (uint32_t *square, const uint32_t *mat)
{
  for (int n = 0; n < 32; n++)
    square[n] = gf2_matrix_times (mat, mat[n]);
}


static void
gf2_init_odd_matrix (uint32_t *odd)
{
  odd[0] = 0xEDB88320U;
  uint32_t row = 1;
  for (int n = 1; n < 32; n++)
    {
      odd[n] = row;
      row <<= 1;
    }
}


static uint32_t
gf2_apply_zeros (uint32_t crc, uint32_t *odd, uint32_t *even, size_t len)
{
  while (len != 0)
    {
      gf2_matrix_square (even, odd);
      if (len & 1)
        crc = gf2_matrix_times (even, crc);
      len >>= 1;

      if (len == 0)
        break;

      gf2_matrix_square (odd, even);
      if (len & 1)
        crc = gf2_matrix_times (odd, crc);
      len >>= 1;
    }

  return crc;
}


uint32_t
SocketDeflate_crc32_combine (uint32_t crc1, uint32_t crc2, size_t len2)
{
  uint32_t even[32];
  uint32_t odd[32];

  if (len2 == 0)
    return crc1;

  pthread_once (&crc32_init_once, crc32_init_table);

  gf2_init_odd_matrix (odd);
  gf2_matrix_square (even, odd);
  gf2_matrix_square (odd, even);

  crc1 = gf2_apply_zeros (crc1, odd, even, len2);

  return crc1 ^ crc2;
}
