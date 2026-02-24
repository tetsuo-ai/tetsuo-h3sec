/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETUTIL_ARITHMETIC_H
#define SOCKETUTIL_ARITHMETIC_H


#include <stddef.h>
#include <stdint.h>


static inline int
socket_util_safe_add_u64 (uint64_t a, uint64_t b, uint64_t *result)
{
  if (a > UINT64_MAX - b)
    return 0;
  *result = a + b;
  return 1;
}


static inline int
socket_util_safe_mul_size (size_t a, size_t b, size_t *result)
{
  if (a > 0 && b > SIZE_MAX / a)
    return 0;
  *result = a * b;
  return 1;
}


static inline int
socket_util_safe_mul_u64 (uint64_t a, uint64_t b, uint64_t *result)
{
  if (a > 0 && b > UINT64_MAX / a)
    return 0;
  *result = a * b;
  return 1;
}

#endif
