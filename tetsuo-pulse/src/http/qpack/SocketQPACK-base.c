/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "http/qpack/SocketQPACK.h"

#include <stdint.h>

SocketQPACK_Result
SocketQPACK_calculate_base (int sign,
                            uint64_t req_insert_count,
                            uint64_t delta_base,
                            uint64_t *base_out)
{
  if (base_out == NULL)
    return QPACK_ERR_NULL_PARAM;

  *base_out = 0;

  if (sign == 0)
    {
      if (delta_base > UINT64_MAX - req_insert_count)
        return QPACK_ERR_BASE_OVERFLOW;

      *base_out = req_insert_count + delta_base;
    }
  else
    {
      if (req_insert_count <= delta_base)
        return QPACK_ERR_INVALID_BASE;

      *base_out = req_insert_count - delta_base - 1;
    }

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_validate_base (int sign,
                           uint64_t req_insert_count,
                           uint64_t delta_base)
{
  if (sign == 0)
    {
      if (delta_base > UINT64_MAX - req_insert_count)
        return QPACK_ERR_INVALID_BASE;
    }
  else
    {
      if (req_insert_count <= delta_base)
        return QPACK_ERR_INVALID_BASE;
    }

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_encode_base (uint64_t req_insert_count,
                         uint64_t base,
                         int *sign_out,
                         uint64_t *delta_out)
{
  if (sign_out == NULL || delta_out == NULL)
    return QPACK_ERR_NULL_PARAM;

  if (base >= req_insert_count)
    {
      *sign_out = 0;
      *delta_out = base - req_insert_count;
    }
  else
    {
      *sign_out = 1;
      *delta_out = req_insert_count - base - 1;
    }

  return QPACK_OK;
}
