/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETUTIL_BYTEORDER_H
#define SOCKETUTIL_BYTEORDER_H


#include <stdint.h>
#include <string.h>


#if defined(__GNUC__) || defined(__clang__)
#define SOCKET_BSWAP16(x) __builtin_bswap16 (x)
#define SOCKET_BSWAP32(x) __builtin_bswap32 (x)
#define SOCKET_BSWAP64(x) __builtin_bswap64 (x)
#define SOCKET_HAS_BSWAP_INTRINSICS 1
#elif defined(_MSC_VER)
#include <stdlib.h>
#define SOCKET_BSWAP16(x) _byteswap_ushort (x)
#define SOCKET_BSWAP32(x) _byteswap_ulong (x)
#define SOCKET_BSWAP64(x) _byteswap_uint64 (x)
#define SOCKET_HAS_BSWAP_INTRINSICS 1
#else
#define SOCKET_HAS_BSWAP_INTRINSICS 0
#endif


#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define SOCKET_IS_BIG_ENDIAN 1
#elif defined(__BIG_ENDIAN__) || defined(__ARMEB__) || defined(__THUMBEB__) \
    || defined(__AARCH64EB__) || defined(_MIPSEB) || defined(__MIPSEB)      \
    || defined(__MIPSEB__)
#define SOCKET_IS_BIG_ENDIAN 1
#else
#define SOCKET_IS_BIG_ENDIAN 0
#endif


#if SOCKET_IS_BIG_ENDIAN
#define SOCKET_HTOBE16(x) (x)
#define SOCKET_HTOBE32(x) (x)
#define SOCKET_HTOBE64(x) (x)
#define SOCKET_BE16TOH(x) (x)
#define SOCKET_BE32TOH(x) (x)
#define SOCKET_BE64TOH(x) (x)
#elif SOCKET_HAS_BSWAP_INTRINSICS
#define SOCKET_HTOBE16(x) SOCKET_BSWAP16 (x)
#define SOCKET_HTOBE32(x) SOCKET_BSWAP32 (x)
#define SOCKET_HTOBE64(x) SOCKET_BSWAP64 (x)
#define SOCKET_BE16TOH(x) SOCKET_BSWAP16 (x)
#define SOCKET_BE32TOH(x) SOCKET_BSWAP32 (x)
#define SOCKET_BE64TOH(x) SOCKET_BSWAP64 (x)
#else

#define SOCKET_HTOBE16(x) \
  ((uint16_t)(((uint16_t)(x) >> 8) | ((uint16_t)(x) << 8)))
#define SOCKET_HTOBE32(x)                                                  \
  ((uint32_t)(((uint32_t)(x) >> 24) | (((uint32_t)(x) >> 8) & 0x0000FF00U) \
              | (((uint32_t)(x) << 8) & 0x00FF0000U) | ((uint32_t)(x) << 24)))
#define SOCKET_HTOBE64(x)                                                 \
  ((uint64_t)(((uint64_t)(x) >> 56) | (((uint64_t)(x) >> 40) & 0xFF00ULL) \
              | (((uint64_t)(x) >> 24) & 0xFF0000ULL)                     \
              | (((uint64_t)(x) >> 8) & 0xFF000000ULL)                    \
              | (((uint64_t)(x) << 8) & 0xFF00000000ULL)                  \
              | (((uint64_t)(x) << 24) & 0xFF0000000000ULL)               \
              | (((uint64_t)(x) << 40) & 0xFF000000000000ULL)             \
              | ((uint64_t)(x) << 56)))
#define SOCKET_BE16TOH(x) SOCKET_HTOBE16 (x)
#define SOCKET_BE32TOH(x) SOCKET_HTOBE32 (x)
#define SOCKET_BE64TOH(x) SOCKET_HTOBE64 (x)
#endif


static inline uint16_t
socket_util_unpack_be16 (const unsigned char *p)
{
  uint16_t v;
  memcpy (&v, p, sizeof (v));
  return SOCKET_BE16TOH (v);
}


static inline void
socket_util_pack_be16 (unsigned char *p, uint16_t v)
{
  v = SOCKET_HTOBE16 (v);
  memcpy (p, &v, sizeof (v));
}


static inline uint32_t
socket_util_unpack_be24 (const unsigned char *p)
{
  return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
}


static inline void
socket_util_pack_be24 (unsigned char *p, uint32_t v)
{
  p[0] = (unsigned char)((v >> 16) & 0xFF);
  p[1] = (unsigned char)((v >> 8) & 0xFF);
  p[2] = (unsigned char)(v & 0xFF);
}


static inline uint32_t
socket_util_unpack_be32 (const unsigned char *p)
{
  uint32_t v;
  memcpy (&v, p, sizeof (v));
  return SOCKET_BE32TOH (v);
}


static inline void
socket_util_pack_be32 (unsigned char *p, uint32_t v)
{
  v = SOCKET_HTOBE32 (v);
  memcpy (p, &v, sizeof (v));
}


static inline uint64_t
socket_util_unpack_be64 (const unsigned char *p)
{
  uint64_t v;
  memcpy (&v, p, sizeof (v));
  return SOCKET_BE64TOH (v);
}


static inline void
socket_util_pack_be64 (unsigned char *p, uint64_t v)
{
  v = SOCKET_HTOBE64 (v);
  memcpy (p, &v, sizeof (v));
}

#endif
