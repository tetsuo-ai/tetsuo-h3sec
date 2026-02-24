/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICWIRE_INCLUDED
#define SOCKETQUICWIRE_INCLUDED

#include <stddef.h>
#include <stdint.h>


#define QUIC_PN_MAX ((uint64_t)4611686018427387903ULL)


#define QUIC_PN_MIN_SIZE 1


#define QUIC_PN_MAX_SIZE 4


#define QUIC_PN_NONE UINT64_MAX


typedef enum
{
  QUIC_PN_OK = 0,
  QUIC_PN_ERROR_NULL,
  QUIC_PN_ERROR_BUFFER,
  QUIC_PN_ERROR_OVERFLOW,
  QUIC_PN_ERROR_BITS
} SocketQUICWire_Result;


extern unsigned
SocketQUICWire_pn_length (uint64_t full_pn, uint64_t largest_acked);


extern size_t SocketQUICWire_pn_encode (uint64_t full_pn,
                                        uint64_t largest_acked,
                                        uint8_t *output,
                                        size_t output_size);


extern SocketQUICWire_Result SocketQUICWire_pn_decode (uint64_t largest_pn,
                                                       uint64_t truncated_pn,
                                                       unsigned pn_nbits,
                                                       uint64_t *full_pn);


extern SocketQUICWire_Result SocketQUICWire_pn_read (const uint8_t *data,
                                                     size_t len,
                                                     unsigned pn_len,
                                                     uint64_t *value);


extern size_t SocketQUICWire_pn_write (uint64_t value,
                                       unsigned pn_len,
                                       uint8_t *output,
                                       size_t output_size);


static inline int
SocketQUICWire_pn_is_valid (uint64_t pn)
{
  return (pn <= QUIC_PN_MAX);
}


extern const char *SocketQUICWire_result_string (SocketQUICWire_Result result);


#endif
