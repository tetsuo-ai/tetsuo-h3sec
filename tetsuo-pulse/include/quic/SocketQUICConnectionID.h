/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICCONNECTIONID_INCLUDED
#define SOCKETQUICCONNECTIONID_INCLUDED

#include <stddef.h>
#include <stdint.h>


#define QUIC_CONNID_MAX_LEN 20


#define QUIC_CONNID_MIN_LEN 1


#define QUIC_STATELESS_RESET_TOKEN_LEN 16


#define QUIC_CONNID_INITIAL_SEQUENCE 0


#define QUIC_CONNID_PREFERRED_ADDRESS_SEQUENCE 1


#define QUIC_CONNID_DEFAULT_LIMIT 2


typedef struct SocketQUICConnectionID
{
  uint8_t data[QUIC_CONNID_MAX_LEN];
  uint8_t len;

  uint64_t sequence;

  uint8_t stateless_reset_token[QUIC_STATELESS_RESET_TOKEN_LEN];


  int has_reset_token;

} SocketQUICConnectionID_T;


typedef enum
{
  QUIC_CONNID_OK = 0,
  QUIC_CONNID_ERROR_NULL,
  QUIC_CONNID_ERROR_LENGTH,
  QUIC_CONNID_ERROR_BUFFER,
  QUIC_CONNID_ERROR_INCOMPLETE,
  QUIC_CONNID_ERROR_RANDOM
} SocketQUICConnectionID_Result;


extern void SocketQUICConnectionID_init (SocketQUICConnectionID_T *cid);


extern SocketQUICConnectionID_Result
SocketQUICConnectionID_set (SocketQUICConnectionID_T *cid,
                            const uint8_t *data,
                            size_t len);


extern SocketQUICConnectionID_Result
SocketQUICConnectionID_generate (SocketQUICConnectionID_T *cid, size_t len);


extern SocketQUICConnectionID_Result
SocketQUICConnectionID_generate_reset_token (SocketQUICConnectionID_T *cid);


extern int SocketQUICConnectionID_equal (const SocketQUICConnectionID_T *a,
                                         const SocketQUICConnectionID_T *b);


extern int
SocketQUICConnectionID_equal_raw (const SocketQUICConnectionID_T *cid,
                                  const uint8_t *data,
                                  size_t len);


extern SocketQUICConnectionID_Result
SocketQUICConnectionID_copy (SocketQUICConnectionID_T *dst,
                             const SocketQUICConnectionID_T *src);


extern size_t
SocketQUICConnectionID_encode_length (const SocketQUICConnectionID_T *cid,
                                      uint8_t *output,
                                      size_t output_size);


extern size_t
SocketQUICConnectionID_encode (const SocketQUICConnectionID_T *cid,
                               uint8_t *output,
                               size_t output_size);


extern size_t
SocketQUICConnectionID_encode_with_length (const SocketQUICConnectionID_T *cid,
                                           uint8_t *output,
                                           size_t output_size);


extern SocketQUICConnectionID_Result
SocketQUICConnectionID_decode (const uint8_t *data,
                               size_t len,
                               SocketQUICConnectionID_T *cid,
                               size_t *consumed);


extern SocketQUICConnectionID_Result
SocketQUICConnectionID_decode_fixed (const uint8_t *data,
                                     size_t len,
                                     SocketQUICConnectionID_T *cid,
                                     size_t cid_len);


extern uint32_t
SocketQUICConnectionID_hash (const SocketQUICConnectionID_T *cid);


static inline int
SocketQUICConnectionID_is_empty (const SocketQUICConnectionID_T *cid)
{
  return (cid == NULL || cid->len == 0);
}


static inline int
SocketQUICConnectionID_is_valid_length (size_t len)
{
  return (len <= QUIC_CONNID_MAX_LEN);
}


extern const char *
SocketQUICConnectionID_result_string (SocketQUICConnectionID_Result result);


extern int SocketQUICConnectionID_to_hex (const SocketQUICConnectionID_T *cid,
                                          char *buf,
                                          size_t size);


#endif
