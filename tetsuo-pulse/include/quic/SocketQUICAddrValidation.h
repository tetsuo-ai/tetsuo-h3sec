/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICADDRVALIDATION_INCLUDED
#define SOCKETQUICADDRVALIDATION_INCLUDED

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include "core/Arena.h"
#include "core/Except.h"
#include "quic/SocketQUICConnection.h"


#define QUIC_ADDR_VALIDATION_MAX_TOKEN_SIZE 256


#define QUIC_TOKEN_TIMESTAMP_SIZE 8
#define QUIC_TOKEN_ADDR_HASH_SIZE 16
#define QUIC_TOKEN_HMAC_SIZE 32


#define QUIC_TOKEN_HMAC_OFFSET \
  (QUIC_TOKEN_TIMESTAMP_SIZE + QUIC_TOKEN_ADDR_HASH_SIZE)


#define QUIC_ADDR_VALIDATION_TOKEN_SIZE \
  (QUIC_TOKEN_TIMESTAMP_SIZE + QUIC_TOKEN_ADDR_HASH_SIZE + QUIC_TOKEN_HMAC_SIZE)


#define QUIC_ADDR_VALIDATION_TOKEN_LIFETIME 86400


#define QUIC_ADDR_VALIDATION_AMPLIFICATION_LIMIT 3


#define QUIC_PATH_CHALLENGE_SIZE 8


#define QUIC_TOKEN_HMAC_INPUT_SIZE 24


extern const Except_T SocketQUICAddrValidation_Failed;


typedef enum
{
  QUIC_ADDR_VALIDATION_OK = 0,
  QUIC_ADDR_VALIDATION_ERROR_NULL,
  QUIC_ADDR_VALIDATION_ERROR_INVALID,
  QUIC_ADDR_VALIDATION_ERROR_EXPIRED,
  QUIC_ADDR_VALIDATION_ERROR_BUFFER_SIZE,
  QUIC_ADDR_VALIDATION_ERROR_CRYPTO,
  QUIC_ADDR_VALIDATION_ERROR_AMPLIFICATION
} SocketQUICAddrValidation_Result;


typedef struct SocketQUICAddrValidation_State
{
  uint64_t bytes_received;
  uint64_t bytes_sent;
  int address_validated;
  uint64_t validation_time;
} SocketQUICAddrValidation_State_T;


typedef struct SocketQUICPathChallenge
{
  uint8_t data[QUIC_PATH_CHALLENGE_SIZE];
  uint64_t sent_time;
  int pending;
  uint8_t peer_addr[16];
  uint16_t peer_port;
  int is_ipv6;
} SocketQUICPathChallenge_T;


extern int SocketQUICAddrValidation_check_amplification_limit (
    const SocketQUICAddrValidation_State_T *state, size_t bytes_to_send);


extern void SocketQUICAddrValidation_update_counters (
    SocketQUICAddrValidation_State_T *state,
    size_t bytes_sent,
    size_t bytes_received);


extern void SocketQUICAddrValidation_mark_validated (
    SocketQUICAddrValidation_State_T *state, uint64_t timestamp);


extern SocketQUICAddrValidation_Result
SocketQUICAddrValidation_generate_token (const struct sockaddr *addr,
                                         const uint8_t *secret,
                                         uint8_t *token,
                                         size_t *token_len);


extern SocketQUICAddrValidation_Result
SocketQUICAddrValidation_validate_token (const uint8_t *token,
                                         size_t token_len,
                                         const struct sockaddr *addr,
                                         const uint8_t *secret);


extern void SocketQUICPathChallenge_init (SocketQUICPathChallenge_T *challenge);


extern SocketQUICAddrValidation_Result
SocketQUICPathChallenge_generate (SocketQUICPathChallenge_T *challenge,
                                  const struct sockaddr *path,
                                  uint64_t timestamp);


extern int SocketQUICPathChallenge_verify_response (
    const SocketQUICPathChallenge_T *challenge,
    const uint8_t *response_data,
    size_t response_len);


extern void
SocketQUICPathChallenge_complete (SocketQUICPathChallenge_T *challenge);


extern int
SocketQUICPathChallenge_is_pending (const SocketQUICPathChallenge_T *challenge);


extern const char *
SocketQUICAddrValidation_result_string (SocketQUICAddrValidation_Result result);

#endif
