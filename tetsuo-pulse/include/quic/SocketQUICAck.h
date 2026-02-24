/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICACK_INCLUDED
#define SOCKETQUICACK_INCLUDED

#include "core/Arena.h"
#include "quic/SocketQUICFrame.h"

#include <stddef.h>
#include <stdint.h>


typedef enum
{
  QUIC_ECN_NOT_ECT = 0,
  QUIC_ECN_ECT0 = 1,
  QUIC_ECN_ECT1 = 2,
  QUIC_ECN_CE = 3
} SocketQUICECN_Type;


#define QUIC_ACK_MAX_RANGES 256


#define QUIC_ACK_DEFAULT_MAX_DELAY_US 25000


#define QUIC_ACK_PACKET_THRESHOLD 2


#define QUIC_ACK_INITIAL_RANGE_CAPACITY 16


#define QUIC_ACK_DELAY_EXPONENT_DEFAULT 3


typedef struct SocketQUICAckRange
{
  uint64_t start;
  uint64_t end;

} SocketQUICAckRange_T;


typedef struct SocketQUICAckECN
{
  uint64_t ect0_count;
  uint64_t ect1_count;
  uint64_t ce_count;

} SocketQUICAckECN_T;


typedef struct SocketQUICAckState
{
  Arena_T arena;


  SocketQUICAckRange_T *ranges;
  size_t range_count;
  size_t range_capacity;

  uint64_t largest_received;
  uint64_t largest_recv_time;


  int ack_pending;
  int ack_eliciting_count;
  uint64_t last_ack_sent_time;


  uint64_t max_ack_delay_us;
  int is_handshake_space;


  SocketQUICAckECN_T ecn_counts;
  int ecn_validated;

} *SocketQUICAckState_T;


typedef enum
{
  QUIC_ACK_OK = 0,
  QUIC_ACK_ERROR_NULL,
  QUIC_ACK_ERROR_DUPLICATE,
  QUIC_ACK_ERROR_OLD,
  QUIC_ACK_ERROR_RANGE,
  QUIC_ACK_ERROR_ENCODE,
  QUIC_ACK_ERROR_BUFFER
} SocketQUICAck_Result;


extern SocketQUICAckState_T
SocketQUICAck_new (Arena_T arena, int is_handshake, uint64_t max_ack_delay_us);


extern void SocketQUICAck_reset (SocketQUICAckState_T state);


extern SocketQUICAck_Result
SocketQUICAck_record_packet (SocketQUICAckState_T state,
                             uint64_t packet_number,
                             uint64_t recv_time_us,
                             int ack_eliciting);


extern void SocketQUICAck_record_ecn (SocketQUICAckState_T state, int ecn_type);


extern int SocketQUICAck_should_send (const SocketQUICAckState_T state,
                                      uint64_t current_time);


extern SocketQUICAck_Result SocketQUICAck_encode (SocketQUICAckState_T state,
                                                  uint64_t current_time,
                                                  uint8_t *out,
                                                  size_t out_size,
                                                  size_t *out_len);


extern void
SocketQUICAck_mark_sent (SocketQUICAckState_T state, uint64_t current_time);


extern uint64_t SocketQUICAck_get_largest (const SocketQUICAckState_T state);


extern int SocketQUICAck_contains (const SocketQUICAckState_T state,
                                   uint64_t packet_number);


extern size_t SocketQUICAck_range_count (const SocketQUICAckState_T state);


extern const char *SocketQUICAck_result_string (SocketQUICAck_Result result);


extern void SocketQUICAck_prune (SocketQUICAckState_T state,
                                 uint64_t oldest_to_keep,
                                 size_t *removed_count);


#endif
