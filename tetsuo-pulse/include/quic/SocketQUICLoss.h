/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICLOSS_INCLUDED
#define SOCKETQUICLOSS_INCLUDED

#include "core/Arena.h"
#include "quic/SocketQUICFrame.h"

#include <stddef.h>
#include <stdint.h>


#define QUIC_LOSS_INITIAL_RTT_US 333000


#define QUIC_LOSS_GRANULARITY_US 1000


#define QUIC_LOSS_PACKET_THRESHOLD 3


#define QUIC_LOSS_TIME_THRESHOLD_NUM 9
#define QUIC_LOSS_TIME_THRESHOLD_DEN 8


#define QUIC_LOSS_MAX_SENT_PACKETS 1024


#define QUIC_LOSS_MAX_ACK_RANGES 256


#define QUIC_LOSS_MAX_PTO_COUNT 16


typedef struct SocketQUICLossSentPacket
{
  uint64_t packet_number;
  uint64_t sent_time_us;
  size_t sent_bytes;
  int ack_eliciting;
  int in_flight;
  int is_crypto;

  struct SocketQUICLossSentPacket *next;

} SocketQUICLossSentPacket_T;


typedef struct SocketQUICLossRTT
{
  uint64_t smoothed_rtt;
  uint64_t rtt_var;
  uint64_t min_rtt;
  uint64_t latest_rtt;
  int has_sample;
  uint64_t first_rtt_sample_time;

} SocketQUICLossRTT_T;


typedef struct SocketQUICLossState
{
  Arena_T arena;


  SocketQUICLossSentPacket_T **sent_packets;
  size_t sent_packets_size;
  size_t sent_count;
  SocketQUICLossSentPacket_T *free_list;


  uint64_t largest_acked;
  uint64_t largest_sent;
  uint64_t time_of_last_ack_eliciting;


  uint64_t loss_time;


  size_t bytes_in_flight;


  uint64_t max_ack_delay_us;
  int is_handshake_space;

} *SocketQUICLossState_T;


typedef void (*SocketQUICLoss_AckedCallback) (
    const SocketQUICLossSentPacket_T *packet, void *context);


typedef void (*SocketQUICLoss_LostCallback) (
    const SocketQUICLossSentPacket_T *packet, void *context);


typedef enum
{
  QUIC_LOSS_OK = 0,
  QUIC_LOSS_ERROR_NULL,
  QUIC_LOSS_ERROR_DUPLICATE,
  QUIC_LOSS_ERROR_NOT_FOUND,
  QUIC_LOSS_ERROR_FULL,
  QUIC_LOSS_ERROR_INVALID
} SocketQUICLoss_Result;


extern SocketQUICLossState_T
SocketQUICLoss_new (Arena_T arena, int is_handshake, uint64_t max_ack_delay);


extern void SocketQUICLoss_reset (SocketQUICLossState_T state);


extern SocketQUICLoss_Result
SocketQUICLoss_on_packet_sent (SocketQUICLossState_T state,
                               uint64_t packet_number,
                               uint64_t sent_time_us,
                               size_t sent_bytes,
                               int ack_eliciting,
                               int in_flight,
                               int is_crypto);


extern SocketQUICLoss_Result
SocketQUICLoss_on_ack_received (SocketQUICLossState_T state,
                                SocketQUICLossRTT_T *rtt,
                                const SocketQUICFrameAck_T *ack,
                                uint64_t recv_time_us,
                                SocketQUICLoss_AckedCallback acked_callback,
                                SocketQUICLoss_LostCallback lost_callback,
                                void *context,
                                size_t *acked_count,
                                size_t *lost_count);


extern void SocketQUICLoss_update_rtt (SocketQUICLossRTT_T *rtt,
                                       uint64_t latest_rtt_us,
                                       uint64_t ack_delay_us,
                                       int is_handshake);


extern uint64_t SocketQUICLoss_get_pto (const SocketQUICLossRTT_T *rtt,
                                        uint64_t max_ack_delay,
                                        int pto_count);


extern uint64_t SocketQUICLoss_get_loss_time (const SocketQUICLossState_T state,
                                              const SocketQUICLossRTT_T *rtt,
                                              int pto_count,
                                              uint64_t current_time);


extern SocketQUICLoss_Result
SocketQUICLoss_on_loss_timeout (SocketQUICLossState_T state,
                                SocketQUICLossRTT_T *rtt,
                                uint64_t current_time,
                                SocketQUICLoss_LostCallback lost_callback,
                                void *context,
                                size_t *lost_count);


extern size_t
SocketQUICLoss_bytes_in_flight (const SocketQUICLossState_T state);


extern int SocketQUICLoss_has_in_flight (const SocketQUICLossState_T state);


extern void SocketQUICLoss_init_rtt (SocketQUICLossRTT_T *rtt);


extern const char *SocketQUICLoss_result_string (SocketQUICLoss_Result result);


#endif
