/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICCONGESTION_INCLUDED
#define SOCKETQUICCONGESTION_INCLUDED

#include "core/Arena.h"
#include "quic/SocketQUICLoss.h"

#include <stddef.h>
#include <stdint.h>


typedef enum
{
  QUIC_CC_SLOW_START,
  QUIC_CC_RECOVERY,
  QUIC_CC_CONGESTION_AVOID
} SocketQUICCongestion_Phase;


typedef struct SocketQUICCongestion *SocketQUICCongestion_T;


extern SocketQUICCongestion_T
SocketQUICCongestion_new (Arena_T arena, size_t max_datagram_size);


extern void SocketQUICCongestion_reset (SocketQUICCongestion_T cc);


extern int SocketQUICCongestion_can_send (const SocketQUICCongestion_T cc,
                                          size_t bytes_in_flight,
                                          size_t packet_size);


extern void
SocketQUICCongestion_on_packets_acked (SocketQUICCongestion_T cc,
                                       size_t acked_bytes,
                                       uint64_t latest_sent_time_us);


extern void SocketQUICCongestion_on_packets_lost (SocketQUICCongestion_T cc,
                                                  size_t lost_bytes,
                                                  uint64_t latest_sent_time_us);


extern void SocketQUICCongestion_on_ecn_ce (SocketQUICCongestion_T cc,
                                            uint64_t sent_time_us);


extern void
SocketQUICCongestion_on_persistent_congestion (SocketQUICCongestion_T cc);


extern size_t SocketQUICCongestion_cwnd (const SocketQUICCongestion_T cc);


extern size_t SocketQUICCongestion_ssthresh (const SocketQUICCongestion_T cc);


extern SocketQUICCongestion_Phase
SocketQUICCongestion_phase (const SocketQUICCongestion_T cc);


extern uint64_t
SocketQUICCongestion_persistent_duration (const SocketQUICLossRTT_T *rtt,
                                          uint64_t max_ack_delay_us);


typedef struct
{
  size_t acked_bytes;
  uint64_t latest_acked_sent_time;
  size_t lost_bytes;
  uint64_t latest_lost_sent_time;
} SocketQUICCongestion_AckCtx;


extern void
SocketQUICCongestion_process_ack (SocketQUICCongestion_T cc,
                                  const SocketQUICCongestion_AckCtx *actx,
                                  const SocketQUICLossRTT_T *rtt,
                                  SocketQUICLossState_T loss,
                                  uint64_t ecn_ce_count,
                                  int is_ecn,
                                  size_t lost_count,
                                  uint64_t *prev_ecn_ce_count);


extern const char *
SocketQUICCongestion_phase_name (SocketQUICCongestion_Phase phase);


#endif
