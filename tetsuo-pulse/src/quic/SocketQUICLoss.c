/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICLoss.h"
#include "quic/SocketQUICConstants.h"
#include "core/SocketUtil.h"

#include <inttypes.h>
#include <string.h>

#undef SOCKET_LOG_COMPONENT
#define SOCKET_LOG_COMPONENT "QUIC-LOSS"

static const char *result_strings[] = {
  [QUIC_LOSS_OK] = "OK",
  [QUIC_LOSS_ERROR_NULL] = "NULL pointer argument",
  [QUIC_LOSS_ERROR_DUPLICATE] = "Duplicate packet number",
  [QUIC_LOSS_ERROR_NOT_FOUND] = "Packet number not found",
  [QUIC_LOSS_ERROR_FULL] = "Too many sent packets tracked",
  [QUIC_LOSS_ERROR_INVALID] = "Invalid packet number or state",
};

DEFINE_RESULT_STRING_FUNC (SocketQUICLoss, QUIC_LOSS_ERROR_INVALID)

static unsigned
hash_pn (uint64_t pn)
{
  return (unsigned)(pn % QUIC_SENT_PACKET_HASH_SIZE);
}

static SocketQUICLossSentPacket_T *
find_sent_packet (SocketQUICLossState_T state, uint64_t pn)
{
  unsigned idx;
  SocketQUICLossSentPacket_T *p;

  if (state->sent_packets == NULL)
    return NULL;

  idx = hash_pn (pn);
  p = state->sent_packets[idx];

  while (p)
    {
      if (p->packet_number == pn)
        return p;
      p = p->next;
    }

  return NULL;
}

static void
insert_sent_packet (SocketQUICLossState_T state,
                    SocketQUICLossSentPacket_T *packet)
{
  unsigned idx = hash_pn (packet->packet_number);

  packet->next = state->sent_packets[idx];
  state->sent_packets[idx] = packet;
  state->sent_count++;
}

static void
remove_sent_packet (SocketQUICLossState_T state, uint64_t pn)
{
  unsigned idx;
  SocketQUICLossSentPacket_T **prev;
  SocketQUICLossSentPacket_T *p;

  if (state->sent_packets == NULL)
    return;

  idx = hash_pn (pn);
  prev = &state->sent_packets[idx];

  while (*prev)
    {
      p = *prev;
      if (p->packet_number == pn)
        {
          *prev = p->next;
          state->sent_count--;


          p->next = state->free_list;
          state->free_list = p;
          return;
        }
      prev = &p->next;
    }
}

static SocketQUICLossSentPacket_T *
alloc_sent_packet (SocketQUICLossState_T state)
{
  SocketQUICLossSentPacket_T *p;


  if (state->free_list)
    {
      p = state->free_list;
      state->free_list = p->next;
      memset (p, 0, sizeof (*p));
      return p;
    }


  p = CALLOC (state->arena, 1, sizeof (*p));
  return p;
}

SocketQUICLossState_T
SocketQUICLoss_new (Arena_T arena, int is_handshake, uint64_t max_ack_delay)
{
  SocketQUICLossState_T state;

  if (arena == NULL)
    return NULL;

  state = CALLOC (arena, 1, sizeof (*state));
  if (state == NULL)
    return NULL;

  state->arena = arena;
  state->is_handshake_space = is_handshake;
  state->max_ack_delay_us = max_ack_delay;


  state->sent_packets_size = QUIC_SENT_PACKET_HASH_SIZE;
  state->sent_packets
      = CALLOC (arena, state->sent_packets_size, sizeof (*state->sent_packets));
  if (state->sent_packets == NULL)
    return NULL;

  state->sent_count = 0;
  state->free_list = NULL;
  state->largest_acked = 0;
  state->largest_sent = 0;
  state->time_of_last_ack_eliciting = 0;
  state->loss_time = 0;
  state->bytes_in_flight = 0;

  return state;
}

void
SocketQUICLoss_reset (SocketQUICLossState_T state)
{
  if (state == NULL)
    return;


  for (size_t i = 0; i < state->sent_packets_size; i++)
    {
      SocketQUICLossSentPacket_T *p = state->sent_packets[i];
      while (p)
        {
          SocketQUICLossSentPacket_T *next = p->next;
          p->next = state->free_list;
          state->free_list = p;
          p = next;
        }
      state->sent_packets[i] = NULL;
    }

  state->sent_count = 0;
  state->largest_acked = 0;
  state->largest_sent = 0;
  state->time_of_last_ack_eliciting = 0;
  state->loss_time = 0;
  state->bytes_in_flight = 0;
}

void
SocketQUICLoss_init_rtt (SocketQUICLossRTT_T *rtt)
{
  if (rtt == NULL)
    return;

  rtt->smoothed_rtt = QUIC_LOSS_INITIAL_RTT_US;
  rtt->rtt_var = QUIC_LOSS_INITIAL_RTT_US / 2;
  rtt->min_rtt = 0;
  rtt->latest_rtt = 0;
  rtt->has_sample = 0;
  rtt->first_rtt_sample_time = 0;
}

void
SocketQUICLoss_update_rtt (SocketQUICLossRTT_T *rtt,
                           uint64_t latest_rtt_us,
                           uint64_t ack_delay_us,
                           int is_handshake)
{
  uint64_t adjusted_rtt;
  uint64_t rtt_sample;
  int64_t diff;

  if (rtt == NULL)
    return;

  rtt->latest_rtt = latest_rtt_us;


  if (rtt->min_rtt == 0 || latest_rtt_us < rtt->min_rtt)
    rtt->min_rtt = latest_rtt_us;


  if (!rtt->has_sample)
    {
      rtt->smoothed_rtt = latest_rtt_us;
      rtt->rtt_var = latest_rtt_us / 2;
      rtt->has_sample = 1;
      return;
    }


  adjusted_rtt = latest_rtt_us;
  if (!is_handshake && ack_delay_us > 0)
    {
      if (adjusted_rtt > rtt->min_rtt + ack_delay_us)
        adjusted_rtt -= ack_delay_us;
      else if (adjusted_rtt > rtt->min_rtt)
        adjusted_rtt = rtt->min_rtt;
    }

  rtt_sample = adjusted_rtt;


  diff = llabs ((int64_t)rtt->smoothed_rtt - (int64_t)rtt_sample);

  rtt->rtt_var = (QUIC_RTT_VAR_WEIGHT * rtt->rtt_var + (uint64_t)diff)
                 / QUIC_RTT_VAR_DENOM;
  rtt->smoothed_rtt = (QUIC_RTT_SMOOTH_WEIGHT * rtt->smoothed_rtt + rtt_sample)
                      / QUIC_RTT_SMOOTH_DENOM;
}

uint64_t
SocketQUICLoss_get_pto (const SocketQUICLossRTT_T *rtt,
                        uint64_t max_ack_delay,
                        int pto_count)
{
  uint64_t pto;
  uint64_t timeout;

  if (rtt == NULL)
    return QUIC_LOSS_INITIAL_RTT_US * 3;


  timeout = rtt->rtt_var * 4;
  if (timeout < QUIC_LOSS_GRANULARITY_US)
    timeout = QUIC_LOSS_GRANULARITY_US;

  pto = rtt->smoothed_rtt + timeout + max_ack_delay;


  if (pto_count > 0)
    {
      if (pto_count > QUIC_LOSS_MAX_PTO_COUNT)
        pto_count = QUIC_LOSS_MAX_PTO_COUNT;
      pto <<= pto_count;
    }

  return pto;
}

SocketQUICLoss_Result
SocketQUICLoss_on_packet_sent (SocketQUICLossState_T state,
                               uint64_t packet_number,
                               uint64_t sent_time_us,
                               size_t sent_bytes,
                               int ack_eliciting,
                               int in_flight,
                               int is_crypto)
{
  SocketQUICLossSentPacket_T *packet;

  if (state == NULL)
    return QUIC_LOSS_ERROR_NULL;


  if (find_sent_packet (state, packet_number) != NULL)
    return QUIC_LOSS_ERROR_DUPLICATE;


  if (state->sent_count >= QUIC_LOSS_MAX_SENT_PACKETS)
    {
      SOCKET_LOG_WARN_MSG ("Sent packet limit reached");
      return QUIC_LOSS_ERROR_FULL;
    }


  packet = alloc_sent_packet (state);
  if (packet == NULL)
    return QUIC_LOSS_ERROR_NULL;

  packet->packet_number = packet_number;
  packet->sent_time_us = sent_time_us;
  packet->sent_bytes = sent_bytes;
  packet->ack_eliciting = ack_eliciting;
  packet->in_flight = in_flight;
  packet->is_crypto = is_crypto;

  insert_sent_packet (state, packet);


  if (packet_number > state->largest_sent)
    state->largest_sent = packet_number;

  if (ack_eliciting)
    state->time_of_last_ack_eliciting = sent_time_us;

  if (in_flight)
    state->bytes_in_flight += sent_bytes;

  return QUIC_LOSS_OK;
}

static uint64_t
get_loss_time_threshold (const SocketQUICLossRTT_T *rtt)
{
  uint64_t max_rtt;
  uint64_t threshold;

  if (rtt == NULL || !rtt->has_sample)
    return QUIC_LOSS_INITIAL_RTT_US;


  max_rtt = rtt->smoothed_rtt;
  if (rtt->latest_rtt > max_rtt)
    max_rtt = rtt->latest_rtt;


  threshold
      = (max_rtt * QUIC_LOSS_TIME_THRESHOLD_NUM) / QUIC_LOSS_TIME_THRESHOLD_DEN;


  if (threshold < QUIC_LOSS_GRANULARITY_US)
    threshold = QUIC_LOSS_GRANULARITY_US;

  return threshold;
}


static void
handle_lost_packet (SocketQUICLossState_T state,
                    SocketQUICLossSentPacket_T *packet,
                    SocketQUICLoss_LostCallback lost_callback,
                    void *context)
{
  if (packet->in_flight)
    {
      if (packet->sent_bytes > state->bytes_in_flight)
        {
          SOCKET_LOG_ERROR_MSG (
              "bytes_in_flight underflow: sent_bytes=%zu, in_flight=%zu",
              packet->sent_bytes,
              state->bytes_in_flight);
          state->bytes_in_flight = 0;
        }
      else
        {
          state->bytes_in_flight -= packet->sent_bytes;
        }
    }

  if (lost_callback)
    lost_callback (packet, context);

  remove_sent_packet (state, packet->packet_number);
}

static void
detect_lost_packets (SocketQUICLossState_T state,
                     const SocketQUICLossRTT_T *rtt,
                     uint64_t current_time,
                     SocketQUICLoss_LostCallback lost_callback,
                     void *context,
                     size_t *lost_count)
{
  uint64_t loss_delay;
  uint64_t pn_threshold;
  size_t count = 0;

  if (state->largest_acked == 0)
    {
      if (lost_count)
        *lost_count = 0;
      return;
    }

  loss_delay = get_loss_time_threshold (rtt);


  pn_threshold = state->largest_acked >= QUIC_LOSS_PACKET_THRESHOLD
                     ? state->largest_acked - QUIC_LOSS_PACKET_THRESHOLD
                     : 0;

  state->loss_time = 0;


  for (size_t i = 0; i < state->sent_packets_size; i++)
    {
      SocketQUICLossSentPacket_T *p = state->sent_packets[i];
      SocketQUICLossSentPacket_T *next;

      while (p)
        {
          next = p->next;


          if (p->packet_number >= state->largest_acked)
            {
              p = next;
              continue;
            }


          if (p->packet_number <= pn_threshold)
            {
              handle_lost_packet (state, p, lost_callback, context);
              count++;
              p = next;
              continue;
            }


          if (current_time >= p->sent_time_us + loss_delay)
            {
              handle_lost_packet (state, p, lost_callback, context);
              count++;
            }
          else
            {
              uint64_t packet_loss_time = p->sent_time_us + loss_delay;
              if (state->loss_time == 0 || packet_loss_time < state->loss_time)
                state->loss_time = packet_loss_time;
            }

          p = next;
        }
    }

  if (lost_count)
    *lost_count = count;
}


static void
handle_acked_packet (SocketQUICLossState_T state,
                     SocketQUICLossSentPacket_T *packet,
                     SocketQUICLoss_AckedCallback acked_callback,
                     void *context)
{
  if (acked_callback)
    acked_callback (packet, context);

  if (packet->in_flight)
    {
      if (packet->sent_bytes > state->bytes_in_flight)
        {
          SOCKET_LOG_ERROR_MSG (
              "bytes_in_flight underflow: sent_bytes=%zu, in_flight=%zu",
              packet->sent_bytes,
              state->bytes_in_flight);
          state->bytes_in_flight = 0;
        }
      else
        {
          state->bytes_in_flight -= packet->sent_bytes;
        }
    }

  remove_sent_packet (state, packet->packet_number);
}


static int
ack_frame_contains (const SocketQUICFrameAck_T *ack, uint64_t pn)
{
  if (ack == NULL)
    return 0;

  if (pn > ack->largest_ack)
    return 0;


  uint64_t hi = ack->largest_ack;
  uint64_t lo = (hi >= ack->first_range) ? (hi - ack->first_range) : 0;

  if (pn >= lo && pn <= hi)
    return 1;

  if (ack->range_count == 0 || ack->ranges == NULL)
    return 0;


  uint64_t cursor = lo;
  for (uint64_t i = 0; i < ack->range_count; i++)
    {
      if (cursor < ack->ranges[i].gap + 2)
        break;
      cursor -= (ack->ranges[i].gap + 2);

      uint64_t range_hi = cursor;
      uint64_t range_lo = (cursor >= ack->ranges[i].length)
                              ? cursor - ack->ranges[i].length
                              : 0;

      if (pn >= range_lo && pn <= range_hi)
        return 1;

      cursor = range_lo;
    }

  return 0;
}

SocketQUICLoss_Result
SocketQUICLoss_on_ack_received (SocketQUICLossState_T state,
                                SocketQUICLossRTT_T *rtt,
                                const SocketQUICFrameAck_T *ack,
                                uint64_t recv_time_us,
                                SocketQUICLoss_AckedCallback acked_callback,
                                SocketQUICLoss_LostCallback lost_callback,
                                void *context,
                                size_t *acked_count,
                                size_t *lost_count)
{
  uint64_t largest_acked;
  SocketQUICLossSentPacket_T *largest_pkt;
  size_t total_acked = 0;

  if (state == NULL || rtt == NULL || ack == NULL)
    return QUIC_LOSS_ERROR_NULL;

  largest_acked = ack->largest_ack;


  if (largest_acked > state->largest_sent)
    {
      if (acked_count)
        *acked_count = 0;
      if (lost_count)
        *lost_count = 0;
      return QUIC_LOSS_OK;
    }


  largest_pkt = find_sent_packet (state, largest_acked);
  if (largest_pkt != NULL && recv_time_us >= largest_pkt->sent_time_us)
    {
      uint64_t latest_rtt = recv_time_us - largest_pkt->sent_time_us;

      if (largest_acked > state->largest_acked)
        {
          if (!rtt->has_sample)
            rtt->first_rtt_sample_time = recv_time_us;

          SocketQUICLoss_update_rtt (
              rtt, latest_rtt, ack->ack_delay, state->is_handshake_space);
        }
    }


  if (largest_acked > state->largest_acked)
    state->largest_acked = largest_acked;


  for (size_t i = 0; i < state->sent_packets_size; i++)
    {
      SocketQUICLossSentPacket_T **prev = &state->sent_packets[i];
      while (*prev)
        {
          SocketQUICLossSentPacket_T *p = *prev;
          if (!ack_frame_contains (ack, p->packet_number))
            {
              prev = &p->next;
              continue;
            }


          *prev = p->next;
          state->sent_count--;

          if (acked_callback)
            acked_callback (p, context);

          if (p->in_flight)
            {
              if (p->sent_bytes > state->bytes_in_flight)
                {
                  SOCKET_LOG_ERROR_MSG (
                      "bytes_in_flight underflow: sent_bytes=%zu, "
                      "in_flight=%zu",
                      p->sent_bytes,
                      state->bytes_in_flight);
                  state->bytes_in_flight = 0;
                }
              else
                {
                  state->bytes_in_flight -= p->sent_bytes;
                }
            }


          p->next = state->free_list;
          state->free_list = p;
          total_acked++;
        }
    }

  if (acked_count)
    *acked_count = total_acked;


  detect_lost_packets (
      state, rtt, recv_time_us, lost_callback, context, lost_count);

  return QUIC_LOSS_OK;
}

uint64_t
SocketQUICLoss_get_loss_time (const SocketQUICLossState_T state,
                              const SocketQUICLossRTT_T *rtt,
                              int pto_count,
                              uint64_t current_time)
{
  uint64_t pto_time;

  (void)current_time;

  if (state == NULL)
    return 0;


  if (state->loss_time > 0)
    return state->loss_time;


  if (state->bytes_in_flight == 0)
    return 0;


  if (state->time_of_last_ack_eliciting > 0)
    {
      pto_time
          = state->time_of_last_ack_eliciting
            + SocketQUICLoss_get_pto (rtt, state->max_ack_delay_us, pto_count);
      return pto_time;
    }

  return 0;
}

SocketQUICLoss_Result
SocketQUICLoss_on_loss_timeout (SocketQUICLossState_T state,
                                SocketQUICLossRTT_T *rtt,
                                uint64_t current_time,
                                SocketQUICLoss_LostCallback lost_callback,
                                void *context,
                                size_t *lost_count)
{
  if (state == NULL)
    return QUIC_LOSS_ERROR_NULL;


  if (state->loss_time > 0 && current_time >= state->loss_time)
    {
      detect_lost_packets (
          state, rtt, current_time, lost_callback, context, lost_count);
      return QUIC_LOSS_OK;
    }


  if (lost_count)
    *lost_count = 0;

  return QUIC_LOSS_OK;
}

size_t
SocketQUICLoss_bytes_in_flight (const SocketQUICLossState_T state)
{
  if (state == NULL)
    return 0;
  return state->bytes_in_flight;
}

int
SocketQUICLoss_has_in_flight (const SocketQUICLossState_T state)
{
  if (state == NULL)
    return 0;
  return state->bytes_in_flight > 0 || state->sent_count > 0;
}
