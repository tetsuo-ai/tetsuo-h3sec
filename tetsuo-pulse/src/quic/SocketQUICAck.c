/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICAck.h"
#include "quic/SocketQUICConstants.h"
#include "quic/SocketQUICVarInt.h"
#include "core/SocketUtil.h"

#include <inttypes.h>
#include <stdint.h>
#include <string.h>


_Static_assert (QUIC_ACK_MAX_RANGES <= SIZE_MAX / sizeof (SocketQUICAckRange_T),
                "QUIC_ACK_MAX_RANGES too large for safe allocation");


_Static_assert (QUIC_ACK_MAX_RANGES <= SIZE_MAX / 2,
                "QUIC_ACK_MAX_RANGES too large for safe capacity doubling");

#undef SOCKET_LOG_COMPONENT
#define SOCKET_LOG_COMPONENT "QUIC-ACK"

static const char *result_strings[] = {
  [QUIC_ACK_OK] = "OK",
  [QUIC_ACK_ERROR_NULL] = "NULL pointer argument",
  [QUIC_ACK_ERROR_DUPLICATE] = "Duplicate packet number",
  [QUIC_ACK_ERROR_OLD] = "Packet number too old",
  [QUIC_ACK_ERROR_RANGE] = "Range limit exceeded",
  [QUIC_ACK_ERROR_ENCODE] = "ACK frame encoding failed",
  [QUIC_ACK_ERROR_BUFFER] = "Output buffer too small",
};

DEFINE_RESULT_STRING_FUNC (SocketQUICAck, QUIC_ACK_ERROR_BUFFER)

SocketQUICAckState_T
SocketQUICAck_new (Arena_T arena, int is_handshake, uint64_t max_ack_delay_us)
{
  SocketQUICAckState_T state;

  if (arena == NULL)
    return NULL;

  state = CALLOC (arena, 1, sizeof (*state));
  if (state == NULL)
    return NULL;

  state->arena = arena;
  state->is_handshake_space = is_handshake;
  state->max_ack_delay_us = (max_ack_delay_us > 0)
                                ? max_ack_delay_us
                                : QUIC_ACK_DEFAULT_MAX_DELAY_US;


  state->range_capacity = QUIC_ACK_INITIAL_RANGE_CAPACITY;
  if (state->range_capacity > SIZE_MAX / sizeof (*state->ranges))
    {
      SOCKET_LOG_ERROR_MSG ("ACK initial range allocation would overflow");
      return NULL;
    }
  state->ranges
      = CALLOC (arena, state->range_capacity, sizeof (*state->ranges));
  if (state->ranges == NULL)
    return NULL;

  state->range_count = 0;
  state->largest_received = 0;
  state->largest_recv_time = 0;
  state->ack_pending = 0;
  state->ack_eliciting_count = 0;
  state->last_ack_sent_time = 0;
  state->ecn_validated = 0;

  return state;
}

void
SocketQUICAck_reset (SocketQUICAckState_T state)
{
  if (state == NULL)
    return;

  state->range_count = 0;
  state->largest_received = 0;
  state->largest_recv_time = 0;
  state->ack_pending = 0;
  state->ack_eliciting_count = 0;
  memset (&state->ecn_counts, 0, sizeof (state->ecn_counts));
  state->ecn_validated = 0;
}

static int
grow_ranges (SocketQUICAckState_T state)
{
  size_t new_capacity;
  SocketQUICAckRange_T *new_ranges;

  if (state->range_capacity >= QUIC_ACK_MAX_RANGES)
    return 0;

  new_capacity = state->range_capacity * 2;
  if (new_capacity > QUIC_ACK_MAX_RANGES)
    new_capacity = QUIC_ACK_MAX_RANGES;


  if (new_capacity > SIZE_MAX / sizeof (*new_ranges))
    {
      SOCKET_LOG_ERROR_MSG ("ACK range growth allocation would overflow");
      return 0;
    }

  new_ranges = CALLOC (state->arena, new_capacity, sizeof (*new_ranges));
  if (new_ranges == NULL)
    return 0;

  memcpy (
      new_ranges, state->ranges, state->range_count * sizeof (*state->ranges));
  state->ranges = new_ranges;
  state->range_capacity = new_capacity;

  return 1;
}

static int
find_range_index (const SocketQUICAckState_T state, uint64_t pn, size_t *idx)
{
  for (size_t i = 0; i < state->range_count; i++)
    {
      if (pn >= state->ranges[i].start && pn <= state->ranges[i].end)
        {
          *idx = i;
          return 1;
        }
      if (pn > state->ranges[i].end)
        {
          *idx = i;
          return 0;
        }
    }
  *idx = state->range_count;
  return 0;
}

static void
merge_ranges (SocketQUICAckState_T state, size_t idx)
{
  while (idx > 0 && state->ranges[idx - 1].start == state->ranges[idx].end + 1)
    {
      state->ranges[idx].end = state->ranges[idx - 1].end;
      memmove (&state->ranges[idx - 1],
               &state->ranges[idx],
               (state->range_count - idx) * sizeof (*state->ranges));
      state->range_count--;
      idx--;
    }


  while (idx < state->range_count - 1
         && state->ranges[idx + 1].end + 1 == state->ranges[idx].start)
    {
      state->ranges[idx].start = state->ranges[idx + 1].start;
      memmove (&state->ranges[idx + 1],
               &state->ranges[idx + 2],
               (state->range_count - idx - 2) * sizeof (*state->ranges));
      state->range_count--;
    }
}

SocketQUICAck_Result
SocketQUICAck_record_packet (SocketQUICAckState_T state,
                             uint64_t packet_number,
                             uint64_t recv_time_us,
                             int ack_eliciting)
{
  size_t idx;
  int found;

  if (state == NULL)
    return QUIC_ACK_ERROR_NULL;


  found = find_range_index (state, packet_number, &idx);
  if (found)
    {
      SOCKET_LOG_DEBUG_MSG ("Duplicate packet %" PRIu64, packet_number);
      return QUIC_ACK_ERROR_DUPLICATE;
    }


  if (state->range_count == 0 || packet_number > state->largest_received)
    {
      state->largest_received = packet_number;
      state->largest_recv_time = recv_time_us;
    }


  if (idx > 0 && state->ranges[idx - 1].start == packet_number + 1)
    {
      state->ranges[idx - 1].start = packet_number;
      merge_ranges (state, idx - 1);
    }
  else if (idx < state->range_count
           && state->ranges[idx].end + 1 == packet_number)
    {
      state->ranges[idx].end = packet_number;
      merge_ranges (state, idx);
    }
  else
    {
      if (state->range_count >= state->range_capacity)
        {
          if (!grow_ranges (state))
            {
              SOCKET_LOG_WARN_MSG ("ACK range limit reached");
              return QUIC_ACK_ERROR_RANGE;
            }
        }


      memmove (&state->ranges[idx + 1],
               &state->ranges[idx],
               (state->range_count - idx) * sizeof (*state->ranges));
      state->ranges[idx].start = packet_number;
      state->ranges[idx].end = packet_number;
      state->range_count++;
    }


  if (ack_eliciting)
    {
      state->ack_eliciting_count++;
      state->ack_pending = 1;
    }

  return QUIC_ACK_OK;
}

void
SocketQUICAck_record_ecn (SocketQUICAckState_T state, int ecn_type)
{
  if (state == NULL)
    return;

  switch (ecn_type)
    {
    case QUIC_ECN_ECT0:
      state->ecn_counts.ect0_count++;
      break;
    case QUIC_ECN_ECT1:
      state->ecn_counts.ect1_count++;
      break;
    case QUIC_ECN_CE:
      state->ecn_counts.ce_count++;
      break;
    default:

      break;
    }
}

int
SocketQUICAck_should_send (const SocketQUICAckState_T state,
                           uint64_t current_time)
{
  uint64_t elapsed;

  if (state == NULL || !state->ack_pending)
    return 0;

  if (state->range_count == 0)
    return 0;


  if (state->is_handshake_space)
    return 1;


  if (state->ack_eliciting_count >= QUIC_ACK_PACKET_THRESHOLD)
    return 1;


  if (state->largest_recv_time > 0)
    {
      elapsed = current_time - state->largest_recv_time;
      if (elapsed >= state->max_ack_delay_us)
        return 1;
    }

  return 0;
}


static SocketQUICAck_Result
encode_ack_header (uint8_t **out,
                   size_t *remaining,
                   uint64_t largest,
                   uint64_t ack_delay,
                   uint64_t range_count,
                   int has_ecn)
{
  size_t n;


  if (*remaining < 1)
    return QUIC_ACK_ERROR_BUFFER;
  *(*out)++ = has_ecn ? 0x03 : 0x02;
  (*remaining)--;


  n = SocketQUICVarInt_encode (largest, *out, *remaining);
  if (n == 0)
    return QUIC_ACK_ERROR_BUFFER;
  *out += n;
  *remaining -= n;


  n = SocketQUICVarInt_encode (ack_delay, *out, *remaining);
  if (n == 0)
    return QUIC_ACK_ERROR_BUFFER;
  *out += n;
  *remaining -= n;


  n = SocketQUICVarInt_encode (range_count, *out, *remaining);
  if (n == 0)
    return QUIC_ACK_ERROR_BUFFER;
  *out += n;
  *remaining -= n;

  return QUIC_ACK_OK;
}


static SocketQUICAck_Result
encode_additional_ranges (uint8_t **out,
                          size_t *remaining,
                          const SocketQUICAckRange_T *ranges,
                          size_t range_count)
{
  size_t n;


  for (size_t i = 1; i < range_count; i++)
    {
      uint64_t gap;
      uint64_t ack_range_len;


      if (ranges[i - 1].start < ranges[i].end + 2)
        {
          SOCKET_LOG_ERROR_MSG (
              "Invalid ACK range ordering: ranges[%zu].start=%" PRIu64
              " < ranges[%zu].end=%" PRIu64 " + 2",
              i - 1,
              ranges[i - 1].start,
              i,
              ranges[i].end);
          return QUIC_ACK_ERROR_RANGE;
        }
      gap = ranges[i - 1].start - ranges[i].end - 2;
      n = SocketQUICVarInt_encode (gap, *out, *remaining);
      if (n == 0)
        return QUIC_ACK_ERROR_BUFFER;
      *out += n;
      *remaining -= n;


      ack_range_len = ranges[i].end - ranges[i].start;
      n = SocketQUICVarInt_encode (ack_range_len, *out, *remaining);
      if (n == 0)
        return QUIC_ACK_ERROR_BUFFER;
      *out += n;
      *remaining -= n;
    }

  return QUIC_ACK_OK;
}


static SocketQUICAck_Result
encode_ecn_counts (uint8_t **out,
                   size_t *remaining,
                   const SocketQUICAckECN_T *ecn)
{
  size_t n;


  n = SocketQUICVarInt_encode (ecn->ect0_count, *out, *remaining);
  if (n == 0)
    return QUIC_ACK_ERROR_BUFFER;
  *out += n;
  *remaining -= n;


  n = SocketQUICVarInt_encode (ecn->ect1_count, *out, *remaining);
  if (n == 0)
    return QUIC_ACK_ERROR_BUFFER;
  *out += n;
  *remaining -= n;


  n = SocketQUICVarInt_encode (ecn->ce_count, *out, *remaining);
  if (n == 0)
    return QUIC_ACK_ERROR_BUFFER;
  *out += n;
  *remaining -= n;

  return QUIC_ACK_OK;
}

SocketQUICAck_Result
SocketQUICAck_encode (SocketQUICAckState_T state,
                      uint64_t current_time,
                      uint8_t *out,
                      size_t out_size,
                      size_t *out_len)
{
  uint8_t *p;
  size_t remaining;
  uint64_t ack_delay;
  uint64_t range_count;
  int has_ecn;
  SocketQUICAck_Result res;

  if (state == NULL || out == NULL || out_len == NULL)
    return QUIC_ACK_ERROR_NULL;

  if (state->range_count == 0)
    {
      *out_len = 0;
      return QUIC_ACK_OK;
    }

  p = out;
  remaining = out_size;


  ack_delay = (current_time > state->largest_recv_time)
                  ? (current_time - state->largest_recv_time)
                        >> QUIC_ACK_DELAY_EXPONENT_DEFAULT
                  : 0;


  has_ecn
      = state->ecn_validated
        && (state->ecn_counts.ect0_count > 0 || state->ecn_counts.ect1_count > 0
            || state->ecn_counts.ce_count > 0);

  range_count = state->range_count > 0 ? state->range_count - 1 : 0;


  res = encode_ack_header (
      &p, &remaining, state->largest_received, ack_delay, range_count, has_ecn);
  if (res != QUIC_ACK_OK)
    return res;


  {
    uint64_t first_ack_range = state->ranges[0].end - state->ranges[0].start;
    size_t n = SocketQUICVarInt_encode (first_ack_range, p, remaining);
    if (n == 0)
      return QUIC_ACK_ERROR_BUFFER;
    p += n;
    remaining -= n;
  }


  if (state->range_count > 1)
    {
      res = encode_additional_ranges (
          &p, &remaining, state->ranges, state->range_count);
      if (res != QUIC_ACK_OK)
        return res;
    }


  if (has_ecn)
    {
      res = encode_ecn_counts (&p, &remaining, &state->ecn_counts);
      if (res != QUIC_ACK_OK)
        return res;
    }

  *out_len = (size_t)(p - out);
  return QUIC_ACK_OK;
}

void
SocketQUICAck_mark_sent (SocketQUICAckState_T state, uint64_t current_time)
{
  if (state == NULL)
    return;

  state->ack_pending = 0;
  state->ack_eliciting_count = 0;
  state->last_ack_sent_time = current_time;
}

uint64_t
SocketQUICAck_get_largest (const SocketQUICAckState_T state)
{
  if (state == NULL || state->range_count == 0)
    return 0;
  return state->largest_received;
}

int
SocketQUICAck_contains (const SocketQUICAckState_T state,
                        uint64_t packet_number)
{
  size_t idx;

  if (state == NULL)
    return 0;

  return find_range_index (state, packet_number, &idx);
}

size_t
SocketQUICAck_range_count (const SocketQUICAckState_T state)
{
  if (state == NULL)
    return 0;
  return state->range_count;
}

void
SocketQUICAck_prune (SocketQUICAckState_T state,
                     uint64_t oldest_to_keep,
                     size_t *removed_count)
{
  size_t kept;
  size_t removed;

  if (state == NULL)
    {
      if (removed_count)
        *removed_count = 0;
      return;
    }

  removed = 0;
  kept = 0;


  for (size_t i = 0; i < state->range_count; i++)
    {
      if (state->ranges[i].start >= oldest_to_keep)
        {
          if (state->ranges[i].end < oldest_to_keep)
            {
              state->ranges[i].end = oldest_to_keep;
            }
          state->ranges[kept++] = state->ranges[i];
        }
      else
        {
          removed++;
        }
    }

  state->range_count = kept;

  if (removed_count)
    *removed_count = removed;
}
