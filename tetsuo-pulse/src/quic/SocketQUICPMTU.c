/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICPMTU.h"
#include "quic/SocketQUICConstants.h"
#include <assert.h>
#include <string.h>

static const char *result_strings[]
    = { [QUIC_PMTU_OK] = "OK",
        [QUIC_PMTU_ERROR_NULL] = "NULL pointer argument",
        [QUIC_PMTU_ERROR_SIZE] = "Invalid size (< 1200 bytes)",
        [QUIC_PMTU_ERROR_BUFFER] = "Buffer too small for padding",
        [QUIC_PMTU_ERROR_STATE] = "Invalid state for operation",
        [QUIC_PMTU_ERROR_PROBE_LIMIT] = "Too many probes in flight",
        [QUIC_PMTU_ERROR_ARENA] = "Arena allocation failed" };

DEFINE_RESULT_STRING_FUNC (SocketQUICPMTU, QUIC_PMTU_ERROR_ARENA)

SocketQUICPMTU_T
SocketQUICPMTU_new (Arena_T arena, size_t initial_pmtu, size_t max_pmtu)
{
  SocketQUICPMTU_T pmtu;

  assert (arena);


  if (initial_pmtu < QUIC_MIN_PMTU)
    initial_pmtu = QUIC_DEFAULT_INITIAL_PMTU;
  if (max_pmtu < initial_pmtu)
    max_pmtu = QUIC_MAX_PMTU;


  pmtu = Arena_calloc (arena, 1, sizeof (*pmtu), __FILE__, __LINE__);
  if (!pmtu)
    return NULL;


  pmtu->arena = arena;
  pmtu->state = QUIC_PMTU_STATE_INIT;
  pmtu->current_pmtu = initial_pmtu;
  pmtu->target_pmtu = initial_pmtu;
  pmtu->max_pmtu = max_pmtu;
  pmtu->probes_in_flight = 0;
  pmtu->probes = NULL;

  return pmtu;
}

void
SocketQUICPMTU_free (SocketQUICPMTU_T *pmtu)
{
  assert (pmtu);
  assert (*pmtu);


  (*pmtu)->probes = NULL;
  (*pmtu)->probes_in_flight = 0;
  *pmtu = NULL;
}

SocketQUICPMTU_Result
SocketQUICPMTU_pad_initial (uint8_t *packet, size_t *len, size_t max_len)
{
  size_t current_len;
  size_t padding_needed;

  if (!packet || !len)
    return QUIC_PMTU_ERROR_NULL;

  current_len = *len;


  if (current_len >= QUIC_MIN_INITIAL_PACKET_SIZE)
    return QUIC_PMTU_OK;


  if (max_len < QUIC_MIN_INITIAL_PACKET_SIZE)
    return QUIC_PMTU_ERROR_BUFFER;


  padding_needed = QUIC_MIN_INITIAL_PACKET_SIZE - current_len;
  memset (packet + current_len, 0x00, padding_needed);
  *len = QUIC_MIN_INITIAL_PACKET_SIZE;

  return QUIC_PMTU_OK;
}

SocketQUICPMTU_Result
SocketQUICPMTU_validate_initial_size (size_t packet_len)
{
  if (packet_len < QUIC_MIN_INITIAL_PACKET_SIZE)
    return QUIC_PMTU_ERROR_SIZE;

  return QUIC_PMTU_OK;
}

SocketQUICPMTU_Result
SocketQUICPMTU_start_discovery (SocketQUICPMTU_T pmtu)
{
  assert (pmtu);


  if (pmtu->state != QUIC_PMTU_STATE_INIT)
    return QUIC_PMTU_ERROR_STATE;


  pmtu->state = QUIC_PMTU_STATE_SEARCHING;


  pmtu->target_pmtu = pmtu->current_pmtu + QUIC_PMTU_PROBE_INCREMENT;
  if (pmtu->target_pmtu > pmtu->max_pmtu)
    pmtu->target_pmtu = pmtu->max_pmtu;

  return QUIC_PMTU_OK;
}

SocketQUICPMTU_Result
SocketQUICPMTU_get_next_probe_size (SocketQUICPMTU_T pmtu, size_t *size_out)
{
  assert (pmtu);
  assert (size_out);

  if (pmtu->state != QUIC_PMTU_STATE_SEARCHING)
    return QUIC_PMTU_ERROR_STATE;

  if (pmtu->probes_in_flight >= QUIC_MAX_PMTU_PROBES_IN_FLIGHT)
    return QUIC_PMTU_ERROR_PROBE_LIMIT;

  *size_out = pmtu->target_pmtu;
  return QUIC_PMTU_OK;
}

SocketQUICPMTU_Result
SocketQUICPMTU_send_probe (SocketQUICPMTU_T pmtu,
                           uint64_t packet_number,
                           size_t size,
                           uint64_t sent_time_ms)
{
  SocketQUICPMTU_Probe_T *probe;

  assert (pmtu);

  if (pmtu->state != QUIC_PMTU_STATE_SEARCHING)
    return QUIC_PMTU_ERROR_STATE;

  if (pmtu->probes_in_flight >= QUIC_MAX_PMTU_PROBES_IN_FLIGHT)
    return QUIC_PMTU_ERROR_PROBE_LIMIT;


  if (size <= pmtu->current_pmtu)
    return QUIC_PMTU_ERROR_SIZE;


  probe = Arena_alloc (pmtu->arena, sizeof (*probe), __FILE__, __LINE__);
  if (!probe)
    return QUIC_PMTU_ERROR_ARENA;


  probe->packet_number = packet_number;
  probe->size = size;
  probe->sent_time_ms = sent_time_ms;


  probe->next = pmtu->probes;
  pmtu->probes = probe;
  pmtu->probes_in_flight++;

  return QUIC_PMTU_OK;
}

static SocketQUICPMTU_Probe_T *
find_and_remove_probe (SocketQUICPMTU_T pmtu, uint64_t packet_number)
{
  SocketQUICPMTU_Probe_T *probe, *prev;

  assert (pmtu);

  prev = NULL;
  for (probe = pmtu->probes; probe; probe = probe->next)
    {
      if (probe->packet_number == packet_number)
        {
          if (prev)
            prev->next = probe->next;
          else
            pmtu->probes = probe->next;

          pmtu->probes_in_flight--;
          return probe;
        }
      prev = probe;
    }

  return NULL;
}

SocketQUICPMTU_Result
SocketQUICPMTU_probe_acked (SocketQUICPMTU_T pmtu, uint64_t packet_number)
{
  SocketQUICPMTU_Probe_T *probe;

  assert (pmtu);


  probe = find_and_remove_probe (pmtu, packet_number);
  if (!probe)
    return QUIC_PMTU_OK;


  if (probe->size > pmtu->current_pmtu)
    pmtu->current_pmtu = probe->size;


  if (pmtu->current_pmtu >= pmtu->max_pmtu)
    {
      pmtu->state = QUIC_PMTU_STATE_COMPLETE;
      return QUIC_PMTU_OK;
    }


  if (pmtu->state != QUIC_PMTU_STATE_SEARCHING)
    return QUIC_PMTU_OK;

  size_t next_target = pmtu->current_pmtu + QUIC_PMTU_PROBE_INCREMENT;
  if (next_target > pmtu->max_pmtu)
    next_target = pmtu->max_pmtu;

  pmtu->target_pmtu = next_target;


  if (pmtu->target_pmtu == pmtu->current_pmtu)
    pmtu->state = QUIC_PMTU_STATE_COMPLETE;

  return QUIC_PMTU_OK;
}

static void
update_pmtu_on_probe_failure (SocketQUICPMTU_T pmtu,
                              SocketQUICPMTU_Probe_T *probe)
{
  assert (pmtu);
  assert (probe);
  assert (probe->size >= pmtu->current_pmtu);


  if (pmtu->state != QUIC_PMTU_STATE_SEARCHING)
    return;

  size_t failed_size = probe->size;
  size_t new_target
      = pmtu->current_pmtu + (failed_size - pmtu->current_pmtu) / 2;

  if (new_target > pmtu->current_pmtu)
    {
      pmtu->target_pmtu = new_target;
      return;
    }


  pmtu->state = QUIC_PMTU_STATE_COMPLETE;
}

SocketQUICPMTU_Result
SocketQUICPMTU_probe_lost (SocketQUICPMTU_T pmtu, uint64_t packet_number)
{
  SocketQUICPMTU_Probe_T *probe;

  assert (pmtu);


  probe = find_and_remove_probe (pmtu, packet_number);
  if (!probe)
    return QUIC_PMTU_OK;


  update_pmtu_on_probe_failure (pmtu, probe);

  return QUIC_PMTU_OK;
}

SocketQUICPMTU_Result
SocketQUICPMTU_process_icmp (SocketQUICPMTU_T pmtu, size_t icmp_mtu)
{
  assert (pmtu);


  if (icmp_mtu < QUIC_MIN_PMTU)
    return QUIC_PMTU_OK;


  if (icmp_mtu >= pmtu->current_pmtu)
    return QUIC_PMTU_OK;

  pmtu->current_pmtu = icmp_mtu;


  if (pmtu->target_pmtu > icmp_mtu)
    pmtu->target_pmtu = icmp_mtu;

  return QUIC_PMTU_OK;
}

size_t
SocketQUICPMTU_get_current (SocketQUICPMTU_T pmtu)
{
  assert (pmtu);
  return pmtu->current_pmtu;
}

SocketQUICPMTU_State
SocketQUICPMTU_get_state (SocketQUICPMTU_T pmtu)
{
  assert (pmtu);
  return pmtu->state;
}

SocketQUICPMTU_Result
SocketQUICPMTU_check_timeouts (SocketQUICPMTU_T pmtu, uint64_t current_time_ms)
{
  SocketQUICPMTU_Probe_T *probe, *next;
  SocketQUICPMTU_Probe_T **prev_ptr;

  assert (pmtu);

  prev_ptr = &pmtu->probes;
  probe = pmtu->probes;

  while (probe)
    {
      next = probe->next;


      if (current_time_ms >= probe->sent_time_ms
          && current_time_ms - probe->sent_time_ms > QUIC_PMTU_PROBE_TIMEOUT_MS)
        {
          *prev_ptr = next;
          pmtu->probes_in_flight--;


          update_pmtu_on_probe_failure (pmtu, probe);
        }
      else
        {
          prev_ptr = &probe->next;
        }

      probe = next;
    }

  return QUIC_PMTU_OK;
}
