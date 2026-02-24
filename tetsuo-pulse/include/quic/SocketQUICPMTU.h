/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICPMTU_INCLUDED
#define SOCKETQUICPMTU_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "core/Arena.h"


#define QUIC_MIN_INITIAL_PACKET_SIZE 1200


#define QUIC_MIN_PMTU 1200


#define QUIC_DEFAULT_INITIAL_PMTU 1200


#define QUIC_MAX_PMTU 1500


#define QUIC_PMTU_PROBE_TIMEOUT_MS 3000


#define QUIC_MAX_PMTU_PROBES_IN_FLIGHT 3


#define QUIC_PMTU_PROBE_INCREMENT 100


typedef enum
{


  QUIC_PMTU_STATE_INIT = 0,


  QUIC_PMTU_STATE_SEARCHING = 1,


  QUIC_PMTU_STATE_COMPLETE = 2,


  QUIC_PMTU_STATE_ERROR = 3
} SocketQUICPMTU_State;


typedef enum
{
  QUIC_PMTU_OK = 0,
  QUIC_PMTU_ERROR_NULL = 1,
  QUIC_PMTU_ERROR_SIZE = 2,
  QUIC_PMTU_ERROR_BUFFER = 3,
  QUIC_PMTU_ERROR_STATE = 4,
  QUIC_PMTU_ERROR_PROBE_LIMIT = 5,
  QUIC_PMTU_ERROR_ARENA = 6
} SocketQUICPMTU_Result;


typedef struct SocketQUICPMTU_Probe
{
  uint64_t packet_number;


  size_t size;


  uint64_t sent_time_ms;


  struct SocketQUICPMTU_Probe *next;
} SocketQUICPMTU_Probe_T;


#define T SocketQUICPMTU_T
typedef struct T *T;


struct T
{
  Arena_T arena;


  SocketQUICPMTU_State state;


  size_t current_pmtu;


  size_t target_pmtu;


  size_t max_pmtu;


  int probes_in_flight;


  SocketQUICPMTU_Probe_T *probes;
};


extern T
SocketQUICPMTU_new (Arena_T arena, size_t initial_pmtu, size_t max_pmtu);


extern void SocketQUICPMTU_free (T *pmtu);


extern SocketQUICPMTU_Result
SocketQUICPMTU_pad_initial (uint8_t *packet, size_t *len, size_t max_len);


extern SocketQUICPMTU_Result
SocketQUICPMTU_validate_initial_size (size_t packet_len);


extern SocketQUICPMTU_Result SocketQUICPMTU_start_discovery (T pmtu);


extern SocketQUICPMTU_Result
SocketQUICPMTU_get_next_probe_size (T pmtu, size_t *size_out);


extern SocketQUICPMTU_Result SocketQUICPMTU_send_probe (T pmtu,
                                                        uint64_t packet_number,
                                                        size_t size,
                                                        uint64_t sent_time_ms);


extern SocketQUICPMTU_Result
SocketQUICPMTU_probe_acked (T pmtu, uint64_t packet_number);


extern SocketQUICPMTU_Result
SocketQUICPMTU_probe_lost (T pmtu, uint64_t packet_number);


extern SocketQUICPMTU_Result
SocketQUICPMTU_process_icmp (T pmtu, size_t icmp_mtu);


extern size_t SocketQUICPMTU_get_current (T pmtu);


extern SocketQUICPMTU_State SocketQUICPMTU_get_state (T pmtu);


extern SocketQUICPMTU_Result
SocketQUICPMTU_check_timeouts (T pmtu, uint64_t current_time_ms);


extern const char *SocketQUICPMTU_result_string (SocketQUICPMTU_Result result);

#undef T


#endif
