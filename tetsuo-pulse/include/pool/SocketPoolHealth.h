/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETPOOLHEALTH_INCLUDED
#define SOCKETPOOLHEALTH_INCLUDED

#include "core/SocketConfig.h"
#include <stdint.h>


#ifndef T
#define T SocketPool_T
typedef struct T *T;
#undef T
#endif


typedef struct Connection *Connection_T;


typedef enum
{


  POOL_CIRCUIT_CLOSED = 0,


  POOL_CIRCUIT_OPEN = 1,


  POOL_CIRCUIT_HALF_OPEN = 2
} SocketPoolCircuit_State;


typedef struct SocketPoolHealth_Config
{
  int failure_threshold;


  int reset_timeout_ms;


  int half_open_max_probes;


  int probe_interval_ms;


  int probe_timeout_ms;


  int probes_per_cycle;


  int max_circuits;
} SocketPoolHealth_Config;


typedef int (*SocketPool_HealthProbeCallback) (struct SocketPool_T *pool,
                                               Connection_T conn,
                                               int timeout_ms,
                                               void *data);


void SocketPoolHealth_config_defaults (SocketPoolHealth_Config *config);


int SocketPool_enable_health_checks (struct SocketPool_T *pool,
                                     const SocketPoolHealth_Config *config);


void SocketPool_disable_health_checks (struct SocketPool_T *pool);


void SocketPool_set_health_callback (struct SocketPool_T *pool,
                                     SocketPool_HealthProbeCallback callback,
                                     void *data);


SocketPoolCircuit_State SocketPool_circuit_state (struct SocketPool_T *pool,
                                                  const char *host,
                                                  int port);


int SocketPool_circuit_allows (struct SocketPool_T *pool,
                               const char *host,
                               int port);


void SocketPool_circuit_report_success (struct SocketPool_T *pool,
                                        const char *host,
                                        int port);


void SocketPool_circuit_report_failure (struct SocketPool_T *pool,
                                        const char *host,
                                        int port);


int SocketPool_circuit_reset (struct SocketPool_T *pool,
                              const char *host,
                              int port);


void SocketPool_health_stats (struct SocketPool_T *pool,
                              uint64_t *probes_sent,
                              uint64_t *probes_passed,
                              uint64_t *probes_failed,
                              uint64_t *circuits_opened);

#endif
