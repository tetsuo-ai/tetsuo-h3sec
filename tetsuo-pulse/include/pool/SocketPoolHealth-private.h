/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETPOOLHEALTH_PRIVATE_H_INCLUDED
#define SOCKETPOOLHEALTH_PRIVATE_H_INCLUDED


#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>

#include "core/Arena.h"
#include "core/SocketConfig.h"
#include "pool/SocketPoolHealth.h"


struct SocketPool_T;


typedef struct SocketPoolCircuit_Entry
{
  char *host_key;


  _Atomic int state;


  _Atomic int consecutive_failures;


  _Atomic int half_open_probes;


  int64_t circuit_open_time_ms;


  int64_t last_success_ms;


  uint64_t total_failures;


  uint64_t total_successes;


  struct SocketPoolCircuit_Entry *hash_next;
} *SocketPoolCircuit_Entry_T;


typedef struct SocketPoolHealth_T
{
  struct SocketPool_T *pool;


  Arena_T arena;


  SocketPoolCircuit_Entry_T *circuit_table;


  pthread_mutex_t circuit_mutex;


  int circuit_count;


  unsigned int hash_seed;


  SocketPool_HealthProbeCallback probe_cb;


  void *probe_cb_data;


  pthread_t worker;


  pthread_mutex_t worker_mutex;


  pthread_cond_t worker_cond;


  _Atomic int shutdown;


  int worker_started;


  SocketPoolHealth_Config config;


  _Atomic uint64_t stats_probes_sent;


  _Atomic uint64_t stats_probes_passed;


  _Atomic uint64_t stats_probes_failed;


  _Atomic uint64_t stats_circuits_opened;

} *SocketPoolHealth_T;


SocketPoolHealth_T health_create (struct SocketPool_T *pool, Arena_T arena);


int health_init_circuit_table (SocketPoolHealth_T health);


int health_start_worker (SocketPoolHealth_T health);


void health_stop_worker (SocketPoolHealth_T health);


void *health_worker_thread (void *arg);


void health_run_probe_cycle (SocketPoolHealth_T health);


SocketPoolCircuit_Entry_T health_find_circuit (SocketPoolHealth_T health,
                                               const char *host,
                                               int port,
                                               int create);


int health_make_host_key (const char *host, int port, char *buf, size_t len);


unsigned int
health_hash_key (const char *key, unsigned int seed, unsigned int table_size);


int health_should_transition_half_open (SocketPoolHealth_T health,
                                        SocketPoolCircuit_Entry_T entry);


int health_default_probe (struct SocketPool_T *pool,
                          struct Connection *conn,
                          int timeout_ms,
                          void *data);


int64_t health_monotonic_ms (void);

#endif
