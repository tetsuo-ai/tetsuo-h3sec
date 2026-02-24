/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICCONNECTIONID_POOL_INCLUDED
#define SOCKETQUICCONNECTIONID_POOL_INCLUDED

#include "core/Arena.h"
#include "quic/SocketQUICConnectionID.h"

#include <stddef.h>
#include <stdint.h>


#define QUIC_CONNID_POOL_HASH_SIZE 32


#define QUIC_CONNID_POOL_MAX_CHAIN_LEN 16


typedef struct SocketQUICConnectionIDEntry
{
  SocketQUICConnectionID_T cid;

  int is_retired;
  int is_used;
  uint64_t used_at;

  struct SocketQUICConnectionIDEntry *hash_next;
  struct SocketQUICConnectionIDEntry *seq_hash_next;
  struct SocketQUICConnectionIDEntry *list_next;
  struct SocketQUICConnectionIDEntry *list_prev;

} SocketQUICConnectionIDEntry_T;


typedef struct SocketQUICConnectionIDPool
{
  Arena_T arena;

  SocketQUICConnectionIDEntry_T *hash_table[QUIC_CONNID_POOL_HASH_SIZE];


  SocketQUICConnectionIDEntry_T *sequence_table[QUIC_CONNID_POOL_HASH_SIZE];


  SocketQUICConnectionIDEntry_T *list_head;
  SocketQUICConnectionIDEntry_T *list_tail;

  uint64_t next_sequence;
  uint64_t retire_prior_to;
  size_t active_count;
  size_t total_count;
  size_t peer_limit;
  uint32_t hash_seed;

} *SocketQUICConnectionIDPool_T;


typedef enum
{
  QUIC_CONNID_POOL_OK = 0,
  QUIC_CONNID_POOL_ERROR_NULL,
  QUIC_CONNID_POOL_ERROR_FULL,
  QUIC_CONNID_POOL_ERROR_DUP,
  QUIC_CONNID_POOL_ERROR_SEQ,
  QUIC_CONNID_POOL_ERROR_LIMIT,
  QUIC_CONNID_POOL_ERROR_CHAIN,
  QUIC_CONNID_POOL_NOT_FOUND
} SocketQUICConnectionIDPool_Result;


extern SocketQUICConnectionIDPool_T
SocketQUICConnectionIDPool_new (Arena_T arena, size_t peer_limit);


extern size_t SocketQUICConnectionIDPool_active_count (
    const SocketQUICConnectionIDPool_T pool);


extern size_t SocketQUICConnectionIDPool_total_count (
    const SocketQUICConnectionIDPool_T pool);


extern int
SocketQUICConnectionIDPool_can_add (const SocketQUICConnectionIDPool_T pool);


extern SocketQUICConnectionIDPool_Result
SocketQUICConnectionIDPool_add (SocketQUICConnectionIDPool_T pool,
                                const SocketQUICConnectionID_T *cid);


extern SocketQUICConnectionIDPool_Result
SocketQUICConnectionIDPool_add_with_sequence (
    SocketQUICConnectionIDPool_T pool,
    const SocketQUICConnectionID_T *cid,
    uint64_t sequence);


extern SocketQUICConnectionIDEntry_T *
SocketQUICConnectionIDPool_lookup (const SocketQUICConnectionIDPool_T pool,
                                   const uint8_t *id,
                                   size_t len);


extern SocketQUICConnectionIDEntry_T *
SocketQUICConnectionIDPool_lookup_sequence (
    const SocketQUICConnectionIDPool_T pool, uint64_t sequence);


extern SocketQUICConnectionIDPool_Result
SocketQUICConnectionIDPool_remove (SocketQUICConnectionIDPool_T pool,
                                   const uint8_t *id,
                                   size_t len);


extern SocketQUICConnectionIDPool_Result
SocketQUICConnectionIDPool_retire_prior_to (SocketQUICConnectionIDPool_T pool,
                                            uint64_t retire_prior_to,
                                            size_t *retired_count);


extern SocketQUICConnectionIDPool_Result
SocketQUICConnectionIDPool_retire_sequence (SocketQUICConnectionIDPool_T pool,
                                            uint64_t sequence);


extern SocketQUICConnectionIDPool_Result
SocketQUICConnectionIDPool_purge_retired (SocketQUICConnectionIDPool_T pool,
                                          size_t *removed_count);


extern uint64_t SocketQUICConnectionIDPool_get_retire_prior_to (
    const SocketQUICConnectionIDPool_T pool);


typedef int (*SocketQUICConnectionIDPool_Iterator) (
    SocketQUICConnectionIDEntry_T *entry, void *context);


extern int SocketQUICConnectionIDPool_foreach (
    SocketQUICConnectionIDPool_T pool,
    SocketQUICConnectionIDPool_Iterator callback,
    void *context);


extern SocketQUICConnectionIDEntry_T *
SocketQUICConnectionIDPool_get_available (SocketQUICConnectionIDPool_T pool);


extern const char *SocketQUICConnectionIDPool_result_string (
    SocketQUICConnectionIDPool_Result result);


extern int
SocketQUICConnectionIDPool_needs_more (const SocketQUICConnectionIDPool_T pool,
                                       size_t min_for_migrate);


#endif
