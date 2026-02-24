/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSYNPROTECT_INCLUDED
#define SOCKETSYNPROTECT_INCLUDED


#include "core/Arena.h"
#include "core/Except.h"
#include "core/SocketConfig.h"
#include <stddef.h>
#include <stdint.h>

#define T SocketSYNProtect_T
typedef struct T *T;


extern const Except_T SocketSYNProtect_Failed;


typedef enum SocketSYN_Action
{
  SYN_ACTION_ALLOW = 0,
  SYN_ACTION_THROTTLE,
  SYN_ACTION_CHALLENGE,
  SYN_ACTION_BLOCK
} SocketSYN_Action;


typedef enum SocketSYN_Reputation
{
  SYN_REP_TRUSTED = 0,
  SYN_REP_NEUTRAL,
  SYN_REP_SUSPECT,
  SYN_REP_HOSTILE
} SocketSYN_Reputation;


typedef struct SocketSYN_IPState
{
  char ip[SOCKET_IP_MAX_LEN];
  int64_t window_start_ms;
  uint32_t attempts_current;
  uint32_t attempts_previous;
  uint32_t successes;
  uint32_t failures;
  int64_t last_attempt_ms;
  int64_t block_until_ms;
  SocketSYN_Reputation rep;
  float score;
} SocketSYN_IPState;


typedef struct SocketSYNProtect_Config
{
  int window_duration_ms;
  int max_attempts_per_window;
  int max_global_per_second;
  float min_success_ratio;
  int throttle_delay_ms;
  int block_duration_ms;
  int challenge_defer_sec;
  float score_throttle;
  float score_challenge;
  float score_block;
  float score_decay_per_sec;
  float score_penalty_attempt;
  float score_penalty_failure;
  float score_reward_success;
  size_t max_tracked_ips;
  size_t max_whitelist;
  size_t max_blacklist;
  unsigned hash_seed;
} SocketSYNProtect_Config;


typedef struct SocketSYNProtect_Stats
{
  uint64_t total_attempts;
  uint64_t total_allowed;
  uint64_t total_throttled;
  uint64_t total_challenged;
  uint64_t total_blocked;
  uint64_t total_whitelisted;
  uint64_t total_blacklisted;
  uint64_t current_tracked_ips;
  uint64_t current_blocked_ips;
  uint64_t lru_evictions;
  int64_t uptime_ms;
} SocketSYNProtect_Stats;


extern T
SocketSYNProtect_new (Arena_T arena, const SocketSYNProtect_Config *config);


extern void SocketSYNProtect_free (T *protect);


extern void SocketSYNProtect_config_defaults (SocketSYNProtect_Config *config);


extern void
SocketSYNProtect_configure (T protect, const SocketSYNProtect_Config *config);


extern SocketSYN_Action SocketSYNProtect_check (T protect,
                                                const char *client_ip,
                                                SocketSYN_IPState *state_out);


extern void SocketSYNProtect_report_success (T protect, const char *client_ip);


extern void SocketSYNProtect_report_failure (T protect,
                                             const char *client_ip,
                                             int error_code);


extern int SocketSYNProtect_whitelist_add (T protect, const char *ip);


extern int SocketSYNProtect_whitelist_add_cidr (T protect, const char *cidr);


extern void SocketSYNProtect_whitelist_remove (T protect, const char *ip);


extern int SocketSYNProtect_whitelist_contains (T protect, const char *ip);


extern void SocketSYNProtect_whitelist_clear (T protect);


extern int
SocketSYNProtect_blacklist_add (T protect, const char *ip, int duration_ms);


extern void SocketSYNProtect_blacklist_remove (T protect, const char *ip);


extern int SocketSYNProtect_blacklist_contains (T protect, const char *ip);


extern void SocketSYNProtect_blacklist_clear (T protect);


extern int SocketSYNProtect_get_ip_state (T protect,
                                          const char *ip,
                                          SocketSYN_IPState *state);


extern void SocketSYNProtect_stats (T protect, SocketSYNProtect_Stats *stats);


extern void SocketSYNProtect_stats_reset (T protect);


extern const char *SocketSYNProtect_action_name (SocketSYN_Action action);


extern const char *SocketSYNProtect_reputation_name (SocketSYN_Reputation rep);


extern size_t SocketSYNProtect_cleanup (T protect);


extern void SocketSYNProtect_clear_all (T protect);


extern void SocketSYNProtect_reset (T protect);


#undef T
#endif
