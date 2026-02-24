/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_SECURITY_INCLUDED
#define SOCKETSIMPLE_SECURITY_INCLUDED


#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif


  typedef struct SocketSimple_SYNProtect *SocketSimple_SYNProtect_T;


  typedef enum
  {
    SOCKET_SIMPLE_SYN_ALLOW = 0,
    SOCKET_SIMPLE_SYN_THROTTLE = 1,
    SOCKET_SIMPLE_SYN_CHALLENGE = 2,
    SOCKET_SIMPLE_SYN_BLOCK = 3
  } SocketSimple_SYNAction;


  typedef enum
  {
    SOCKET_SIMPLE_REP_TRUSTED = 0,
    SOCKET_SIMPLE_REP_NEUTRAL = 1,
    SOCKET_SIMPLE_REP_SUSPECT = 2,
    SOCKET_SIMPLE_REP_HOSTILE = 3
  } SocketSimple_Reputation;


  typedef struct
  {
    int window_duration_ms;
    int max_attempts_per_window;

    int max_global_per_second;
    float min_success_ratio;
    int throttle_delay_ms;
    int block_duration_ms;
    float score_throttle;
    float score_challenge;
    float score_block;
    size_t max_tracked_ips;
  } SocketSimple_SYNConfig;


  typedef struct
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
    int64_t uptime_ms;
  } SocketSimple_SYNStats;


  typedef struct
  {
    char ip[64];
    uint32_t attempts_current;
    uint32_t successes;
    uint32_t failures;
    SocketSimple_Reputation rep;
    float score;
    int is_blocked;
  } SocketSimple_IPState;


  extern void Socket_simple_syn_config_init (SocketSimple_SYNConfig *config);


  extern SocketSimple_SYNProtect_T
  Socket_simple_syn_new (const SocketSimple_SYNConfig *config);


  extern void Socket_simple_syn_free (SocketSimple_SYNProtect_T *protect);


  extern SocketSimple_SYNAction
  Socket_simple_syn_check (SocketSimple_SYNProtect_T protect,
                           const char *client_ip);


  extern void
  Socket_simple_syn_report_success (SocketSimple_SYNProtect_T protect,
                                    const char *client_ip);


  extern void
  Socket_simple_syn_report_failure (SocketSimple_SYNProtect_T protect,
                                    const char *client_ip);


  extern int Socket_simple_syn_whitelist_add (SocketSimple_SYNProtect_T protect,
                                              const char *ip);


  extern int
  Socket_simple_syn_whitelist_add_cidr (SocketSimple_SYNProtect_T protect,
                                        const char *cidr);


  extern void
  Socket_simple_syn_whitelist_remove (SocketSimple_SYNProtect_T protect,
                                      const char *ip);


  extern int
  Socket_simple_syn_whitelist_contains (SocketSimple_SYNProtect_T protect,
                                        const char *ip);


  extern int Socket_simple_syn_blacklist_add (SocketSimple_SYNProtect_T protect,
                                              const char *ip,
                                              int duration_ms);


  extern void
  Socket_simple_syn_blacklist_remove (SocketSimple_SYNProtect_T protect,
                                      const char *ip);


  extern int
  Socket_simple_syn_blacklist_contains (SocketSimple_SYNProtect_T protect,
                                        const char *ip);


  extern int Socket_simple_syn_stats (SocketSimple_SYNProtect_T protect,
                                      SocketSimple_SYNStats *stats);


  extern int Socket_simple_syn_get_ip_state (SocketSimple_SYNProtect_T protect,
                                             const char *ip,
                                             SocketSimple_IPState *state);


  extern size_t Socket_simple_syn_cleanup (SocketSimple_SYNProtect_T protect);


  extern void Socket_simple_syn_reset (SocketSimple_SYNProtect_T protect);


  extern const char *
  Socket_simple_syn_action_name (SocketSimple_SYNAction action);


  extern const char *
  Socket_simple_syn_reputation_name (SocketSimple_Reputation rep);


  typedef struct SocketSimple_IPTracker *SocketSimple_IPTracker_T;


  extern SocketSimple_IPTracker_T Socket_simple_ip_tracker_new (int max_per_ip);


  extern void Socket_simple_ip_tracker_free (SocketSimple_IPTracker_T *tracker);


  extern int Socket_simple_ip_tracker_track (SocketSimple_IPTracker_T tracker,
                                             const char *ip);


  extern void
  Socket_simple_ip_tracker_release (SocketSimple_IPTracker_T tracker,
                                    const char *ip);


  extern int Socket_simple_ip_tracker_count (SocketSimple_IPTracker_T tracker,
                                             const char *ip);


  extern void
  Socket_simple_ip_tracker_set_max (SocketSimple_IPTracker_T tracker,
                                    int max_per_ip);


  extern int
  Socket_simple_ip_tracker_get_max (SocketSimple_IPTracker_T tracker);


  extern size_t
  Socket_simple_ip_tracker_total (SocketSimple_IPTracker_T tracker);


  extern size_t
  Socket_simple_ip_tracker_unique_ips (SocketSimple_IPTracker_T tracker);


  extern void Socket_simple_ip_tracker_clear (SocketSimple_IPTracker_T tracker);

#ifdef __cplusplus
}
#endif

#endif
