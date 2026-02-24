/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICMIGRATION_INCLUDED
#define SOCKETQUICMIGRATION_INCLUDED

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include "core/Arena.h"
#include "core/Except.h"
#include "quic/SocketQUICConnection.h"
#include "quic/SocketQUICConnectionID.h"


#define QUIC_PATH_CHALLENGE_SIZE 8


#define QUIC_MIGRATION_MAX_PATHS 4


#define QUIC_PATH_VALIDATION_TIMEOUT_MS 3000


#define QUIC_PATH_MAX_CHALLENGES 3


#define QUIC_NAT_REBIND_WINDOW_MS 500


typedef enum
{
  QUIC_PATH_UNKNOWN = 0,
  QUIC_PATH_VALIDATING,
  QUIC_PATH_VALIDATED,
  QUIC_PATH_FAILED,
  QUIC_PATH_ABANDONED
} SocketQUICPath_State;


typedef enum
{
  QUIC_MIGRATION_ROLE_INITIATOR = 0,
  QUIC_MIGRATION_ROLE_RESPONDER
} SocketQUICMigration_Role;


typedef struct SocketQUICPath
{
  struct sockaddr_storage peer_addr;
  struct sockaddr_storage local_addr;


  SocketQUICConnectionID_T cid;


  SocketQUICPath_State state;
  uint8_t challenge[QUIC_PATH_CHALLENGE_SIZE];
  uint64_t challenge_sent_time;
  int challenge_count;


  uint64_t cwnd;
  uint64_t bytes_in_flight;
  uint64_t ssthresh;


  uint64_t packets_sent;
  uint64_t packets_received;
  uint64_t bytes_sent;
  uint64_t bytes_received;
  uint64_t rtt_us;

} SocketQUICPath_T;


typedef struct SocketQUICMigration
{
  Arena_T arena;


  SocketQUICPath_T paths[QUIC_MIGRATION_MAX_PATHS];
  size_t path_count;
  size_t active_path_index;


  SocketQUICMigration_Role role;
  int migration_in_progress;
  size_t target_path_index;


  uint64_t last_peer_addr_change_time;
  int nat_rebinding_detected;


  SocketQUICConnection_T connection;

} SocketQUICMigration_T;


typedef enum
{
  QUIC_MIGRATION_OK = 0,
  QUIC_MIGRATION_ERROR_NULL,
  QUIC_MIGRATION_ERROR_INVALID_STATE,

  QUIC_MIGRATION_ERROR_NO_CID,
  QUIC_MIGRATION_ERROR_PATH_LIMIT,
  QUIC_MIGRATION_ERROR_TIMEOUT,
  QUIC_MIGRATION_ERROR_NOT_ALLOWED,
  QUIC_MIGRATION_ERROR_RANDOM,
  QUIC_MIGRATION_ERROR_MEMORY
} SocketQUICMigration_Result;


extern const Except_T SocketQUICMigration_Failed;


extern SocketQUICMigration_T *
SocketQUICMigration_new (Arena_T arena,
                         SocketQUICConnection_T connection,
                         SocketQUICMigration_Role role);


extern void SocketQUICMigration_init (SocketQUICMigration_T *migration,
                                      SocketQUICConnection_T connection,
                                      SocketQUICMigration_Role role);


extern void SocketQUICMigration_free (SocketQUICMigration_T **migration);


extern SocketQUICMigration_Result
SocketQUICMigration_init_path (SocketQUICMigration_T *migration,
                               const struct sockaddr_storage *local_addr,
                               const struct sockaddr_storage *peer_addr,
                               const SocketQUICConnectionID_T *cid);


extern const SocketQUICPath_T *
SocketQUICMigration_get_active_path (const SocketQUICMigration_T *migration);


extern SocketQUICPath_T *
SocketQUICMigration_find_path (SocketQUICMigration_T *migration,
                               const struct sockaddr_storage *peer_addr);


extern SocketQUICMigration_Result
SocketQUICMigration_probe_path (SocketQUICMigration_T *migration,
                                const struct sockaddr_storage *peer_addr);


extern SocketQUICMigration_Result
SocketQUICMigration_handle_path_response (SocketQUICMigration_T *migration,
                                          const uint8_t response_data[8]);


extern SocketQUICMigration_Result
SocketQUICMigration_handle_path_challenge (SocketQUICMigration_T *migration,
                                           const uint8_t challenge_data[8],
                                           uint8_t response_out[8]);


extern int SocketQUICMigration_check_timeouts (SocketQUICMigration_T *migration,
                                               uint64_t current_time_ms);


extern SocketQUICMigration_Result
SocketQUICMigration_initiate (SocketQUICMigration_T *migration,
                              SocketQUICPath_T *new_path);


extern SocketQUICMigration_Result
SocketQUICMigration_handle_peer_address_change (
    SocketQUICMigration_T *migration,
    const struct sockaddr_storage *peer_addr,
    uint64_t current_time_ms);


extern void
SocketQUICMigration_reset_congestion (SocketQUICPath_T *new_path,
                                      const SocketQUICPath_T *old_path);


extern void
SocketQUICMigration_update_rtt (SocketQUICPath_T *path, uint64_t rtt_us);


extern int
SocketQUICMigration_can_migrate (const SocketQUICMigration_T *migration);


extern const char *
SocketQUICMigration_state_string (SocketQUICPath_State state);


extern const char *
SocketQUICMigration_result_string (SocketQUICMigration_Result result);


extern int SocketQUICMigration_path_to_string (const SocketQUICPath_T *path,
                                               char *buf,
                                               size_t size);


#endif
