/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICMigration.h"
#include "quic/SocketQUICConstants.h"
#include "core/SocketUtil.h"
#include "core/SocketCrypto.h"
#include <string.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <assert.h>

const Except_T SocketQUICMigration_Failed
    = { &SocketQUICMigration_Failed, "SocketQUICMigration failed" };

static int sockaddr_equal (const struct sockaddr_storage *a,
                           const struct sockaddr_storage *b);
static int sockaddr_to_string (const struct sockaddr_storage *addr,
                               char *buf,
                               size_t size);
static SocketQUICPath_T *
find_path_by_challenge (SocketQUICMigration_T *migration,
                        const uint8_t challenge[8]);
static SocketQUICPath_T *allocate_path_slot (SocketQUICMigration_T *migration);
static size_t find_path_index (const SocketQUICMigration_T *migration,
                               const SocketQUICPath_T *path);

SocketQUICMigration_T *
SocketQUICMigration_new (Arena_T arena,
                         SocketQUICConnection_T connection,
                         SocketQUICMigration_Role role)
{
  SocketQUICMigration_T *migration;

  if (arena == NULL || connection == NULL)
    return NULL;

  migration = Arena_alloc (arena, sizeof (*migration), __FILE__, __LINE__);
  if (migration == NULL)
    return NULL;

  SocketQUICMigration_init (migration, connection, role);
  migration->arena = arena;

  return migration;
}

void
SocketQUICMigration_init (SocketQUICMigration_T *migration,
                          SocketQUICConnection_T connection,
                          SocketQUICMigration_Role role)
{
  if (migration == NULL)
    return;

  SocketCrypto_secure_clear (migration, sizeof (*migration));
  migration->connection = connection;
  migration->role = role;
  migration->active_path_index = 0;
  migration->migration_in_progress = 0;
  migration->nat_rebinding_detected = 0;
}

void
SocketQUICMigration_free (SocketQUICMigration_T **migration)
{
  if (migration == NULL || *migration == NULL)
    return;


  *migration = NULL;
}

SocketQUICMigration_Result
SocketQUICMigration_init_path (SocketQUICMigration_T *migration,
                               const struct sockaddr_storage *local_addr,
                               const struct sockaddr_storage *peer_addr,
                               const SocketQUICConnectionID_T *cid)
{
  SocketQUICPath_T *path;

  if (migration == NULL || local_addr == NULL || peer_addr == NULL
      || cid == NULL)
    return QUIC_MIGRATION_ERROR_NULL;

  if (migration->path_count >= QUIC_MIGRATION_MAX_PATHS)
    return QUIC_MIGRATION_ERROR_PATH_LIMIT;


  path = &migration->paths[0];
  memset (path, 0, sizeof (*path));


  memcpy (&path->local_addr, local_addr, sizeof (path->local_addr));
  memcpy (&path->peer_addr, peer_addr, sizeof (path->peer_addr));


  SocketQUICConnectionID_copy (&path->cid, cid);


  path->state = QUIC_PATH_VALIDATED;


  path->cwnd = QUIC_INITIAL_CWND;
  path->ssthresh = QUIC_MAX_CWND;
  path->bytes_in_flight = 0;
  path->rtt_us = QUIC_INITIAL_RTT_US;

  migration->path_count = 1;
  migration->active_path_index = 0;

  return QUIC_MIGRATION_OK;
}

const SocketQUICPath_T *
SocketQUICMigration_get_active_path (const SocketQUICMigration_T *migration)
{
  if (migration == NULL || migration->path_count == 0)
    return NULL;

  if (migration->active_path_index >= migration->path_count)
    return NULL;

  return &migration->paths[migration->active_path_index];
}

SocketQUICPath_T *
SocketQUICMigration_find_path (SocketQUICMigration_T *migration,
                               const struct sockaddr_storage *peer_addr)
{
  size_t i;

  if (migration == NULL || peer_addr == NULL)
    return NULL;

  for (i = 0; i < migration->path_count; i++)
    {
      if (sockaddr_equal (&migration->paths[i].peer_addr, peer_addr))
        return &migration->paths[i];
    }

  return NULL;
}

SocketQUICMigration_Result
SocketQUICMigration_probe_path (SocketQUICMigration_T *migration,
                                const struct sockaddr_storage *peer_addr)
{
  SocketQUICPath_T *path;
  SocketQUICPath_T *new_path;
  uint64_t current_time_ms;

  if (migration == NULL || peer_addr == NULL)
    return QUIC_MIGRATION_ERROR_NULL;


  path = SocketQUICMigration_find_path (migration, peer_addr);

  if (path == NULL)
    {
      new_path = allocate_path_slot (migration);
      if (new_path == NULL)
        return QUIC_MIGRATION_ERROR_PATH_LIMIT;

      path = new_path;
      memset (path, 0, sizeof (*path));
      memcpy (&path->peer_addr, peer_addr, sizeof (path->peer_addr));


      const SocketQUICPath_T *active
          = SocketQUICMigration_get_active_path (migration);
      if (active != NULL)
        memcpy (
            &path->local_addr, &active->local_addr, sizeof (path->local_addr));

      migration->path_count++;
    }


  if (SocketCrypto_random_bytes (path->challenge, QUIC_PATH_CHALLENGE_SIZE)
      != 0)
    return QUIC_MIGRATION_ERROR_RANDOM;


  path->state = QUIC_PATH_VALIDATING;
  path->challenge_count = 1;


  current_time_ms = Socket_get_monotonic_ms ();
  path->challenge_sent_time = current_time_ms;


  if (path->cwnd == 0)
    {
      path->cwnd = QUIC_INITIAL_CWND;
      path->ssthresh = QUIC_MAX_CWND;
      path->rtt_us = QUIC_INITIAL_RTT_US;
    }


  return QUIC_MIGRATION_OK;
}

SocketQUICMigration_Result
SocketQUICMigration_handle_path_response (SocketQUICMigration_T *migration,
                                          const uint8_t response_data[8])
{
  SocketQUICPath_T *path;

  if (migration == NULL || response_data == NULL)
    return QUIC_MIGRATION_ERROR_NULL;


  path = find_path_by_challenge (migration, response_data);
  if (path == NULL)
    return QUIC_MIGRATION_ERROR_INVALID_STATE;


  if (path->state != QUIC_PATH_VALIDATING)
    return QUIC_MIGRATION_ERROR_INVALID_STATE;


  path->state = QUIC_PATH_VALIDATED;


  if (migration->migration_in_progress)
    {
      size_t path_index = find_path_index (migration, path);
      if (path_index < migration->path_count)
        {
          migration->target_path_index = path_index;
        }
    }

  return QUIC_MIGRATION_OK;
}

SocketQUICMigration_Result
SocketQUICMigration_handle_path_challenge (SocketQUICMigration_T *migration,
                                           const uint8_t challenge_data[8],
                                           uint8_t response_out[8])
{
  if (migration == NULL || challenge_data == NULL || response_out == NULL)
    return QUIC_MIGRATION_ERROR_NULL;


  memcpy (response_out, challenge_data, QUIC_PATH_CHALLENGE_SIZE);

  return QUIC_MIGRATION_OK;
}

int
SocketQUICMigration_check_timeouts (SocketQUICMigration_T *migration,
                                    uint64_t current_time_ms)
{
  size_t i;
  int timeout_count = 0;
  uint64_t elapsed;

  if (migration == NULL)
    return 0;

  for (i = 0; i < migration->path_count; i++)
    {
      SocketQUICPath_T *path = &migration->paths[i];

      if (path->state != QUIC_PATH_VALIDATING)
        continue;

      elapsed = current_time_ms - path->challenge_sent_time;


      if (elapsed < QUIC_PATH_VALIDATION_TIMEOUT_MS)
        continue;


      if (path->challenge_count >= QUIC_PATH_MAX_CHALLENGES)
        {
          path->state = QUIC_PATH_FAILED;
          timeout_count++;
          continue;
        }


      path->challenge_count++;
      path->challenge_sent_time = current_time_ms;

      if (SocketCrypto_random_bytes (path->challenge, QUIC_PATH_CHALLENGE_SIZE)
          != 0)
        {
          path->state = QUIC_PATH_FAILED;
          timeout_count++;
          continue;
        }
    }

  return timeout_count;
}

SocketQUICMigration_Result
SocketQUICMigration_initiate (SocketQUICMigration_T *migration,
                              SocketQUICPath_T *new_path)
{
  const SocketQUICPath_T *old_path;
  SocketQUICConnectionID_T new_cid;
  size_t new_path_index;

  if (migration == NULL || new_path == NULL)
    return QUIC_MIGRATION_ERROR_NULL;


  if (!SocketQUICMigration_can_migrate (migration))
    return QUIC_MIGRATION_ERROR_NOT_ALLOWED;


  if (new_path->state != QUIC_PATH_VALIDATED)
    return QUIC_MIGRATION_ERROR_INVALID_STATE;


  old_path = SocketQUICMigration_get_active_path (migration);


  if (SocketQUICConnectionID_generate (&new_cid, 8) != QUIC_CONNID_OK)
    return QUIC_MIGRATION_ERROR_NO_CID;

  new_cid.sequence = old_path ? old_path->cid.sequence + 1 : 1;


  SocketQUICConnectionID_copy (&new_path->cid, &new_cid);


  SocketQUICMigration_reset_congestion (new_path, old_path);


  new_path_index = find_path_index (migration, new_path);

  if (new_path_index >= migration->path_count)
    return QUIC_MIGRATION_ERROR_INVALID_STATE;


  migration->active_path_index = new_path_index;
  migration->migration_in_progress = 0;


  if (migration->connection != NULL)
    {
      SocketQUICConnection_update_dcid (migration->connection, &new_cid);
    }

  return QUIC_MIGRATION_OK;
}

SocketQUICMigration_Result
SocketQUICMigration_handle_peer_address_change (
    SocketQUICMigration_T *migration,
    const struct sockaddr_storage *peer_addr,
    uint64_t current_time_ms)
{
  const SocketQUICPath_T *active_path;
  uint64_t time_since_last_change;

  if (migration == NULL || peer_addr == NULL)
    return QUIC_MIGRATION_ERROR_NULL;

  active_path = SocketQUICMigration_get_active_path (migration);
  if (active_path == NULL)
    return QUIC_MIGRATION_ERROR_INVALID_STATE;


  if (sockaddr_equal (&active_path->peer_addr, peer_addr))
    return QUIC_MIGRATION_OK;


  time_since_last_change
      = current_time_ms - migration->last_peer_addr_change_time;


  if (time_since_last_change < QUIC_NAT_REBIND_WINDOW_MS)
    {
      migration->nat_rebinding_detected = 1;


      return SocketQUICMigration_probe_path (migration, peer_addr);
    }


  migration->last_peer_addr_change_time = current_time_ms;


  return SocketQUICMigration_probe_path (migration, peer_addr);
}

void
SocketQUICMigration_reset_congestion (SocketQUICPath_T *new_path,
                                      const SocketQUICPath_T *old_path)
{
  if (new_path == NULL)
    return;


  new_path->cwnd = QUIC_INITIAL_CWND;
  new_path->ssthresh = QUIC_MAX_CWND;
  new_path->bytes_in_flight = 0;


  if (old_path != NULL && old_path->rtt_us > 0)
    {
      new_path->rtt_us = old_path->rtt_us;
    }
  else
    {
      new_path->rtt_us = QUIC_INITIAL_RTT_US;
    }


  new_path->packets_sent = 0;
  new_path->packets_received = 0;
  new_path->bytes_sent = 0;
  new_path->bytes_received = 0;
}

void
SocketQUICMigration_update_rtt (SocketQUICPath_T *path, uint64_t rtt_us)
{
  if (path == NULL)
    return;


  if (path->rtt_us == 0)
    {
      path->rtt_us = rtt_us;
    }
  else
    {
      path->rtt_us = (QUIC_RTT_SMOOTH_WEIGHT * path->rtt_us + rtt_us)
                     / QUIC_RTT_SMOOTH_DENOM;
    }
}

int
SocketQUICMigration_can_migrate (const SocketQUICMigration_T *migration)
{
  if (migration == NULL)
    return 0;


  if (migration->role == QUIC_MIGRATION_ROLE_RESPONDER)
    return 0;


  if (migration->connection == NULL)
    return 0;


  return 1;
}

const char *
SocketQUICMigration_state_string (SocketQUICPath_State state)
{
  switch (state)
    {
    case QUIC_PATH_UNKNOWN:
      return "UNKNOWN";
    case QUIC_PATH_VALIDATING:
      return "VALIDATING";
    case QUIC_PATH_VALIDATED:
      return "VALIDATED";
    case QUIC_PATH_FAILED:
      return "FAILED";
    case QUIC_PATH_ABANDONED:
      return "ABANDONED";
    default:
      return "INVALID";
    }
}

const char *
SocketQUICMigration_result_string (SocketQUICMigration_Result result)
{
  switch (result)
    {
    case QUIC_MIGRATION_OK:
      return "OK";
    case QUIC_MIGRATION_ERROR_NULL:
      return "NULL pointer";
    case QUIC_MIGRATION_ERROR_INVALID_STATE:
      return "Invalid state";
    case QUIC_MIGRATION_ERROR_NO_CID:
      return "No connection ID available";
    case QUIC_MIGRATION_ERROR_PATH_LIMIT:
      return "Maximum paths exceeded";
    case QUIC_MIGRATION_ERROR_TIMEOUT:
      return "Path validation timeout";
    case QUIC_MIGRATION_ERROR_NOT_ALLOWED:
      return "Migration not allowed";
    case QUIC_MIGRATION_ERROR_RANDOM:
      return "Random generation failed";
    case QUIC_MIGRATION_ERROR_MEMORY:
      return "Memory allocation failed";
    default:
      return "Unknown error";
    }
}

int
SocketQUICMigration_path_to_string (const SocketQUICPath_T *path,
                                    char *buf,
                                    size_t size)
{
  char local_str[QUIC_SOCKADDR_STRING_MAX];
  char peer_str[QUIC_SOCKADDR_STRING_MAX];
  char cid_str[QUIC_SOCKADDR_STRING_MAX];
  int written;

  if (path == NULL || buf == NULL || size == 0)
    return -1;

  if (sockaddr_to_string (&path->local_addr, local_str, sizeof (local_str))
      != 0)
    return -1;
  if (sockaddr_to_string (&path->peer_addr, peer_str, sizeof (peer_str)) != 0)
    return -1;
  SocketQUICConnectionID_to_hex (&path->cid, cid_str, sizeof (cid_str));

  written = snprintf (buf,
                      size,
                      "Path[%s -> %s, CID=%s, state=%s, cwnd=%lu, "
                      "rtt=%lu us]",
                      local_str,
                      peer_str,
                      cid_str,
                      SocketQUICMigration_state_string (path->state),
                      (unsigned long)path->cwnd,
                      (unsigned long)path->rtt_us);

  return SOCKET_SNPRINTF_CHECK (written, size);
}


static int
sockaddr_equal (const struct sockaddr_storage *a,
                const struct sockaddr_storage *b)
{
  const struct sockaddr_in *a4, *b4;
  const struct sockaddr_in6 *a6, *b6;

  if (a == NULL || b == NULL)
    return 0;

  if (a->ss_family != b->ss_family)
    return 0;

  if (a->ss_family == AF_INET)
    {
      a4 = (const struct sockaddr_in *)a;
      b4 = (const struct sockaddr_in *)b;

      return (a4->sin_addr.s_addr == b4->sin_addr.s_addr
              && a4->sin_port == b4->sin_port);
    }
  else if (a->ss_family == AF_INET6)
    {
      a6 = (const struct sockaddr_in6 *)a;
      b6 = (const struct sockaddr_in6 *)b;

      return (memcmp (&a6->sin6_addr, &b6->sin6_addr, sizeof (a6->sin6_addr))
                  == 0
              && a6->sin6_port == b6->sin6_port);
    }

  return 0;
}


static int
format_ipv4_address (const struct sockaddr_in *addr4, char *buf, size_t size)
{
  char ip[INET_ADDRSTRLEN];
  int written;

  if (inet_ntop (AF_INET, &addr4->sin_addr, ip, sizeof (ip)) == NULL)
    {
      written = snprintf (buf, size, "invalid:0");
      return (written < 0 || (size_t)written >= size) ? -1 : 0;
    }
  written = snprintf (buf, size, "%s:%u", ip, ntohs (addr4->sin_port));
  return (written < 0 || (size_t)written >= size) ? -1 : 0;
}


static int
format_ipv6_address (const struct sockaddr_in6 *addr6, char *buf, size_t size)
{
  char ip[INET6_ADDRSTRLEN];
  int written;

  if (inet_ntop (AF_INET6, &addr6->sin6_addr, ip, sizeof (ip)) == NULL)
    {
      written = snprintf (buf, size, "[invalid]:0");
      return (written < 0 || (size_t)written >= size) ? -1 : 0;
    }
  written = snprintf (buf, size, "[%s]:%u", ip, ntohs (addr6->sin6_port));
  return (written < 0 || (size_t)written >= size) ? -1 : 0;
}


static int
sockaddr_to_string (const struct sockaddr_storage *addr, char *buf, size_t size)
{
  int written;

  if (addr == NULL || buf == NULL || size == 0)
    {
      if (buf != NULL && size > 0)
        buf[0] = '\0';
      return -1;
    }

  if (addr->ss_family == AF_INET)
    return format_ipv4_address ((const struct sockaddr_in *)addr, buf, size);
  else if (addr->ss_family == AF_INET6)
    return format_ipv6_address ((const struct sockaddr_in6 *)addr, buf, size);
  else
    {
      written = snprintf (buf, size, "unknown");
      return (written < 0 || (size_t)written >= size) ? -1 : 0;
    }
}


static SocketQUICPath_T *
find_path_by_challenge (SocketQUICMigration_T *migration,
                        const uint8_t challenge[8])
{
  size_t i;

  if (migration == NULL || challenge == NULL)
    return NULL;

  for (i = 0; i < migration->path_count; i++)
    {
      if (SocketCrypto_secure_compare (migration->paths[i].challenge,
                                       challenge,
                                       QUIC_PATH_CHALLENGE_SIZE)
          == 0)
        {
          return &migration->paths[i];
        }
    }

  return NULL;
}


static SocketQUICPath_T *
allocate_path_slot (SocketQUICMigration_T *migration)
{
  size_t i;

  if (migration == NULL)
    return NULL;


  for (i = 0; i < migration->path_count; i++)
    {
      if (migration->paths[i].state == QUIC_PATH_FAILED
          || migration->paths[i].state == QUIC_PATH_ABANDONED)
        {
          return &migration->paths[i];
        }
    }


  if (migration->path_count < QUIC_MIGRATION_MAX_PATHS)
    {
      return &migration->paths[migration->path_count];
    }

  return NULL;
}


static size_t
find_path_index (const SocketQUICMigration_T *migration,
                 const SocketQUICPath_T *path)
{
  size_t i;

  if (migration == NULL || path == NULL)
    return migration ? migration->path_count : 0;

  for (i = 0; i < migration->path_count; i++)
    {
      if (&migration->paths[i] == path)
        return i;
    }

  return migration->path_count;
}
