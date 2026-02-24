/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "http/qpack/SocketQPACK.h"

#include <string.h>


struct SocketQPACK_Config
{
  Arena_T arena;
  SocketQPACK_Settings local;
  SocketQPACK_Settings peer;
  SocketQPACK_Settings stored_0rtt;
  bool peer_received;
  bool has_0rtt;
};

SocketQPACK_Result
SocketQPACK_settings_defaults (SocketQPACK_Settings *settings)
{
  if (settings == NULL)
    return QPACK_ERR_NULL_PARAM;


  settings->max_table_capacity = 0;
  settings->blocked_streams = 0;

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_settings_validate (const SocketQPACK_Settings *settings)
{
  if (settings == NULL)
    return QPACK_ERR_NULL_PARAM;


  return QPACK_OK;
}

SocketQPACK_Config_T
SocketQPACK_Config_new (Arena_T arena)
{
  SocketQPACK_Config_T config;

  if (arena == NULL)
    return NULL;

  config = ALLOC (arena, sizeof (*config));
  if (config == NULL)
    return NULL;

  config->arena = arena;


  config->local.max_table_capacity = 0;
  config->local.blocked_streams = 0;


  config->peer.max_table_capacity = 0;
  config->peer.blocked_streams = 0;
  config->peer_received = false;


  config->stored_0rtt.max_table_capacity = 0;
  config->stored_0rtt.blocked_streams = 0;
  config->has_0rtt = false;

  return config;
}

SocketQPACK_Result
SocketQPACK_Config_set_local (SocketQPACK_Config_T config,
                              const SocketQPACK_Settings *settings)
{
  if (config == NULL || settings == NULL)
    return QPACK_ERR_NULL_PARAM;

  config->local = *settings;

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_Config_get_local (SocketQPACK_Config_T config,
                              SocketQPACK_Settings *settings)
{
  if (config == NULL || settings == NULL)
    return QPACK_ERR_NULL_PARAM;

  *settings = config->local;

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_Config_apply_peer (SocketQPACK_Config_T config,
                               const SocketQPACK_Settings *settings)
{
  SocketQPACK_Result result;

  if (config == NULL || settings == NULL)
    return QPACK_ERR_NULL_PARAM;


  result = SocketQPACK_settings_validate (settings);
  if (result != QPACK_OK)
    return result;

  config->peer = *settings;
  config->peer_received = true;

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_Config_get_peer (SocketQPACK_Config_T config,
                             SocketQPACK_Settings *settings)
{
  if (config == NULL || settings == NULL)
    return QPACK_ERR_NULL_PARAM;

  if (!config->peer_received)
    return QPACK_ERR_INTERNAL;

  *settings = config->peer;

  return QPACK_OK;
}

bool
SocketQPACK_Config_has_peer_settings (SocketQPACK_Config_T config)
{
  if (config == NULL)
    return false;

  return config->peer_received;
}

SocketQPACK_Result
SocketQPACK_Config_store_for_0rtt (SocketQPACK_Config_T config,
                                   const SocketQPACK_Settings *settings)
{
  if (config == NULL || settings == NULL)
    return QPACK_ERR_NULL_PARAM;

  config->stored_0rtt = *settings;
  config->has_0rtt = true;

  return QPACK_OK;
}

bool
SocketQPACK_Config_has_0rtt_settings (SocketQPACK_Config_T config)
{
  if (config == NULL)
    return false;

  return config->has_0rtt;
}

SocketQPACK_Result
SocketQPACK_Config_get_0rtt (SocketQPACK_Config_T config,
                             SocketQPACK_Settings *settings)
{
  if (config == NULL || settings == NULL)
    return QPACK_ERR_NULL_PARAM;

  if (!config->has_0rtt)
    return QPACK_ERR_INTERNAL;

  *settings = config->stored_0rtt;

  return QPACK_OK;
}

SocketQPACK_Result
SocketQPACK_Config_validate_0rtt (SocketQPACK_Config_T config,
                                  const SocketQPACK_Settings *peer_settings)
{
  if (config == NULL || peer_settings == NULL)
    return QPACK_ERR_NULL_PARAM;


  if (!config->has_0rtt)
    return QPACK_OK;


  if (config->stored_0rtt.max_table_capacity > 0)
    {
      if (peer_settings->max_table_capacity
          != config->stored_0rtt.max_table_capacity)
        {
          return QPACK_ERR_0RTT_MISMATCH;
        }
    }


  return QPACK_OK;
}

const char *
SocketQPACK_settings_id_string (uint64_t setting_id)
{
  switch (setting_id)
    {
    case SETTINGS_QPACK_MAX_TABLE_CAPACITY:
      return "SETTINGS_QPACK_MAX_TABLE_CAPACITY";
    case SETTINGS_QPACK_BLOCKED_STREAMS:
      return "SETTINGS_QPACK_BLOCKED_STREAMS";
    default:
      return "UNKNOWN";
    }
}
