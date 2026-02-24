/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETHTTP3_INCLUDED
#define SOCKETHTTP3_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "core/Arena.h"
#include "http/SocketHTTP3-frame.h"


struct SocketHTTP3_Request;


typedef enum
{
  H3_CONN_STATE_IDLE,
  H3_CONN_STATE_OPEN,
  H3_CONN_STATE_GOAWAY_SENT,
  H3_CONN_STATE_GOAWAY_RECV,
  H3_CONN_STATE_CLOSING,
  H3_CONN_STATE_CLOSED
} SocketHTTP3_ConnState;


typedef enum
{
  H3_ROLE_CLIENT,
  H3_ROLE_SERVER
} SocketHTTP3_Role;


typedef struct
{
  SocketHTTP3_Role role;
  SocketHTTP3_Settings local_settings;
} SocketHTTP3_ConnConfig;


typedef struct
{
  uint64_t stream_id;
  const uint8_t *data;
  size_t len;
} SocketHTTP3_Output;


typedef struct SocketHTTP3_Conn *SocketHTTP3_Conn_T;


void SocketHTTP3_ConnConfig_defaults (SocketHTTP3_ConnConfig *config,
                                      SocketHTTP3_Role role);


SocketHTTP3_Conn_T SocketHTTP3_Conn_new (Arena_T arena,
                                         void *quic,
                                         const SocketHTTP3_ConnConfig *config);


int SocketHTTP3_Conn_init (SocketHTTP3_Conn_T conn);


int SocketHTTP3_Conn_feed_stream (SocketHTTP3_Conn_T conn,
                                  uint64_t stream_id,
                                  const uint8_t *data,
                                  size_t len,
                                  int fin);


int SocketHTTP3_Conn_shutdown (SocketHTTP3_Conn_T conn, uint64_t last_id);


int SocketHTTP3_Conn_close (SocketHTTP3_Conn_T conn, uint64_t error_code);


SocketHTTP3_ConnState SocketHTTP3_Conn_state (SocketHTTP3_Conn_T conn);


const SocketHTTP3_Settings *
SocketHTTP3_Conn_peer_settings (SocketHTTP3_Conn_T conn);


const SocketHTTP3_Output *
SocketHTTP3_Conn_get_output (SocketHTTP3_Conn_T conn, size_t index);


size_t SocketHTTP3_Conn_output_count (SocketHTTP3_Conn_T conn);


void SocketHTTP3_Conn_drain_output (SocketHTTP3_Conn_T conn);


const char *SocketHTTP3_Conn_state_name (SocketHTTP3_ConnState state);


typedef void (*SocketHTTP3_RequestReadyCB) (SocketHTTP3_Conn_T conn,
                                            struct SocketHTTP3_Request *req,
                                            void *userdata);


void SocketHTTP3_Conn_set_request_callback (SocketHTTP3_Conn_T conn,
                                            SocketHTTP3_RequestReadyCB cb,
                                            void *userdata);

#endif
