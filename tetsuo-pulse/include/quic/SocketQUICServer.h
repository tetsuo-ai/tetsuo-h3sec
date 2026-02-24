/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICSERVER_INCLUDED
#define SOCKETQUICSERVER_INCLUDED

#ifdef SOCKET_HAS_TLS

#include <stddef.h>
#include <stdint.h>

#include "core/Arena.h"


typedef struct
{
  const char *bind_addr;
  int port;
  uint64_t idle_timeout_ms;
  uint64_t max_stream_data;
  uint64_t initial_max_data;
  uint64_t initial_max_streams_bidi;
  const char *cert_file;
  const char *key_file;
  const char *alpn;
  size_t max_connections;
} SocketQUICServerConfig;


typedef struct SocketQUICServer *SocketQUICServer_T;


typedef struct QUICServerConn *QUICServerConn_T;


typedef void (*SocketQUICServer_ConnCB) (QUICServerConn_T conn, void *userdata);


typedef void (*SocketQUICServer_StreamCB) (QUICServerConn_T conn,
                                           uint64_t stream_id,
                                           const uint8_t *data,
                                           size_t len,
                                           int fin,
                                           void *userdata);


void SocketQUICServerConfig_defaults (SocketQUICServerConfig *config);


SocketQUICServer_T
SocketQUICServer_new (Arena_T arena, const SocketQUICServerConfig *config);


int SocketQUICServer_listen (SocketQUICServer_T server);


int SocketQUICServer_poll (SocketQUICServer_T server, int timeout_ms);


void SocketQUICServer_close (SocketQUICServer_T server);


void SocketQUICServer_set_callbacks (SocketQUICServer_T server,
                                     SocketQUICServer_ConnCB conn_cb,
                                     SocketQUICServer_StreamCB stream_cb,
                                     void *userdata);


int SocketQUICServer_send_stream (QUICServerConn_T conn,
                                  uint64_t stream_id,
                                  const uint8_t *data,
                                  size_t len,
                                  int fin);


int SocketQUICServer_close_conn (QUICServerConn_T conn, uint64_t error_code);


size_t SocketQUICServer_active_connections (SocketQUICServer_T server);

#endif

#endif
