/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETHTTP3_SERVER_INCLUDED
#define SOCKETHTTP3_SERVER_INCLUDED

#ifdef SOCKET_HAS_TLS

#include <stddef.h>
#include <stdint.h>

#include "core/Arena.h"
#include "http/SocketHTTP.h"
#include "http/SocketHTTP3.h"
#include "http/SocketHTTP3-frame.h"
#include "http/SocketHTTP3-request.h"


typedef struct
{
  const char *bind_addr;
  int port;
  uint64_t idle_timeout_ms;
  uint64_t initial_max_streams_bidi;
  uint64_t max_stream_data;
  SocketHTTP3_Settings h3_settings;
  const char *cert_file;
  const char *key_file;
  size_t max_connections;
  size_t max_header_size;
} SocketHTTP3_ServerConfig;


typedef struct SocketHTTP3_Server *SocketHTTP3_Server_T;


typedef void (*SocketHTTP3_RequestHandler) (SocketHTTP3_Request_T req,
                                            const SocketHTTP_Headers_T headers,
                                            void *userdata);


void SocketHTTP3_ServerConfig_defaults (SocketHTTP3_ServerConfig *config);


SocketHTTP3_Server_T
SocketHTTP3_Server_new (Arena_T arena, const SocketHTTP3_ServerConfig *config);


void SocketHTTP3_Server_on_request (SocketHTTP3_Server_T server,
                                    SocketHTTP3_RequestHandler handler,
                                    void *userdata);


int SocketHTTP3_Server_start (SocketHTTP3_Server_T server);


int SocketHTTP3_Server_poll (SocketHTTP3_Server_T server, int timeout_ms);


int SocketHTTP3_Server_shutdown (SocketHTTP3_Server_T server);


void SocketHTTP3_Server_close (SocketHTTP3_Server_T server);


size_t SocketHTTP3_Server_active_connections (SocketHTTP3_Server_T server);

#endif

#endif
