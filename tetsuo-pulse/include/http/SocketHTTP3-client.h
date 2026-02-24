/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETHTTP3_CLIENT_INCLUDED
#define SOCKETHTTP3_CLIENT_INCLUDED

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
  uint64_t idle_timeout_ms;
  uint64_t max_stream_data;
  uint64_t initial_max_streams_bidi;


  SocketHTTP3_Settings h3_settings;


  const char *ca_file;
  int verify_peer;


  uint32_t connect_timeout_ms;
  uint32_t request_timeout_ms;
} SocketHTTP3_ClientConfig;


typedef struct SocketHTTP3_Client *SocketHTTP3_Client_T;


void SocketHTTP3_ClientConfig_defaults (SocketHTTP3_ClientConfig *config);


SocketHTTP3_Client_T
SocketHTTP3_Client_new (Arena_T arena, const SocketHTTP3_ClientConfig *config);


int SocketHTTP3_Client_connect (SocketHTTP3_Client_T client,
                                const char *host,
                                int port);


int SocketHTTP3_Client_close (SocketHTTP3_Client_T client);


int SocketHTTP3_Client_request (SocketHTTP3_Client_T client,
                                SocketHTTP_Method method,
                                const char *path,
                                const SocketHTTP_Headers_T headers,
                                const void *body,
                                size_t body_len,
                                SocketHTTP_Headers_T *resp_headers,
                                int *status_code,
                                void **resp_body,
                                size_t *resp_body_len);


SocketHTTP3_Request_T
SocketHTTP3_Client_new_request (SocketHTTP3_Client_T client);


int SocketHTTP3_Client_flush (SocketHTTP3_Client_T client);


int SocketHTTP3_Client_poll (SocketHTTP3_Client_T client, int timeout_ms);


SocketHTTP3_Conn_T SocketHTTP3_Client_conn (SocketHTTP3_Client_T client);


int SocketHTTP3_Client_is_connected (SocketHTTP3_Client_T client);


uint16_t SocketHTTP3_parse_alt_svc (const char *alt_svc_value,
                                    char *host_out,
                                    size_t host_len);

#endif

#endif
