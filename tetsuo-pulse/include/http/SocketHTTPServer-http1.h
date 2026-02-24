/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETHTTPSERVER_HTTP1_INCLUDED
#define SOCKETHTTPSERVER_HTTP1_INCLUDED

#include "core/Arena.h"
#include "http/SocketHTTPServer.h"


typedef struct ServerConnection ServerConnection;


int server_handle_parsed_request (SocketHTTPServer_T server,
                                  ServerConnection *conn);


int server_try_h2c_upgrade (SocketHTTPServer_T server, ServerConnection *conn);


int server_header_has_token_ci (const char *value, const char *token);


int server_decode_http2_settings (Arena_T arena,
                                  const char *b64url,
                                  unsigned char **out,
                                  size_t *out_len);


int should_copy_header_to_h2 (const char *name, const char *value);


int server_process_streaming_body (SocketHTTPServer_T server,
                                   ServerConnection *conn,
                                   const void *input,
                                   size_t input_len);


int
server_process_body_reading (SocketHTTPServer_T server, ServerConnection *conn);

#endif
