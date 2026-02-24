/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETHTTP3_PUSH_INCLUDED
#define SOCKETHTTP3_PUSH_INCLUDED

#ifdef SOCKET_HAS_H3_PUSH

#include <stddef.h>
#include <stdint.h>

#include "http/SocketHTTP.h"
#include "http/SocketHTTP3.h"
#include "http/SocketHTTP3-request.h"


typedef void (*SocketHTTP3_PushCallback) (SocketHTTP3_Conn_T conn,
                                          uint64_t push_id,
                                          SocketHTTP_Headers_T promised_headers,
                                          void *userdata);


int SocketHTTP3_Conn_allocate_push_id (SocketHTTP3_Conn_T conn,
                                       uint64_t *out_push_id);


int SocketHTTP3_Conn_send_push_promise (SocketHTTP3_Conn_T conn,
                                        uint64_t request_stream_id,
                                        uint64_t push_id,
                                        const SocketHTTP_Headers_T headers);


SocketHTTP3_Request_T
SocketHTTP3_Conn_open_push_stream (SocketHTTP3_Conn_T conn, uint64_t push_id);


void SocketHTTP3_Conn_on_push (SocketHTTP3_Conn_T conn,
                               SocketHTTP3_PushCallback cb,
                               void *userdata);


int SocketHTTP3_Conn_send_max_push_id (SocketHTTP3_Conn_T conn,
                                       uint64_t max_push_id);


int SocketHTTP3_Conn_cancel_push (SocketHTTP3_Conn_T conn, uint64_t push_id);

#endif

#endif
