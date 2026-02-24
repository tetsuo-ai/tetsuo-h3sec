/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETHTTP3_REQUEST_INCLUDED
#define SOCKETHTTP3_REQUEST_INCLUDED

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "http/SocketHTTP.h"
#include "http/SocketHTTP3.h"


typedef enum
{
  H3_REQ_SEND_IDLE,
  H3_REQ_SEND_HEADERS_SENT,
  H3_REQ_SEND_BODY_SENT,
  H3_REQ_SEND_TRAILERS_SENT,
  H3_REQ_SEND_DONE
} SocketHTTP3_ReqSendState;


typedef enum
{
  H3_REQ_RECV_IDLE,
  H3_REQ_RECV_HEADERS_RECEIVED,
  H3_REQ_RECV_BODY_RECEIVING,
  H3_REQ_RECV_COMPLETE
} SocketHTTP3_ReqRecvState;


typedef struct SocketHTTP3_Request *SocketHTTP3_Request_T;


SocketHTTP3_Request_T SocketHTTP3_Request_new (SocketHTTP3_Conn_T conn);


SocketHTTP3_Request_T
SocketHTTP3_Request_new_incoming (SocketHTTP3_Conn_T conn, uint64_t stream_id);


int SocketHTTP3_Request_send_headers (SocketHTTP3_Request_T req,
                                      const SocketHTTP_Headers_T headers,
                                      int end_stream);


int SocketHTTP3_Request_send_data (SocketHTTP3_Request_T req,
                                   const void *data,
                                   size_t len,
                                   int end_stream);


int SocketHTTP3_Request_send_trailers (SocketHTTP3_Request_T req,
                                       const SocketHTTP_Headers_T trailers);


int SocketHTTP3_Request_recv_headers (SocketHTTP3_Request_T req,
                                      SocketHTTP_Headers_T *headers,
                                      int *status_code);


int SocketHTTP3_Request_recv_trailers (SocketHTTP3_Request_T req,
                                       SocketHTTP_Headers_T *trailers);


ssize_t SocketHTTP3_Request_recv_data (SocketHTTP3_Request_T req,
                                       void *buf,
                                       size_t buflen,
                                       int *end_stream);


int SocketHTTP3_Request_cancel (SocketHTTP3_Request_T req);


uint64_t SocketHTTP3_Request_stream_id (SocketHTTP3_Request_T req);


SocketHTTP3_ReqSendState
SocketHTTP3_Request_send_state (SocketHTTP3_Request_T req);


SocketHTTP3_ReqRecvState
SocketHTTP3_Request_recv_state (SocketHTTP3_Request_T req);


int SocketHTTP3_validate_request_headers (const SocketHTTP_Headers_T headers);


int SocketHTTP3_validate_response_headers (const SocketHTTP_Headers_T headers);


int SocketHTTP3_Request_feed (SocketHTTP3_Request_T req,
                              const uint8_t *data,
                              size_t len,
                              int fin);

#ifdef SOCKET_HAS_H3_PUSH


SocketHTTP3_Request_T SocketHTTP3_Request_new_push (SocketHTTP3_Conn_T conn,
                                                    uint64_t stream_id,
                                                    uint64_t push_id);
#endif

#endif
