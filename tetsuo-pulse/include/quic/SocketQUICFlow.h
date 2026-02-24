/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICFLOW_INCLUDED
#define SOCKETQUICFLOW_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "core/Arena.h"
#include "core/Except.h"


#define QUIC_FLOW_DEFAULT_CONN_WINDOW (1024 * 1024)


#define QUIC_FLOW_DEFAULT_STREAM_WINDOW (256 * 1024)


#define QUIC_FLOW_DEFAULT_MAX_STREAMS_BIDI 100


#define QUIC_FLOW_DEFAULT_MAX_STREAMS_UNI 100


#define QUIC_FLOW_MAX_WINDOW ((uint64_t)4611686018427387903ULL)


typedef enum
{
  QUIC_FLOW_OK = 0,
  QUIC_FLOW_ERROR_NULL,
  QUIC_FLOW_ERROR_BLOCKED,
  QUIC_FLOW_ERROR_OVERFLOW,
  QUIC_FLOW_ERROR_INVALID
} SocketQUICFlow_Result;


struct SocketQUICFlowControl
{
  uint64_t send_max_data;
  uint64_t send_consumed;


  uint64_t recv_max_data;
  uint64_t recv_consumed;


  uint64_t max_streams_bidi;
  uint64_t max_streams_uni;
  uint64_t streams_bidi_count;
  uint64_t streams_uni_count;
};


struct SocketQUICFlowStream
{
  uint64_t stream_id;


  uint64_t send_max_data;
  uint64_t send_consumed;


  uint64_t recv_max_data;
  uint64_t recv_consumed;
};


typedef struct SocketQUICFlowControl *SocketQUICFlow_T;


typedef struct SocketQUICFlowStream *SocketQUICFlowStream_T;


extern SocketQUICFlow_T SocketQUICFlow_new (Arena_T arena);


extern SocketQUICFlow_Result SocketQUICFlow_init (SocketQUICFlow_T fc,
                                                  uint64_t recv_max_data,
                                                  uint64_t send_max_data,
                                                  uint64_t max_streams_bidi,
                                                  uint64_t max_streams_uni);


extern int SocketQUICFlow_can_send (const SocketQUICFlow_T fc, size_t bytes);


extern SocketQUICFlow_Result
SocketQUICFlow_consume_send (SocketQUICFlow_T fc, size_t bytes);


extern SocketQUICFlow_Result
SocketQUICFlow_consume_recv (SocketQUICFlow_T fc, size_t bytes);


extern SocketQUICFlow_Result
SocketQUICFlow_update_send_max (SocketQUICFlow_T fc, uint64_t max_data);


extern SocketQUICFlow_Result
SocketQUICFlow_update_recv_max (SocketQUICFlow_T fc, uint64_t max_data);


extern uint64_t SocketQUICFlow_send_window (const SocketQUICFlow_T fc);


extern uint64_t SocketQUICFlow_recv_window (const SocketQUICFlow_T fc);


extern SocketQUICFlowStream_T
SocketQUICFlowStream_new (Arena_T arena, uint64_t stream_id);


extern SocketQUICFlow_Result
SocketQUICFlowStream_init (SocketQUICFlowStream_T fs,
                           uint64_t stream_id,
                           uint64_t recv_max_data,
                           uint64_t send_max_data);


extern int
SocketQUICFlowStream_can_send (const SocketQUICFlowStream_T fs, size_t bytes);


extern SocketQUICFlow_Result
SocketQUICFlowStream_consume_send (SocketQUICFlowStream_T fs, size_t bytes);


extern SocketQUICFlow_Result
SocketQUICFlowStream_consume_recv (SocketQUICFlowStream_T fs, size_t bytes);


extern SocketQUICFlow_Result
SocketQUICFlowStream_update_send_max (SocketQUICFlowStream_T fs,
                                      uint64_t max_data);


extern SocketQUICFlow_Result
SocketQUICFlowStream_update_recv_max (SocketQUICFlowStream_T fs,
                                      uint64_t max_data);


extern uint64_t
SocketQUICFlowStream_send_window (const SocketQUICFlowStream_T fs);


extern uint64_t
SocketQUICFlowStream_recv_window (const SocketQUICFlowStream_T fs);


extern SocketQUICFlow_Result
SocketQUICFlow_update_max_streams_bidi (SocketQUICFlow_T fc,
                                        uint64_t max_streams);


extern SocketQUICFlow_Result
SocketQUICFlow_update_max_streams_uni (SocketQUICFlow_T fc,
                                       uint64_t max_streams);


extern int SocketQUICFlow_can_open_stream_bidi (const SocketQUICFlow_T fc);


extern int SocketQUICFlow_can_open_stream_uni (const SocketQUICFlow_T fc);


extern SocketQUICFlow_Result
SocketQUICFlow_open_stream_bidi (SocketQUICFlow_T fc);


extern SocketQUICFlow_Result
SocketQUICFlow_open_stream_uni (SocketQUICFlow_T fc);


extern SocketQUICFlow_Result
SocketQUICFlow_close_stream_bidi (SocketQUICFlow_T fc);


extern SocketQUICFlow_Result
SocketQUICFlow_close_stream_uni (SocketQUICFlow_T fc);


extern const char *SocketQUICFlow_result_string (SocketQUICFlow_Result result);


#endif
