/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICSTREAM_INCLUDED
#define SOCKETQUICSTREAM_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "core/Arena.h"
#include "core/Except.h"


#define QUIC_STREAM_INITIATOR_MASK 0x01


#define QUIC_STREAM_DIRECTION_MASK 0x02


#define QUIC_STREAM_ID_MAX ((uint64_t)4611686018427387903ULL)


#define QUIC_STREAM_TYPE_MASK 0x03


#define QUIC_STREAM_TYPE_BITS 2


typedef enum
{
  QUIC_STREAM_BIDI_CLIENT = 0x0,
  QUIC_STREAM_BIDI_SERVER = 0x1,
  QUIC_STREAM_UNI_CLIENT = 0x2,
  QUIC_STREAM_UNI_SERVER = 0x3
} SocketQUICStreamType;


typedef enum
{

  QUIC_STREAM_STATE_READY = 0,
  QUIC_STREAM_STATE_SEND,
  QUIC_STREAM_STATE_DATA_SENT,
  QUIC_STREAM_STATE_RESET_SENT,
  QUIC_STREAM_STATE_DATA_RECVD,
  QUIC_STREAM_STATE_RESET_RECVD,


  QUIC_STREAM_STATE_RECV,
  QUIC_STREAM_STATE_SIZE_KNOWN,
  QUIC_STREAM_STATE_DATA_READ,
  QUIC_STREAM_STATE_RESET_READ
} SocketQUICStreamState;


typedef enum
{
  QUIC_STREAM_OK = 0,
  QUIC_STREAM_ERROR_NULL,
  QUIC_STREAM_ERROR_INVALID_ID,
  QUIC_STREAM_ERROR_INVALID_TYPE,
  QUIC_STREAM_ERROR_WRONG_ROLE,
  QUIC_STREAM_ERROR_STATE,
  QUIC_STREAM_ERROR_LIMIT
} SocketQUICStream_Result;


typedef enum
{

  QUIC_STREAM_EVENT_SEND_DATA,
  QUIC_STREAM_EVENT_SEND_FIN,
  QUIC_STREAM_EVENT_ALL_DATA_ACKED,
  QUIC_STREAM_EVENT_SEND_RESET,
  QUIC_STREAM_EVENT_RESET_ACKED,


  QUIC_STREAM_EVENT_RECV_DATA,
  QUIC_STREAM_EVENT_RECV_FIN,
  QUIC_STREAM_EVENT_ALL_DATA_RECVD,
  QUIC_STREAM_EVENT_APP_READ_DATA,
  QUIC_STREAM_EVENT_RECV_RESET,
  QUIC_STREAM_EVENT_APP_READ_RESET,


  QUIC_STREAM_EVENT_RECV_STOP_SENDING,

  QUIC_STREAM_EVENT_MAX = QUIC_STREAM_EVENT_RECV_STOP_SENDING

} SocketQUICStreamEvent;


typedef struct SocketQUICStream *SocketQUICStream_T;


struct SocketQUICStream
{
  uint64_t id;
  SocketQUICStreamType type;


  SocketQUICStreamState send_state;
  SocketQUICStreamState recv_state;
  SocketQUICStreamState state;


  uint64_t max_data;
  uint64_t data_sent;
  uint64_t data_received;
  uint64_t final_size;


  unsigned int is_local : 1;
  unsigned int fin_sent : 1;
  unsigned int fin_received : 1;
  unsigned int reset_sent : 1;
  unsigned int reset_received : 1;
};


extern int SocketQUICStream_is_client_initiated (uint64_t stream_id);


extern int SocketQUICStream_is_server_initiated (uint64_t stream_id);


extern int SocketQUICStream_is_bidirectional (uint64_t stream_id);


extern int SocketQUICStream_is_unidirectional (uint64_t stream_id);


extern SocketQUICStreamType SocketQUICStream_type (uint64_t stream_id);


extern int SocketQUICStream_is_valid_id (uint64_t stream_id);


extern uint64_t SocketQUICStream_next_id (uint64_t stream_id);


extern uint64_t SocketQUICStream_first_id (SocketQUICStreamType type);


extern uint64_t SocketQUICStream_sequence (uint64_t stream_id);


extern SocketQUICStream_T
SocketQUICStream_new (Arena_T arena, uint64_t stream_id);


extern SocketQUICStream_Result
SocketQUICStream_init (SocketQUICStream_T stream, uint64_t stream_id);


extern SocketQUICStream_Result
SocketQUICStream_reset (SocketQUICStream_T stream);


extern uint64_t SocketQUICStream_get_id (const SocketQUICStream_T stream);


extern SocketQUICStreamType
SocketQUICStream_get_type (const SocketQUICStream_T stream);


extern SocketQUICStreamState
SocketQUICStream_get_state (const SocketQUICStream_T stream);


extern int SocketQUICStream_is_local (const SocketQUICStream_T stream);


extern SocketQUICStreamState
SocketQUICStream_get_send_state (const SocketQUICStream_T stream);


extern SocketQUICStreamState
SocketQUICStream_get_recv_state (const SocketQUICStream_T stream);


extern SocketQUICStream_Result
SocketQUICStream_transition_send (SocketQUICStream_T stream,
                                  SocketQUICStreamEvent event);


extern SocketQUICStream_Result
SocketQUICStream_transition_recv (SocketQUICStream_T stream,
                                  SocketQUICStreamEvent event);


extern const char *SocketQUICStream_type_string (SocketQUICStreamType type);


extern const char *SocketQUICStream_state_string (SocketQUICStreamState state);


extern const char *
SocketQUICStream_result_string (SocketQUICStream_Result result);


extern const char *SocketQUICStream_event_string (SocketQUICStreamEvent event);


#endif
