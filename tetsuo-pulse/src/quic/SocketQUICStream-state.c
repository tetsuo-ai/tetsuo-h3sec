/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICStream.h"

#include "core/SocketUtil.h"

#include <assert.h>
#include <stddef.h>

static const char *event_strings[]
    = { [QUIC_STREAM_EVENT_SEND_DATA] = "SendData",
        [QUIC_STREAM_EVENT_SEND_FIN] = "SendFin",
        [QUIC_STREAM_EVENT_ALL_DATA_ACKED] = "AllDataAcked",
        [QUIC_STREAM_EVENT_SEND_RESET] = "SendReset",
        [QUIC_STREAM_EVENT_RESET_ACKED] = "ResetAcked",
        [QUIC_STREAM_EVENT_RECV_DATA] = "RecvData",
        [QUIC_STREAM_EVENT_RECV_FIN] = "RecvFin",
        [QUIC_STREAM_EVENT_ALL_DATA_RECVD] = "AllDataRecvd",
        [QUIC_STREAM_EVENT_APP_READ_DATA] = "AppReadData",
        [QUIC_STREAM_EVENT_RECV_RESET] = "RecvReset",
        [QUIC_STREAM_EVENT_APP_READ_RESET] = "AppReadReset",
        [QUIC_STREAM_EVENT_RECV_STOP_SENDING] = "RecvStopSending" };

const char *
SocketQUICStream_event_string (SocketQUICStreamEvent event)
{
  if (event < 0 || event > QUIC_STREAM_EVENT_MAX)
    return "Unknown";
  return event_strings[event];
}

SocketQUICStreamState
SocketQUICStream_get_send_state (const SocketQUICStream_T stream)
{
  if (stream == NULL)
    return QUIC_STREAM_STATE_READY;
  return stream->send_state;
}

SocketQUICStreamState
SocketQUICStream_get_recv_state (const SocketQUICStream_T stream)
{
  if (stream == NULL)
    return QUIC_STREAM_STATE_RECV;
  return stream->recv_state;
}


static void
update_legacy_state_send (SocketQUICStream_T stream)
{
  if (stream->send_state == QUIC_STREAM_STATE_SEND
      || stream->send_state == QUIC_STREAM_STATE_DATA_SENT)
    stream->state = stream->send_state;
}


static void
update_legacy_state_recv (SocketQUICStream_T stream)
{
  if (stream->recv_state == QUIC_STREAM_STATE_RECV
      || stream->recv_state == QUIC_STREAM_STATE_SIZE_KNOWN)
    stream->state = stream->recv_state;
}


typedef struct
{
  SocketQUICStreamState from_state;
  SocketQUICStreamEvent event;
  SocketQUICStreamState to_state;
} SocketQUICStreamTransition;


typedef void (*StateUpdateFn) (SocketQUICStream_T stream,
                               SocketQUICStreamEvent event);


static SocketQUICStream_Result
do_state_transition (SocketQUICStream_T stream,
                     SocketQUICStreamState current,
                     SocketQUICStreamEvent event,
                     const SocketQUICStreamTransition *table,
                     size_t table_size,
                     SocketQUICStreamState *state_field,
                     StateUpdateFn update_fn)
{
  for (size_t i = 0; i < table_size; i++)
    {
      if (table[i].from_state == current && table[i].event == event)
        {
          *state_field = table[i].to_state;


          update_fn (stream, event);

          return QUIC_STREAM_OK;
        }
    }


  return QUIC_STREAM_ERROR_STATE;
}


static const SocketQUICStreamTransition send_transitions[] = {

  { QUIC_STREAM_STATE_READY,
    QUIC_STREAM_EVENT_SEND_DATA,
    QUIC_STREAM_STATE_SEND },
  { QUIC_STREAM_STATE_READY,
    QUIC_STREAM_EVENT_SEND_RESET,
    QUIC_STREAM_STATE_RESET_SENT },
  { QUIC_STREAM_STATE_READY,
    QUIC_STREAM_EVENT_RECV_STOP_SENDING,
    QUIC_STREAM_STATE_RESET_SENT },


  { QUIC_STREAM_STATE_SEND,
    QUIC_STREAM_EVENT_SEND_DATA,
    QUIC_STREAM_STATE_SEND },
  { QUIC_STREAM_STATE_SEND,
    QUIC_STREAM_EVENT_SEND_FIN,
    QUIC_STREAM_STATE_DATA_SENT },
  { QUIC_STREAM_STATE_SEND,
    QUIC_STREAM_EVENT_SEND_RESET,
    QUIC_STREAM_STATE_RESET_SENT },
  { QUIC_STREAM_STATE_SEND,
    QUIC_STREAM_EVENT_RECV_STOP_SENDING,
    QUIC_STREAM_STATE_RESET_SENT },


  { QUIC_STREAM_STATE_DATA_SENT,
    QUIC_STREAM_EVENT_ALL_DATA_ACKED,
    QUIC_STREAM_STATE_DATA_RECVD },
  { QUIC_STREAM_STATE_DATA_SENT,
    QUIC_STREAM_EVENT_SEND_RESET,
    QUIC_STREAM_STATE_RESET_SENT },
  { QUIC_STREAM_STATE_DATA_SENT,
    QUIC_STREAM_EVENT_RECV_STOP_SENDING,
    QUIC_STREAM_STATE_RESET_SENT },


  { QUIC_STREAM_STATE_RESET_SENT,
    QUIC_STREAM_EVENT_RESET_ACKED,
    QUIC_STREAM_STATE_RESET_RECVD }
};

#define SEND_TRANSITIONS_COUNT ARRAY_LENGTH (send_transitions)


static void
update_send_state (SocketQUICStream_T stream, SocketQUICStreamEvent event)
{
  if (event == QUIC_STREAM_EVENT_SEND_FIN)
    stream->fin_sent = 1;
  else if (event == QUIC_STREAM_EVENT_SEND_RESET
           || event == QUIC_STREAM_EVENT_RECV_STOP_SENDING)
    stream->reset_sent = 1;


  update_legacy_state_send (stream);
}


SocketQUICStream_Result
SocketQUICStream_transition_send (SocketQUICStream_T stream,
                                  SocketQUICStreamEvent event)
{
  SocketQUICStreamState current;

  if (stream == NULL)
    return QUIC_STREAM_ERROR_NULL;

  current = stream->send_state;


  if (current == QUIC_STREAM_STATE_DATA_RECVD
      || current == QUIC_STREAM_STATE_RESET_RECVD)
    {
      return QUIC_STREAM_ERROR_STATE;
    }


  return do_state_transition (stream,
                              current,
                              event,
                              send_transitions,
                              SEND_TRANSITIONS_COUNT,
                              &stream->send_state,
                              update_send_state);
}


static const SocketQUICStreamTransition recv_transitions[]
    = { { QUIC_STREAM_STATE_RECV,
          QUIC_STREAM_EVENT_RECV_DATA,
          QUIC_STREAM_STATE_RECV },
        { QUIC_STREAM_STATE_RECV,
          QUIC_STREAM_EVENT_RECV_FIN,
          QUIC_STREAM_STATE_SIZE_KNOWN },
        { QUIC_STREAM_STATE_RECV,
          QUIC_STREAM_EVENT_RECV_RESET,
          QUIC_STREAM_STATE_RESET_RECVD },

        { QUIC_STREAM_STATE_SIZE_KNOWN,
          QUIC_STREAM_EVENT_RECV_DATA,
          QUIC_STREAM_STATE_SIZE_KNOWN },
        { QUIC_STREAM_STATE_SIZE_KNOWN,
          QUIC_STREAM_EVENT_ALL_DATA_RECVD,
          QUIC_STREAM_STATE_DATA_RECVD },
        { QUIC_STREAM_STATE_SIZE_KNOWN,
          QUIC_STREAM_EVENT_RECV_RESET,
          QUIC_STREAM_STATE_RESET_RECVD },

        { QUIC_STREAM_STATE_DATA_RECVD,
          QUIC_STREAM_EVENT_APP_READ_DATA,
          QUIC_STREAM_STATE_DATA_READ },

        { QUIC_STREAM_STATE_RESET_RECVD,
          QUIC_STREAM_EVENT_APP_READ_RESET,
          QUIC_STREAM_STATE_RESET_READ } };

#define RECV_TRANSITIONS_COUNT ARRAY_LENGTH (recv_transitions)


static void
update_recv_state (SocketQUICStream_T stream, SocketQUICStreamEvent event)
{
  if (event == QUIC_STREAM_EVENT_RECV_FIN)
    stream->fin_received = 1;
  else if (event == QUIC_STREAM_EVENT_RECV_RESET)
    stream->reset_received = 1;


  update_legacy_state_recv (stream);
}


SocketQUICStream_Result
SocketQUICStream_transition_recv (SocketQUICStream_T stream,
                                  SocketQUICStreamEvent event)
{
  SocketQUICStreamState current;

  if (stream == NULL)
    return QUIC_STREAM_ERROR_NULL;

  current = stream->recv_state;


  if (current == QUIC_STREAM_STATE_DATA_READ
      || current == QUIC_STREAM_STATE_RESET_READ)
    {
      return QUIC_STREAM_ERROR_STATE;
    }


  return do_state_transition (stream,
                              current,
                              event,
                              recv_transitions,
                              RECV_TRANSITIONS_COUNT,
                              &stream->recv_state,
                              update_recv_state);
}
