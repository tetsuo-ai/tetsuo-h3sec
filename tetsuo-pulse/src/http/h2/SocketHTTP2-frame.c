/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "http/SocketHTTP2-private.h"
#include "http/SocketHTTP2.h"

#include "core/SocketUtil.h"

#include <assert.h>

#undef SOCKET_LOG_COMPONENT
#define SOCKET_LOG_COMPONENT "HTTP2"
#define REQUIRE_STREAM(header)       \
  do                                 \
    {                                \
      if ((header)->stream_id == 0)  \
        return HTTP2_PROTOCOL_ERROR; \
    }                                \
  while (0)
#define REQUIRE_CONNECTION_ONLY(header) \
  do                                    \
    {                                   \
      if ((header)->stream_id != 0)     \
        return HTTP2_PROTOCOL_ERROR;    \
    }                                   \
  while (0)
#define REQUIRE_EXACT_LENGTH(header, expected) \
  do                                           \
    {                                          \
      if ((header)->length != (expected))      \
        return HTTP2_FRAME_SIZE_ERROR;         \
    }                                          \
  while (0)

#define REQUIRE_VALID_FLAGS(header, valid_flags)   \
  do                                               \
    {                                              \
      if (((header)->flags & ~(valid_flags)) != 0) \
        return HTTP2_PROTOCOL_ERROR;               \
    }                                              \
  while (0)

#define STRING_LOOKUP(array, count, index, unknown) \
  (((size_t)(index) < (count)) ? (array)[(index)] : (unknown))

typedef SocketHTTP2_ErrorCode (*FrameValidator) (
    const SocketHTTP2_FrameHeader *header, SocketHTTP2_Conn_T conn);


static SocketHTTP2_ErrorCode
validate_data_frame (const SocketHTTP2_FrameHeader *header,
                     SocketHTTP2_Conn_T conn);
static SocketHTTP2_ErrorCode
validate_headers_frame (const SocketHTTP2_FrameHeader *header,
                        SocketHTTP2_Conn_T conn);
static SocketHTTP2_ErrorCode
validate_priority_frame (const SocketHTTP2_FrameHeader *header,
                         SocketHTTP2_Conn_T conn);
static SocketHTTP2_ErrorCode
validate_rst_stream_frame (const SocketHTTP2_FrameHeader *header,
                           SocketHTTP2_Conn_T conn);
static SocketHTTP2_ErrorCode
validate_settings_frame (const SocketHTTP2_FrameHeader *header,
                         SocketHTTP2_Conn_T conn);
static SocketHTTP2_ErrorCode
validate_push_promise_frame (const SocketHTTP2_FrameHeader *header,
                             SocketHTTP2_Conn_T conn);
static SocketHTTP2_ErrorCode
validate_ping_frame (const SocketHTTP2_FrameHeader *header,
                     SocketHTTP2_Conn_T conn);
static SocketHTTP2_ErrorCode
validate_goaway_frame (const SocketHTTP2_FrameHeader *header,
                       SocketHTTP2_Conn_T conn);
static SocketHTTP2_ErrorCode
validate_window_update_frame (const SocketHTTP2_FrameHeader *header,
                              SocketHTTP2_Conn_T conn);
static SocketHTTP2_ErrorCode
validate_continuation_frame (const SocketHTTP2_FrameHeader *header,
                             SocketHTTP2_Conn_T conn);

static FrameValidator frame_validators[]
    = { validate_data_frame,          validate_headers_frame,
        validate_priority_frame,      validate_rst_stream_frame,
        validate_settings_frame,      validate_push_promise_frame,
        validate_ping_frame,          validate_goaway_frame,
        validate_window_update_frame, validate_continuation_frame };

static const char *frame_type_names[] = {
  "DATA",         "HEADERS", "PRIORITY", "RST_STREAM",    "SETTINGS",
  "PUSH_PROMISE", "PING",    "GOAWAY",   "WINDOW_UPDATE", "CONTINUATION"
};

#define FRAME_TYPE_COUNT \
  (sizeof (frame_type_names) / sizeof (frame_type_names[0]))

static const char *error_code_names[] = { "NO_ERROR",
                                          "PROTOCOL_ERROR",
                                          "INTERNAL_ERROR",
                                          "FLOW_CONTROL_ERROR",
                                          "SETTINGS_TIMEOUT",
                                          "STREAM_CLOSED",
                                          "FRAME_SIZE_ERROR",
                                          "REFUSED_STREAM",
                                          "CANCEL",
                                          "COMPRESSION_ERROR",
                                          "CONNECT_ERROR",
                                          "ENHANCE_YOUR_CALM",
                                          "INADEQUATE_SECURITY",
                                          "HTTP_1_1_REQUIRED" };

#define ERROR_CODE_COUNT \
  (sizeof (error_code_names) / sizeof (error_code_names[0]))

static const char *stream_state_names[]
    = { "idle",  "reserved (local)",    "reserved (remote)",
        "open",  "half-closed (local)", "half-closed (remote)",
        "closed" };

#define STREAM_STATE_COUNT \
  (sizeof (stream_state_names) / sizeof (stream_state_names[0]))


#define http2_unpack_be24(data) socket_util_unpack_be24 (data)
#define http2_pack_be24(data, value) socket_util_pack_be24 (data, value)
#define http2_pack_uint32_be(data, value) socket_util_pack_be32 (data, value)


static inline uint32_t
http2_unpack_stream_id (const unsigned char *data)
{
  return ((uint32_t)(data[0] & 0x7F) << 24) | ((uint32_t)data[1] << 16)
         | ((uint32_t)data[2] << 8) | (uint32_t)data[3];
}

static inline void
http2_pack_stream_id (unsigned char *data, uint32_t stream_id)
{
  data[0] = (unsigned char)((stream_id >> 24) & 0x7F);
  data[1] = (unsigned char)((stream_id >> 16) & 0xFF);
  data[2] = (unsigned char)((stream_id >> 8) & 0xFF);
  data[3] = (unsigned char)(stream_id & 0xFF);
}

int
SocketHTTP2_frame_header_parse (const unsigned char *data,
                                size_t input_len,
                                SocketHTTP2_FrameHeader *header)
{
  if (!data || input_len < HTTP2_FRAME_HEADER_SIZE || !header)
    return -1;


  header->length = http2_unpack_be24 (data + HTTP2_FRAME_OFFSET_LENGTH);

  header->type = data[HTTP2_FRAME_OFFSET_TYPE];
  header->flags = data[HTTP2_FRAME_OFFSET_FLAGS];


  header->stream_id
      = http2_unpack_stream_id (data + HTTP2_FRAME_OFFSET_STREAM_ID);

  return 0;
}

void
SocketHTTP2_frame_header_serialize (const SocketHTTP2_FrameHeader *header,
                                    unsigned char *data)
{
  if (!header || !data)
    return;


  http2_pack_be24 (data + HTTP2_FRAME_OFFSET_LENGTH, header->length);

  data[HTTP2_FRAME_OFFSET_TYPE] = header->type;
  data[HTTP2_FRAME_OFFSET_FLAGS] = header->flags;


  http2_pack_stream_id (data + HTTP2_FRAME_OFFSET_STREAM_ID, header->stream_id);
}

static SocketHTTP2_ErrorCode
validate_data_frame (const SocketHTTP2_FrameHeader *header,
                     SocketHTTP2_Conn_T conn)
{
  (void)conn;
  REQUIRE_STREAM (header);
  REQUIRE_VALID_FLAGS (header, HTTP2_FLAG_END_STREAM | HTTP2_FLAG_PADDED);
  return HTTP2_NO_ERROR;
}

static SocketHTTP2_ErrorCode
validate_headers_frame (const SocketHTTP2_FrameHeader *header,
                        SocketHTTP2_Conn_T conn)
{
  (void)conn;
  REQUIRE_STREAM (header);
  REQUIRE_VALID_FLAGS (header,
                       HTTP2_FLAG_END_STREAM | HTTP2_FLAG_END_HEADERS
                           | HTTP2_FLAG_PADDED | HTTP2_FLAG_PRIORITY);
  return HTTP2_NO_ERROR;
}

static SocketHTTP2_ErrorCode
validate_priority_frame (const SocketHTTP2_FrameHeader *header,
                         SocketHTTP2_Conn_T conn)
{
  (void)conn;
  REQUIRE_STREAM (header);
  REQUIRE_EXACT_LENGTH (header, HTTP2_PRIORITY_PAYLOAD_SIZE);
  REQUIRE_VALID_FLAGS (header, 0);
  return HTTP2_NO_ERROR;
}

static SocketHTTP2_ErrorCode
validate_rst_stream_frame (const SocketHTTP2_FrameHeader *header,
                           SocketHTTP2_Conn_T conn)
{
  (void)conn;
  REQUIRE_STREAM (header);
  REQUIRE_EXACT_LENGTH (header, HTTP2_RST_STREAM_PAYLOAD_SIZE);
  REQUIRE_VALID_FLAGS (header, 0);
  return HTTP2_NO_ERROR;
}

static SocketHTTP2_ErrorCode
validate_settings_frame (const SocketHTTP2_FrameHeader *header,
                         SocketHTTP2_Conn_T conn)
{
  (void)conn;
  REQUIRE_CONNECTION_ONLY (header);
  REQUIRE_VALID_FLAGS (header, HTTP2_FLAG_ACK);

  if ((header->flags & HTTP2_FLAG_ACK)
          ? (header->length != 0)
          : (header->length % HTTP2_SETTING_ENTRY_SIZE != 0))
    return HTTP2_FRAME_SIZE_ERROR;

  return HTTP2_NO_ERROR;
}

static SocketHTTP2_ErrorCode
validate_push_promise_frame (const SocketHTTP2_FrameHeader *header,
                             SocketHTTP2_Conn_T conn)
{
  REQUIRE_STREAM (header);
  REQUIRE_VALID_FLAGS (header, HTTP2_FLAG_END_HEADERS | HTTP2_FLAG_PADDED);


  if (conn->role == HTTP2_ROLE_SERVER
      || (conn->role == HTTP2_ROLE_CLIENT
          && conn->local_settings[SETTINGS_IDX_ENABLE_PUSH] == 0))
    return HTTP2_PROTOCOL_ERROR;

  return HTTP2_NO_ERROR;
}

static SocketHTTP2_ErrorCode
validate_ping_frame (const SocketHTTP2_FrameHeader *header,
                     SocketHTTP2_Conn_T conn)
{
  (void)conn;
  REQUIRE_CONNECTION_ONLY (header);
  REQUIRE_EXACT_LENGTH (header, HTTP2_PING_PAYLOAD_SIZE);
  REQUIRE_VALID_FLAGS (header, HTTP2_FLAG_ACK);
  return HTTP2_NO_ERROR;
}

static SocketHTTP2_ErrorCode
validate_goaway_frame (const SocketHTTP2_FrameHeader *header,
                       SocketHTTP2_Conn_T conn)
{
  (void)conn;
  REQUIRE_CONNECTION_ONLY (header);
  REQUIRE_VALID_FLAGS (header, 0);
  if (header->length < HTTP2_GOAWAY_HEADER_SIZE)
    return HTTP2_FRAME_SIZE_ERROR;
  return HTTP2_NO_ERROR;
}

static SocketHTTP2_ErrorCode
validate_window_update_frame (const SocketHTTP2_FrameHeader *header,
                              SocketHTTP2_Conn_T conn)
{
  (void)conn;
  REQUIRE_EXACT_LENGTH (header, HTTP2_WINDOW_UPDATE_PAYLOAD_SIZE);
  REQUIRE_VALID_FLAGS (header, 0);
  return HTTP2_NO_ERROR;
}

static SocketHTTP2_ErrorCode
validate_continuation_frame (const SocketHTTP2_FrameHeader *header,
                             SocketHTTP2_Conn_T conn)
{
  REQUIRE_STREAM (header);
  REQUIRE_VALID_FLAGS (header, HTTP2_FLAG_END_HEADERS);

  if (!conn->expecting_continuation
      || conn->continuation_stream_id != header->stream_id)
    return HTTP2_PROTOCOL_ERROR;

  return HTTP2_NO_ERROR;
}

SocketHTTP2_ErrorCode
http2_frame_validate (SocketHTTP2_Conn_T conn,
                      const SocketHTTP2_FrameHeader *header)
{
  assert (conn);
  assert (header);

  uint32_t max_frame_size = conn->peer_settings[SETTINGS_IDX_MAX_FRAME_SIZE];


  if (header->length > max_frame_size)
    return HTTP2_FRAME_SIZE_ERROR;


  if (conn->expecting_continuation && header->type != HTTP2_FRAME_CONTINUATION)
    return HTTP2_PROTOCOL_ERROR;


  if (header->type > HTTP2_FRAME_CONTINUATION)
    return HTTP2_NO_ERROR;

  return frame_validators[header->type](header, conn);
}

int
http2_frame_send (SocketHTTP2_Conn_T conn,
                  const SocketHTTP2_FrameHeader *header,
                  const void *payload,
                  size_t payload_len)
{
  unsigned char frame_header[HTTP2_FRAME_HEADER_SIZE];

  if (!conn || !header || header->length != payload_len
      || (payload_len > 0 && !payload))
    return -1;

  SocketHTTP2_frame_header_serialize (header, frame_header);

  if (SocketBuf_write (conn->send_buf, frame_header, HTTP2_FRAME_HEADER_SIZE)
      != HTTP2_FRAME_HEADER_SIZE)
    {
      SOCKET_LOG_ERROR_MSG ("Failed to write HTTP/2 frame header to send "
                            "buffer: type=%s stream=%u",
                            SocketHTTP2_frame_type_string (header->type),
                            header->stream_id);
      return -1;
    }

  if (payload_len > 0)
    {
      if (SocketBuf_write (conn->send_buf, payload, payload_len) != payload_len)
        {
          SOCKET_LOG_ERROR_MSG ("Failed to write HTTP/2 frame payload to send "
                                "buffer: type=%s stream=%u len=%zu",
                                SocketHTTP2_frame_type_string (header->type),
                                header->stream_id,
                                payload_len);
          return -1;
        }
    }

  return 0;
}

const char *
SocketHTTP2_error_string (SocketHTTP2_ErrorCode code)
{
  return STRING_LOOKUP (
      error_code_names, ERROR_CODE_COUNT, code, "UNKNOWN_ERROR");
}

const char *
SocketHTTP2_frame_type_string (SocketHTTP2_FrameType type)
{
  if (type == HTTP2_FRAME_PRIORITY_UPDATE)
    return "PRIORITY_UPDATE";

  return STRING_LOOKUP (
      frame_type_names, FRAME_TYPE_COUNT, type, "UNKNOWN_FRAME");
}

const char *
SocketHTTP2_stream_state_string (SocketHTTP2_StreamState state)
{
  return STRING_LOOKUP (
      stream_state_names, STREAM_STATE_COUNT, state, "UNKNOWN_STATE");
}

void
http2_send_connection_error (SocketHTTP2_Conn_T conn,
                             SocketHTTP2_ErrorCode error_code)
{
  if (!conn)
    return;

  if (!conn->goaway_sent)
    SocketHTTP2_Conn_goaway (conn, error_code, NULL, 0);
}

void
http2_send_stream_error (SocketHTTP2_Conn_T conn,
                         uint32_t stream_id,
                         SocketHTTP2_ErrorCode error_code)
{
  SocketHTTP2_FrameHeader header;
  unsigned char payload[HTTP2_RST_STREAM_PAYLOAD_SIZE];

  if (!conn)
    return;


  if (error_code != HTTP2_NO_ERROR)
    {
      SocketHTTP2_Stream_T stream = http2_stream_lookup (conn, stream_id);
      if (stream && stream->rst_received)
        {
          SOCKET_LOG_DEBUG_MSG ("Not sending RST_STREAM for stream %u: "
                                "already received RST_STREAM (RFC 9113)",
                                stream_id);
          return;
        }
    }

  header.length = HTTP2_RST_STREAM_PAYLOAD_SIZE;
  header.type = HTTP2_FRAME_RST_STREAM;
  header.flags = 0;
  header.stream_id = stream_id;


  http2_pack_uint32_be (payload, error_code);

  if (http2_frame_send (conn, &header, payload, sizeof (payload)) != 0)
    {
      SOCKET_LOG_WARN_MSG ("Failed to send RST_STREAM for stream %u: %s",
                           stream_id,
                           SocketHTTP2_error_string (error_code));
    }
}

void
http2_emit_stream_event (SocketHTTP2_Conn_T conn,
                         SocketHTTP2_Stream_T stream,
                         int event)
{
  if (!conn || !stream)
    return;

  if (conn->stream_callback)
    conn->stream_callback (conn, stream, event, conn->stream_callback_data);
}

void
http2_emit_conn_event (SocketHTTP2_Conn_T conn, int event)
{
  if (!conn)
    return;

  if (conn->conn_callback)
    conn->conn_callback (conn, event, conn->conn_callback_data);
}
