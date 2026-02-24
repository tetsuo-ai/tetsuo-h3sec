/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETWS_PRIVATE_INCLUDED
#define SOCKETWS_PRIVATE_INCLUDED


#include "socket/SocketWS.h"


#include "core/Arena.h"
#include "core/Except.h"
#include "core/SocketCrypto.h"
#include "core/SocketTimer.h"
#include "core/SocketUTF8.h"
#include "core/SocketUtil.h"
#include "http/SocketHTTP.h"
#include "http/SocketHTTP1.h"
#include "socket/Socket.h"
#include "socket/SocketBuf.h"
#include "socket/SocketWS-transport.h"

#include <stddef.h>
#include <stdint.h>

#ifdef SOCKETWS_HAS_DEFLATE
#ifdef SOCKETWS_HAS_NATIVE_DEFLATE
#include "deflate/SocketDeflate.h"
#else
#include <zlib.h>
#endif
#endif


#ifndef SOCKETWS_MAX_FRAME_SIZE
#define SOCKETWS_MAX_FRAME_SIZE (16 * 1024 * 1024)
#endif


#define SOCKETWS_PROTOCOL_VERSION "13"


#ifndef SOCKETWS_HANDSHAKE_REQUEST_SIZE
#define SOCKETWS_HANDSHAKE_REQUEST_SIZE 4096
#endif


#ifndef SOCKETWS_HANDSHAKE_RESPONSE_SIZE
#define SOCKETWS_HANDSHAKE_RESPONSE_SIZE 4096
#endif


#ifndef SOCKETWS_REJECT_RESPONSE_SIZE
#define SOCKETWS_REJECT_RESPONSE_SIZE 1024
#endif


#ifndef SOCKETWS_REJECT_BODY_MAX_SIZE
#define SOCKETWS_REJECT_BODY_MAX_SIZE 512
#endif


#define SOCKETWS_REJECT_STATUS_PHRASE_SIZE 64


#define SOCKETWS_UPGRADE_VALUE "websocket"


#define SOCKETWS_CONNECTION_VALUE "Upgrade"


#define SOCKETWS_DEFAULT_HTTP_PORT SOCKET_DEFAULT_HTTP_PORT


#define SOCKETWS_DEFAULT_HTTPS_PORT SOCKET_DEFAULT_HTTPS_PORT


#define SOCKETWS_KEY_BASE64_LENGTH 24


#define SOCKETWS_KEY_RAW_SIZE 16


#define SOCKETWS_NO_PORT 0


#define SOCKETWS_MAX_PATH_SIZE 1024


#define SOCKETWS_XOR_ALIGN_SIZE 8


#define SOCKETWS_XOR_ALIGN_MASK 7


#define SOCKETWS_MASK_KEY_SIZE 4


#define SOCKETWS_MASK_KEY_INDEX_MASK 3


#define SOCKETWS_BASE_HEADER_SIZE 2


#define SOCKETWS_EXTENDED_LEN_16 126


#define SOCKETWS_EXTENDED_LEN_64 127


#define SOCKETWS_MAX_7BIT_PAYLOAD 125


#define SOCKETWS_MAX_16BIT_PAYLOAD 65535


#define SOCKETWS_EXTENDED_LEN_16_SIZE 2


#define SOCKETWS_EXTENDED_LEN_64_SIZE 8


#define SOCKETWS_FIN_BIT 0x80


#define SOCKETWS_RSV1_BIT 0x40


#define SOCKETWS_RSV2_BIT 0x20


#define SOCKETWS_RSV3_BIT 0x10


#define SOCKETWS_OPCODE_MASK 0x0F


#define SOCKETWS_MASK_BIT 0x80


#define SOCKETWS_PAYLOAD_LEN_MASK 0x7F


#ifndef SOCKETWS_SEND_CHUNK_SIZE
#define SOCKETWS_SEND_CHUNK_SIZE 8192
#endif


#ifndef SOCKETWS_MAX_MESSAGE_SIZE
#define SOCKETWS_MAX_MESSAGE_SIZE (64 * 1024 * 1024)
#endif


#ifndef SOCKETWS_MAX_FRAGMENTS
#define SOCKETWS_MAX_FRAGMENTS 1000
#endif


#define SOCKETWS_MAX_CONTROL_PAYLOAD 125


#define SOCKETWS_MAX_CLOSE_REASON 123


#ifndef SOCKETWS_RECV_BUFFER_SIZE
#define SOCKETWS_RECV_BUFFER_SIZE (64 * 1024)
#endif


#ifndef SOCKETWS_SEND_BUFFER_SIZE
#define SOCKETWS_SEND_BUFFER_SIZE (64 * 1024)
#endif


#define SOCKETWS_ERROR_BUFSIZE 256


#define SOCKETWS_MAX_HEADER_SIZE 14


#define SOCKETWS_DEFAULT_PING_INTERVAL_MS 0


#define SOCKETWS_DEFAULT_PING_TIMEOUT_MS 30000


#define SOCKETWS_HANDSHAKE_TIMEOUT_MS 5000


#define SOCKETWS_DEFAULT_DEFLATE_WINDOW_BITS 15


#define SOCKETWS_DEFAULT_DEFLATE_COMPRESSION_LEVEL 6


#define SOCKETWS_MAX_GROWTH_ITERATIONS 64


typedef enum
{
  WS_FRAME_STATE_HEADER,

  WS_FRAME_STATE_EXTENDED_LEN,

  WS_FRAME_STATE_MASK_KEY,
  WS_FRAME_STATE_PAYLOAD,
  WS_FRAME_STATE_COMPLETE
} SocketWS_FrameState;


typedef struct
{
  SocketWS_FrameState state;


  int fin;
  int rsv1;
  int rsv2;
  int rsv3;
  SocketWS_Opcode opcode;
  int masked;
  unsigned char mask_key[4];


  uint64_t payload_len;
  uint64_t payload_received;


  unsigned char header_buf[SOCKETWS_MAX_HEADER_SIZE];

  size_t header_len;
  size_t header_needed;

} SocketWS_FrameParse;


typedef struct
{
  SocketWS_Opcode type;
  unsigned char *data;
  size_t len;
  size_t capacity;
  size_t fragment_count;
  int compressed;


  SocketUTF8_State utf8_state;
  int utf8_initialized;

} SocketWS_MessageAssembly;


typedef enum
{
  WS_HANDSHAKE_INIT,
  WS_HANDSHAKE_SENDING_REQUEST,

  WS_HANDSHAKE_READING_RESPONSE,

  WS_HANDSHAKE_COMPLETE,
  WS_HANDSHAKE_FAILED
} SocketWS_HandshakeState;


typedef struct
{
  SocketWS_HandshakeState state;


  char client_key[SOCKET_CRYPTO_WEBSOCKET_KEY_SIZE];


  char expected_accept[SOCKET_CRYPTO_WEBSOCKET_ACCEPT_SIZE];


  SocketHTTP1_Parser_T http_parser;


  char *selected_subprotocol;
  int compression_negotiated;
  int server_no_context_takeover;
  int client_no_context_takeover;
  int server_max_window_bits;
  int client_max_window_bits;


  char *request_buf;
  size_t request_len;
  size_t request_sent;

} SocketWS_Handshake;

#ifdef SOCKETWS_HAS_DEFLATE


#ifdef SOCKETWS_HAS_NATIVE_DEFLATE
typedef struct
{
  SocketDeflate_Deflater_T deflater;
  SocketDeflate_Inflater_T inflater;
  int deflate_initialized;
  int inflate_initialized;


  int server_no_context_takeover;
  int client_no_context_takeover;
  int server_max_window_bits;
  int client_max_window_bits;

} SocketWS_Compression;
#else
typedef struct
{
  z_stream deflate_stream;
  z_stream inflate_stream;
  int deflate_initialized;
  int inflate_initialized;


  int server_no_context_takeover;
  int client_no_context_takeover;
  int server_max_window_bits;
  int client_max_window_bits;


  unsigned char *deflate_buf;
  size_t deflate_buf_size;
  unsigned char *inflate_buf;
  size_t inflate_buf_size;

} SocketWS_Compression;
#endif
#endif


struct SocketWS
{
  Socket_T socket;
  Arena_T arena;
  SocketBuf_T recv_buf;
  SocketBuf_T send_buf;
  SocketWS_Transport_T transport;


  SocketWS_Config config;


  SocketWS_State state;

  SocketWS_Role role;


  SocketWS_Handshake handshake;


  SocketWS_FrameParse frame;


  SocketWS_MessageAssembly message;


#ifdef SOCKETWS_HAS_DEFLATE
  int compression_enabled;
  SocketWS_Compression compression;
#endif


  int close_sent;
  int close_received;
  SocketWS_CloseCode close_code;
  char close_reason[SOCKETWS_MAX_CLOSE_REASON + 1];


  int64_t last_ping_sent_time;
  int64_t last_pong_received_time;
  int64_t last_pong_sent_time;
  unsigned char pending_ping_payload[SOCKETWS_MAX_CONTROL_PAYLOAD];

  size_t pending_ping_len;
  int awaiting_pong;


  SocketTimer_T ping_timer;
  SocketPoll_T poll;


  SocketWS_Error last_error;
  char error_buf[SOCKETWS_ERROR_BUFSIZE];


  char *host;
  char *path;
  int port;
  int use_tls;
};


typedef struct SocketWS *SocketWS_T;


#define RAISE_WS_ERROR(e) SOCKET_RAISE_MODULE_ERROR (SocketWS, e)


char *ws_copy_string (Arena_T arena, const char *str);


int ws_requires_masking (SocketWS_T ws);


int ws_send_control_frame (SocketWS_T ws,
                           SocketWS_Opcode opcode,
                           const unsigned char *payload,
                           size_t len);


int ws_send_data_frame (SocketWS_T ws,
                        SocketWS_Opcode opcode,
                        const unsigned char *data,
                        size_t len,
                        int fin);


void ws_frame_reset (SocketWS_FrameParse *frame);


SocketWS_Error ws_frame_parse_header (SocketWS_FrameParse *frame,
                                      const unsigned char *data,
                                      size_t len,
                                      size_t *consumed);


int ws_recv_frame (SocketWS_T ws, SocketWS_FrameParse *frame_out);


size_t ws_frame_build_header (unsigned char *header,
                              int fin,
                              SocketWS_Opcode opcode,
                              int masked,
                              const unsigned char *mask_key,
                              uint64_t payload_len);


void
ws_mask_payload (unsigned char *data, size_t len, const unsigned char mask[4]);


size_t ws_mask_payload_offset (unsigned char *data,
                               size_t len,
                               const unsigned char mask[4],
                               size_t offset);


int ws_handshake_client_init (SocketWS_T ws);


int ws_handshake_client_process (SocketWS_T ws);


int ws_handshake_server_init (SocketWS_T ws, const SocketHTTP_Request *request);


int ws_handshake_server_process (SocketWS_T ws);


int ws_handshake_validate_accept (SocketWS_T ws, const char *accept);

#ifdef SOCKETWS_HAS_DEFLATE


int ws_compression_init (SocketWS_T ws);


void ws_compression_free (SocketWS_T ws);


int ws_compress_message (SocketWS_T ws,
                         const unsigned char *input,
                         size_t input_len,
                         unsigned char **output,
                         size_t *output_len);


int ws_decompress_message (SocketWS_T ws,
                           const unsigned char *input,
                           size_t input_len,
                           unsigned char **output,
                           size_t *output_len);
#endif


int ws_send_close (SocketWS_T ws, SocketWS_CloseCode code, const char *reason);


int ws_send_ping (SocketWS_T ws, const unsigned char *payload, size_t len);


int ws_send_pong (SocketWS_T ws, const unsigned char *payload, size_t len);


int ws_handle_control_frame (SocketWS_T ws,
                             SocketWS_Opcode opcode,
                             const unsigned char *payload,
                             size_t len);


void ws_message_reset (SocketWS_MessageAssembly *message);


int ws_message_append (SocketWS_T ws,
                       const unsigned char *data,
                       size_t len,
                       int is_text);


int ws_message_finalize (SocketWS_T ws);


int ws_auto_ping_start (SocketWS_T ws, SocketPoll_T poll);


void ws_auto_ping_stop (SocketWS_T ws);


void ws_auto_ping_callback (void *userdata);


ssize_t ws_flush_send_buffer (SocketWS_T ws);


ssize_t ws_fill_recv_buffer (SocketWS_T ws);


void ws_set_error (SocketWS_T ws, SocketWS_Error error, const char *fmt, ...);


static inline int
ws_is_control_opcode (SocketWS_Opcode opcode)
{
  return (opcode & 0x08) != 0;
}


static inline int
ws_is_data_opcode (SocketWS_Opcode opcode)
{
  return opcode == WS_OPCODE_TEXT || opcode == WS_OPCODE_BINARY;
}


static inline int
ws_is_valid_opcode (SocketWS_Opcode opcode)
{
  return opcode <= WS_OPCODE_BINARY
         || (opcode >= WS_OPCODE_CLOSE && opcode <= WS_OPCODE_PONG);
}


static inline int
ws_is_valid_close_code (int code)
{
  if (code < 1000)
    return 0;

  if (code <= 1003)
    return 1;
  if (code >= 1007 && code <= 1014)
    return 1;
  if (code >= 3000 && code <= 4999)
    return 1;
  return 0;
}

#endif
