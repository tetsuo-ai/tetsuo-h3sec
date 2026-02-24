/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETWS_INCLUDED
#define SOCKETWS_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "core/Except.h"
#include "http/SocketHTTP.h"
#include "socket/Socket.h"


struct SocketPoll_T;
typedef struct SocketPoll_T *SocketPoll_T;

#define T SocketWS_T
typedef struct SocketWS *T;


extern const Except_T SocketWS_Failed;


extern const Except_T SocketWS_ProtocolError;


extern const Except_T SocketWS_Closed;


typedef enum
{
  WS_OPCODE_CONTINUATION = 0x0,
  WS_OPCODE_TEXT = 0x1,
  WS_OPCODE_BINARY = 0x2,
  WS_OPCODE_CLOSE = 0x8,
  WS_OPCODE_PING = 0x9,
  WS_OPCODE_PONG = 0xA
} SocketWS_Opcode;


typedef enum
{
  WS_CLOSE_NORMAL = 1000,
  WS_CLOSE_GOING_AWAY = 1001,
  WS_CLOSE_PROTOCOL_ERROR = 1002,
  WS_CLOSE_UNSUPPORTED_DATA = 1003,
  WS_CLOSE_NO_STATUS = 1005,
  WS_CLOSE_ABNORMAL = 1006,
  WS_CLOSE_INVALID_PAYLOAD = 1007,
  WS_CLOSE_POLICY_VIOLATION = 1008,
  WS_CLOSE_MESSAGE_TOO_BIG = 1009,
  WS_CLOSE_MANDATORY_EXT = 1010,
  WS_CLOSE_INTERNAL_ERROR = 1011,
  WS_CLOSE_SERVICE_RESTART = 1012,
  WS_CLOSE_TRY_AGAIN_LATER = 1013,
  WS_CLOSE_BAD_GATEWAY = 1014,
  WS_CLOSE_TLS_HANDSHAKE = 1015
} SocketWS_CloseCode;


typedef enum
{
  WS_STATE_CONNECTING,
  WS_STATE_OPEN,
  WS_STATE_CLOSING,
  WS_STATE_CLOSED
} SocketWS_State;


typedef enum
{
  WS_ROLE_CLIENT,
  WS_ROLE_SERVER
} SocketWS_Role;


typedef enum
{
  WS_OK = 0,
  WS_ERROR,
  WS_ERROR_HANDSHAKE,
  WS_ERROR_PROTOCOL,
  WS_ERROR_FRAME_TOO_LARGE,
  WS_ERROR_MESSAGE_TOO_LARGE,

  WS_ERROR_INVALID_UTF8,
  WS_ERROR_COMPRESSION,

  WS_ERROR_CLOSED,
  WS_ERROR_WOULD_BLOCK,
  WS_ERROR_TIMEOUT
} SocketWS_Error;


typedef struct
{
  SocketWS_Role role;


  size_t max_frame_size;

  size_t max_message_size;

  size_t max_fragments;


  int validate_utf8;


  int enable_permessage_deflate;

  int deflate_no_context_takeover;

  int deflate_max_window_bits;


  const char **subprotocols;


  const char **allowed_origins;


  int validate_origin;


  int ping_interval_ms;

  int ping_timeout_ms;
} SocketWS_Config;


typedef struct
{
  SocketWS_Opcode opcode;
  int fin;
  int rsv1;
  const unsigned char *payload;
  size_t payload_len;
} SocketWS_Frame;


typedef struct
{
  SocketWS_Opcode type;
  unsigned char *data;
  size_t len;
} SocketWS_Message;


extern void SocketWS_config_defaults (SocketWS_Config *config);


extern T SocketWS_client_new (Socket_T socket,
                              const char *host,
                              const char *path,
                              const SocketWS_Config *config);


extern int SocketWS_is_upgrade (const SocketHTTP_Request *request);


extern T SocketWS_server_accept (Socket_T socket,
                                 const SocketHTTP_Request *request,
                                 const SocketWS_Config *config);


extern void
SocketWS_server_reject (Socket_T socket, int status_code, const char *reason);


extern void SocketWS_free (T *ws);


extern int SocketWS_handshake (T ws);


extern SocketWS_State SocketWS_state (T ws);


extern Socket_T SocketWS_socket (T ws);


extern const char *SocketWS_selected_subprotocol (T ws);


extern int SocketWS_compression_enabled (T ws);


extern int SocketWS_send_text (T ws, const char *data, size_t len);


extern int SocketWS_send_binary (T ws, const void *data, size_t len);


extern int SocketWS_ping (T ws, const void *data, size_t len);


extern int SocketWS_pong (T ws, const void *data, size_t len);


extern int SocketWS_close (T ws, int code, const char *reason);


extern int SocketWS_recv_message (T ws, SocketWS_Message *msg);


extern int SocketWS_recv_available (T ws);


extern int SocketWS_pollfd (T ws);


extern unsigned SocketWS_poll_events (T ws);


extern int SocketWS_process (T ws, unsigned events);


extern int SocketWS_enable_auto_ping (T ws, SocketPoll_T poll);


extern void SocketWS_disable_auto_ping (T ws);


extern int SocketWS_close_code (T ws);


extern const char *SocketWS_close_reason (T ws);


extern SocketWS_Error SocketWS_last_error (T ws);


extern const char *SocketWS_error_string (SocketWS_Error error);


extern T SocketWS_connect (const char *url, const char *protocols);


extern int SocketWS_send_json (T ws, const char *json);


extern SocketWS_Error
SocketWS_recv_json (T ws, char **json_out, size_t *json_len);


extern int64_t SocketWS_get_ping_latency (T ws);


typedef struct SocketWS_CompressionOptions
{
  int level;
  int server_no_context_takeover;
  int client_no_context_takeover;
  int server_max_window_bits;
  int client_max_window_bits;
} SocketWS_CompressionOptions;


extern void
SocketWS_compression_options_defaults (SocketWS_CompressionOptions *options);


extern int
SocketWS_enable_compression (T ws, const SocketWS_CompressionOptions *options);

#undef T


#endif
