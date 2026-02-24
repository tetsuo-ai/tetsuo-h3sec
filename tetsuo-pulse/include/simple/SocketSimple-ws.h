/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_WS_INCLUDED
#define SOCKETSIMPLE_WS_INCLUDED


#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif


#define SOCKET_SIMPLE_WS_DEFAULT_TIMEOUT_MS 30000


  typedef struct SocketSimple_WS *SocketSimple_WS_T;


  typedef enum
  {
    SOCKET_SIMPLE_WS_TEXT = 1,
    SOCKET_SIMPLE_WS_BINARY = 2,
    SOCKET_SIMPLE_WS_PING = 9,
    SOCKET_SIMPLE_WS_PONG = 10,
    SOCKET_SIMPLE_WS_CLOSE = 8
  } SocketSimple_WSMessageType;


  typedef struct
  {
    SocketSimple_WSMessageType type;
    void *data;
    size_t len;
    int close_code;
    char *close_reason;
  } SocketSimple_WSMessage;


  typedef struct
  {
    int connect_timeout_ms;
    int ping_interval_ms;
    const char *subprotocols;
    const char *origin;
    const char **headers;
  } SocketSimple_WSOptions;


  extern void Socket_simple_ws_options_init (SocketSimple_WSOptions *opts);


  extern SocketSimple_WS_T Socket_simple_ws_connect (const char *url);


  extern SocketSimple_WS_T
  Socket_simple_ws_connect_ex (const char *url,
                               const SocketSimple_WSOptions *opts);


  extern int Socket_simple_ws_send_text (SocketSimple_WS_T ws,
                                         const char *text,
                                         size_t len);


  extern int Socket_simple_ws_send_binary (SocketSimple_WS_T ws,
                                           const void *data,
                                           size_t len);


  extern int
  Socket_simple_ws_send_json (SocketSimple_WS_T ws, const char *json);


  extern int Socket_simple_ws_ping (SocketSimple_WS_T ws);


  extern int
  Socket_simple_ws_recv (SocketSimple_WS_T ws, SocketSimple_WSMessage *msg);


  extern int Socket_simple_ws_recv_timeout (SocketSimple_WS_T ws,
                                            SocketSimple_WSMessage *msg,
                                            int timeout_ms);


  extern int
  Socket_simple_ws_close (SocketSimple_WS_T ws, int code, const char *reason);


  extern void Socket_simple_ws_free (SocketSimple_WS_T *ws);


  extern void Socket_simple_ws_message_free (SocketSimple_WSMessage *msg);


  extern int Socket_simple_ws_is_open (SocketSimple_WS_T ws);


  extern const char *Socket_simple_ws_protocol (SocketSimple_WS_T ws);


  extern int Socket_simple_ws_fd (SocketSimple_WS_T ws);


#define SOCKET_SIMPLE_WS_DEFAULT_MAX_FRAME_SIZE (16 * 1024 * 1024)


#define SOCKET_SIMPLE_WS_DEFAULT_MAX_MESSAGE_SIZE (64 * 1024 * 1024)


  typedef struct
  {
    size_t max_frame_size;
    size_t max_message_size;
    int validate_utf8;
    int enable_compression;
    int ping_interval_ms;
    const char **subprotocols;
  } SocketSimple_WSServerConfig;


  extern void
  Socket_simple_ws_server_config_init (SocketSimple_WSServerConfig *config);


  extern int
  Socket_simple_ws_is_upgrade (const char *method, const char **headers);


  extern SocketSimple_WS_T
  Socket_simple_ws_accept (void *http_req,
                           const SocketSimple_WSServerConfig *config);


  extern SocketSimple_WS_T
  Socket_simple_ws_accept_raw (void *sock,
                               const char *ws_key,
                               const SocketSimple_WSServerConfig *config);


  extern void
  Socket_simple_ws_reject (void *http_req, int status, const char *reason);

#ifdef __cplusplus
}
#endif

#endif
