/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_HTTP_SERVER_INCLUDED
#define SOCKETSIMPLE_HTTP_SERVER_INCLUDED


#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif


  typedef struct SocketSimple_HTTPServer *SocketSimple_HTTPServer_T;


  typedef struct SocketSimple_HTTPServerRequest
      *SocketSimple_HTTPServerRequest_T;


  typedef enum
  {
    SOCKET_SIMPLE_SERVER_RUNNING,
    SOCKET_SIMPLE_SERVER_DRAINING,

    SOCKET_SIMPLE_SERVER_STOPPED
  } SocketSimple_HTTPServerState;


  typedef struct
  {
    int port;
    const char *bind_address;
    int backlog;
    size_t max_header_size;
    size_t max_body_size;
    int request_timeout_ms;
    int keepalive_timeout_ms;
    size_t max_connections;
    int max_connections_per_client;
    int enable_tls;
    const char *tls_cert_file;
    const char *tls_key_file;
  } SocketSimple_HTTPServerConfig;


  typedef struct
  {
    size_t active_connections;
    size_t total_connections;
    size_t connections_rejected;
    size_t total_requests;
    size_t total_bytes_sent;
    size_t total_bytes_received;
    size_t errors_4xx;
    size_t errors_5xx;
    size_t timeouts;
    size_t rate_limited;
    int64_t avg_request_time_us;
    int64_t max_request_time_us;
  } SocketSimple_HTTPServerStats;


  typedef void (*SocketSimple_HTTPServerHandler) (
      SocketSimple_HTTPServerRequest_T req, void *userdata);


  typedef int (*SocketSimple_HTTPServerValidator) (
      SocketSimple_HTTPServerRequest_T req, int *reject_status, void *userdata);


  typedef void (*SocketSimple_HTTPServerDrainCallback) (
      SocketSimple_HTTPServer_T server, int timed_out, void *userdata);


  extern void
  Socket_simple_http_server_config_init (SocketSimple_HTTPServerConfig *config);


  extern SocketSimple_HTTPServer_T
  Socket_simple_http_server_new (const char *host, int port);


  extern SocketSimple_HTTPServer_T Socket_simple_http_server_new_ex (
      const SocketSimple_HTTPServerConfig *config);


  extern void
  Socket_simple_http_server_free (SocketSimple_HTTPServer_T *server);


  extern int Socket_simple_http_server_start (SocketSimple_HTTPServer_T server);


  extern void Socket_simple_http_server_stop (SocketSimple_HTTPServer_T server);


  extern void
  Socket_simple_http_server_set_handler (SocketSimple_HTTPServer_T server,
                                         SocketSimple_HTTPServerHandler handler,
                                         void *userdata);


  extern void Socket_simple_http_server_set_validator (
      SocketSimple_HTTPServer_T server,
      SocketSimple_HTTPServerValidator validator,
      void *userdata);


  extern int Socket_simple_http_server_poll (SocketSimple_HTTPServer_T server,
                                             int timeout_ms);


  extern int Socket_simple_http_server_fd (SocketSimple_HTTPServer_T server);


  extern const char *Socket_simple_http_server_request_method (
      SocketSimple_HTTPServerRequest_T req);


  extern const char *
  Socket_simple_http_server_request_path (SocketSimple_HTTPServerRequest_T req);


  extern const char *Socket_simple_http_server_request_query (
      SocketSimple_HTTPServerRequest_T req);


  extern const char *Socket_simple_http_server_request_header (
      SocketSimple_HTTPServerRequest_T req, const char *name);


  extern const void *
  Socket_simple_http_server_request_body (SocketSimple_HTTPServerRequest_T req,
                                          size_t *len);


  extern const char *Socket_simple_http_server_request_client_addr (
      SocketSimple_HTTPServerRequest_T req);


  extern int Socket_simple_http_server_request_is_http2 (
      SocketSimple_HTTPServerRequest_T req);


  extern void Socket_simple_http_server_response_status (
      SocketSimple_HTTPServerRequest_T req, int code);


  extern void Socket_simple_http_server_response_header (
      SocketSimple_HTTPServerRequest_T req,
      const char *name,
      const char *value);


  extern void
  Socket_simple_http_server_response_body (SocketSimple_HTTPServerRequest_T req,
                                           const void *data,
                                           size_t len);


  extern void Socket_simple_http_server_response_body_string (
      SocketSimple_HTTPServerRequest_T req, const char *str);


  extern void Socket_simple_http_server_response_finish (
      SocketSimple_HTTPServerRequest_T req);


  extern void
  Socket_simple_http_server_response_json (SocketSimple_HTTPServerRequest_T req,
                                           int status,
                                           const char *json);


  extern void Socket_simple_http_server_response_error (
      SocketSimple_HTTPServerRequest_T req, int status, const char *message);


  extern int Socket_simple_http_server_response_begin_stream (
      SocketSimple_HTTPServerRequest_T req);


  extern int Socket_simple_http_server_response_send_chunk (
      SocketSimple_HTTPServerRequest_T req, const void *data, size_t len);


  extern int Socket_simple_http_server_response_end_stream (
      SocketSimple_HTTPServerRequest_T req);


  extern int Socket_simple_http_server_drain (SocketSimple_HTTPServer_T server,
                                              int timeout_ms);


  extern int
  Socket_simple_http_server_drain_poll (SocketSimple_HTTPServer_T server);


  extern int
  Socket_simple_http_server_drain_wait (SocketSimple_HTTPServer_T server,
                                        int timeout_ms);


  extern void Socket_simple_http_server_set_drain_callback (
      SocketSimple_HTTPServer_T server,
      SocketSimple_HTTPServerDrainCallback callback,
      void *userdata);


  extern SocketSimple_HTTPServerState
  Socket_simple_http_server_state (SocketSimple_HTTPServer_T server);


  extern int
  Socket_simple_http_server_get_stats (SocketSimple_HTTPServer_T server,
                                       SocketSimple_HTTPServerStats *stats);


  extern int
  Socket_simple_http_server_connection_count (SocketSimple_HTTPServer_T server);

#ifdef __cplusplus
}
#endif

#endif
