/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETGRPC_INCLUDED
#define SOCKETGRPC_INCLUDED

#include "core/Arena.h"
#include "core/Except.h"
#include "grpc/SocketGRPCConfig.h"
#include "http/SocketHTTPServer.h"
#if SOCKET_HAS_TLS
#include "http/SocketHTTP3-server.h"
#endif


extern const Except_T SocketGRPC_Failed;


extern const Except_T SocketGRPC_InvalidArgument;


extern const Except_T SocketGRPC_OutOfMemory;


typedef enum
{
  SOCKET_GRPC_STATUS_OK = 0,
  SOCKET_GRPC_STATUS_CANCELLED = 1,
  SOCKET_GRPC_STATUS_UNKNOWN = 2,
  SOCKET_GRPC_STATUS_INVALID_ARGUMENT = 3,
  SOCKET_GRPC_STATUS_DEADLINE_EXCEEDED = 4,
  SOCKET_GRPC_STATUS_NOT_FOUND = 5,
  SOCKET_GRPC_STATUS_ALREADY_EXISTS = 6,
  SOCKET_GRPC_STATUS_PERMISSION_DENIED = 7,
  SOCKET_GRPC_STATUS_RESOURCE_EXHAUSTED = 8,
  SOCKET_GRPC_STATUS_FAILED_PRECONDITION = 9,
  SOCKET_GRPC_STATUS_ABORTED = 10,
  SOCKET_GRPC_STATUS_OUT_OF_RANGE = 11,
  SOCKET_GRPC_STATUS_UNIMPLEMENTED = 12,
  SOCKET_GRPC_STATUS_INTERNAL = 13,
  SOCKET_GRPC_STATUS_UNAVAILABLE = 14,
  SOCKET_GRPC_STATUS_DATA_LOSS = 15,
  SOCKET_GRPC_STATUS_UNAUTHENTICATED = 16
} SocketGRPC_StatusCode;


typedef struct
{
  SocketGRPC_StatusCode code;
  const char *message;
} SocketGRPC_Status;


typedef struct SocketGRPC_Client *SocketGRPC_Client_T;


typedef struct SocketGRPC_Server *SocketGRPC_Server_T;


typedef struct SocketGRPC_Channel *SocketGRPC_Channel_T;


typedef struct SocketGRPC_Call *SocketGRPC_Call_T;


typedef struct SocketGRPC_ServerContext *SocketGRPC_ServerContext_T;


typedef struct SocketGRPC_Metadata *SocketGRPC_Metadata_T;


typedef struct SocketGRPC_Trailers *SocketGRPC_Trailers_T;


#define SOCKET_GRPC_INTERCEPT_CONTINUE 0


#define SOCKET_GRPC_INTERCEPT_STOP 1


typedef enum
{
  SOCKET_GRPC_STREAM_INTERCEPT_SEND = 1,
  SOCKET_GRPC_STREAM_INTERCEPT_RECV = 2
} SocketGRPC_StreamInterceptEvent;


typedef int (*SocketGRPC_ClientUnaryInterceptor) (
    SocketGRPC_Call_T call,
    const uint8_t *request_payload,
    size_t request_payload_len,
    SocketGRPC_Status *status_io,
    void *userdata);


typedef int (*SocketGRPC_ClientStreamInterceptor) (
    SocketGRPC_Call_T call,
    SocketGRPC_StreamInterceptEvent event,
    const uint8_t *payload,
    size_t payload_len,
    SocketGRPC_Status *status_io,
    void *userdata);


typedef int (*SocketGRPC_ServerUnaryInterceptor) (
    SocketGRPC_ServerContext_T ctx,
    const uint8_t *request_payload,
    size_t request_payload_len,
    SocketGRPC_Status *status_io,
    void *userdata);


typedef struct
{
  const char *key;
  const char *ascii_value;
  const uint8_t *binary_value;
  size_t binary_value_len;
  int is_binary;
} SocketGRPC_MetadataInjectorConfig;


typedef int (*SocketGRPC_ServerAuthTokenValidator) (
    SocketGRPC_ServerContext_T ctx,
    const uint8_t *token,
    size_t token_len,
    void *userdata);


typedef struct
{
  const char *metadata_key;
  SocketGRPC_ServerAuthTokenValidator validator;
  void *validator_userdata;
} SocketGRPC_AuthTokenValidatorConfig;


typedef enum
{
  SOCKET_GRPC_LOG_EVENT_CLIENT_UNARY = 1,
  SOCKET_GRPC_LOG_EVENT_SERVER_UNARY = 2,
  SOCKET_GRPC_LOG_EVENT_STREAM_SEND = 3,
  SOCKET_GRPC_LOG_EVENT_STREAM_RECV = 4,
  SOCKET_GRPC_LOG_EVENT_CLIENT_CALL_START = 5,
  SOCKET_GRPC_LOG_EVENT_CLIENT_CALL_FINISH = 6,
  SOCKET_GRPC_LOG_EVENT_CLIENT_RETRY = 7,
  SOCKET_GRPC_LOG_EVENT_SERVER_CALL_START = 8,
  SOCKET_GRPC_LOG_EVENT_SERVER_CALL_FINISH = 9
} SocketGRPC_LogEventType;


typedef struct
{
  SocketGRPC_LogEventType type;
  const char *full_method;
  SocketGRPC_StatusCode status_code;
  const char *status_message;
  size_t payload_len;
  uint32_t attempt;
  const char *peer;
  const char *authority;
  int64_t duration_ms;
} SocketGRPC_LogEvent;


typedef void (*SocketGRPC_LogHook) (const SocketGRPC_LogEvent *event,
                                    void *userdata);


typedef struct
{
  SocketGRPC_LogHook hook;
  void *hook_userdata;
} SocketGRPC_LogHookConfig;


typedef int (*SocketGRPC_ServerUnaryHandler) (SocketGRPC_ServerContext_T ctx,
                                              const uint8_t *request_payload,
                                              size_t request_payload_len,
                                              Arena_T arena,
                                              uint8_t **response_payload,
                                              size_t *response_payload_len,
                                              void *userdata);


typedef void (*SocketGRPC_ServerUnaryHandlerExcept) (
    SocketGRPC_ServerContext_T ctx,
    const uint8_t *request_payload,
    size_t request_payload_len,
    Arena_T arena,
    uint8_t **response_payload,
    size_t *response_payload_len,
    void *userdata);


extern SocketGRPC_Client_T
SocketGRPC_Client_new (const SocketGRPC_ClientConfig *config);


extern int SocketGRPC_Client_set_observability_hook (SocketGRPC_Client_T client,
                                                     SocketGRPC_LogHook hook,
                                                     void *userdata);


extern void SocketGRPC_Client_free (SocketGRPC_Client_T *client);


extern SocketGRPC_Server_T
SocketGRPC_Server_new (const SocketGRPC_ServerConfig *config);


extern int SocketGRPC_Server_set_observability_hook (SocketGRPC_Server_T server,
                                                     SocketGRPC_LogHook hook,
                                                     void *userdata);


extern void SocketGRPC_Server_free (SocketGRPC_Server_T *server);


extern int
SocketGRPC_Server_register_unary (SocketGRPC_Server_T server,
                                  const char *full_method,
                                  SocketGRPC_ServerUnaryHandler handler,
                                  void *userdata);


extern int SocketGRPC_Server_register_unary_except (
    SocketGRPC_Server_T server,
    const char *full_method,
    SocketGRPC_ServerUnaryHandlerExcept handler,
    void *userdata);


extern int SocketGRPC_Server_add_unary_interceptor (
    SocketGRPC_Server_T server,
    SocketGRPC_ServerUnaryInterceptor interceptor,
    void *userdata);


extern void SocketGRPC_Server_begin_shutdown (SocketGRPC_Server_T server);


extern uint32_t SocketGRPC_Server_inflight_calls (SocketGRPC_Server_T server);


extern void SocketGRPC_Server_bind_http2 (SocketGRPC_Server_T server,
                                          SocketHTTPServer_T http_server);


extern void
SocketGRPC_Server_handle_http2 (SocketHTTPServer_Request_T req, void *userdata);

#if SOCKET_HAS_TLS


extern void SocketGRPC_Server_bind_http3 (SocketGRPC_Server_T server,
                                          SocketHTTP3_Server_T http3_server);


extern void SocketGRPC_Server_handle_http3 (SocketHTTP3_Request_T req,
                                            const SocketHTTP_Headers_T headers,
                                            void *userdata);
#endif


extern SocketGRPC_Channel_T
SocketGRPC_Channel_new (SocketGRPC_Client_T client,
                        const char *target,
                        const SocketGRPC_ChannelConfig *config);


extern void SocketGRPC_Channel_free (SocketGRPC_Channel_T *channel);


extern SocketGRPC_Call_T
SocketGRPC_Call_new (SocketGRPC_Channel_T channel,
                     const char *full_method,
                     const SocketGRPC_CallConfig *config);


extern void SocketGRPC_Call_free (SocketGRPC_Call_T *call);


extern int SocketGRPC_Call_add_unary_interceptor (
    SocketGRPC_Call_T call,
    SocketGRPC_ClientUnaryInterceptor interceptor,
    void *userdata);


extern int SocketGRPC_Call_add_stream_interceptor (
    SocketGRPC_Call_T call,
    SocketGRPC_ClientStreamInterceptor interceptor,
    void *userdata);


extern int
SocketGRPC_Interceptor_metadata_injector (SocketGRPC_Call_T call,
                                          const uint8_t *request_payload,
                                          size_t request_payload_len,
                                          SocketGRPC_Status *status_io,
                                          void *userdata);


extern int SocketGRPC_Interceptor_server_auth_token_validator (
    SocketGRPC_ServerContext_T ctx,
    const uint8_t *request_payload,
    size_t request_payload_len,
    SocketGRPC_Status *status_io,
    void *userdata);


extern int
SocketGRPC_Interceptor_client_logging (SocketGRPC_Call_T call,
                                       const uint8_t *request_payload,
                                       size_t request_payload_len,
                                       SocketGRPC_Status *status_io,
                                       void *userdata);


extern int
SocketGRPC_Interceptor_server_logging (SocketGRPC_ServerContext_T ctx,
                                       const uint8_t *request_payload,
                                       size_t request_payload_len,
                                       SocketGRPC_Status *status_io,
                                       void *userdata);


extern int SocketGRPC_Interceptor_client_stream_logging (
    SocketGRPC_Call_T call,
    SocketGRPC_StreamInterceptEvent event,
    const uint8_t *payload,
    size_t payload_len,
    SocketGRPC_Status *status_io,
    void *userdata);


extern int SocketGRPC_Call_metadata_add_ascii (SocketGRPC_Call_T call,
                                               const char *key,
                                               const char *value);


extern int SocketGRPC_Call_metadata_add_binary (SocketGRPC_Call_T call,
                                                const char *key,
                                                const uint8_t *value,
                                                size_t value_len);


extern void SocketGRPC_Call_metadata_clear (SocketGRPC_Call_T call);


extern SocketGRPC_Trailers_T SocketGRPC_Call_trailers (SocketGRPC_Call_T call);


extern SocketGRPC_Status SocketGRPC_Call_status (SocketGRPC_Call_T call);


extern int SocketGRPC_Call_cancel (SocketGRPC_Call_T call);


extern int SocketGRPC_Call_unary_h2 (SocketGRPC_Call_T call,
                                     const uint8_t *request_payload,
                                     size_t request_payload_len,
                                     Arena_T arena,
                                     uint8_t **response_payload,
                                     size_t *response_payload_len);

#if SOCKET_HAS_TLS


extern int SocketGRPC_Call_unary_h3 (SocketGRPC_Call_T call,
                                     const uint8_t *request_payload,
                                     size_t request_payload_len,
                                     Arena_T arena,
                                     uint8_t **response_payload,
                                     size_t *response_payload_len);
#endif


extern int SocketGRPC_Call_send_message (SocketGRPC_Call_T call,
                                         const uint8_t *request_payload,
                                         size_t request_payload_len);


extern int SocketGRPC_Call_close_send (SocketGRPC_Call_T call);


extern int SocketGRPC_Call_recv_message (SocketGRPC_Call_T call,
                                         Arena_T arena,
                                         uint8_t **response_payload,
                                         size_t *response_payload_len,
                                         int *done);


extern int
SocketGRPC_Timeout_format (int64_t timeout_ms, char *out, size_t out_len);


extern int
SocketGRPC_Timeout_parse (const char *value, int64_t *timeout_ms_out);


extern SocketGRPC_Metadata_T
SocketGRPC_ServerContext_metadata (SocketGRPC_ServerContext_T ctx);


extern const char *
SocketGRPC_ServerContext_peer (SocketGRPC_ServerContext_T ctx);


extern const char *
SocketGRPC_ServerContext_full_method (SocketGRPC_ServerContext_T ctx);


extern const char *
SocketGRPC_ServerContext_service (SocketGRPC_ServerContext_T ctx);


extern const char *
SocketGRPC_ServerContext_method (SocketGRPC_ServerContext_T ctx);


extern int
SocketGRPC_ServerContext_is_cancelled (SocketGRPC_ServerContext_T ctx);


extern int SocketGRPC_ServerContext_set_status (SocketGRPC_ServerContext_T ctx,
                                                SocketGRPC_StatusCode code,
                                                const char *message);


extern int
SocketGRPC_ServerContext_set_status_details_bin (SocketGRPC_ServerContext_T ctx,
                                                 const uint8_t *details,
                                                 size_t details_len);


extern int SocketGRPC_ServerContext_add_trailing_metadata_ascii (
    SocketGRPC_ServerContext_T ctx, const char *key, const char *value);


extern int SocketGRPC_ServerContext_add_trailing_metadata_binary (
    SocketGRPC_ServerContext_T ctx,
    const char *key,
    const uint8_t *value,
    size_t value_len);


extern SocketGRPC_StatusCode
SocketGRPC_Status_code (const SocketGRPC_Status *status);


extern const char *SocketGRPC_Status_message (const SocketGRPC_Status *status);


extern const char *SocketGRPC_Status_code_name (SocketGRPC_StatusCode code);


#endif
