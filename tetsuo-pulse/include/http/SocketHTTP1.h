/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETHTTP1_INCLUDED
#define SOCKETHTTP1_INCLUDED

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "core/Arena.h"
#include "core/Except.h"
#include "http/SocketHTTP.h"


#ifndef SOCKETHTTP1_MAX_REQUEST_LINE
#define SOCKETHTTP1_MAX_REQUEST_LINE (8 * 1024)
#endif


#ifndef SOCKETHTTP1_MAX_METHOD_LEN
#define SOCKETHTTP1_MAX_METHOD_LEN 16
#endif


#ifndef SOCKETHTTP1_MAX_URI_LEN
#define SOCKETHTTP1_MAX_URI_LEN (8 * 1024)
#endif


#ifndef SOCKETHTTP1_MAX_HEADER_NAME
#define SOCKETHTTP1_MAX_HEADER_NAME 256
#endif


#ifndef SOCKETHTTP1_MAX_HEADER_VALUE
#define SOCKETHTTP1_MAX_HEADER_VALUE (8 * 1024)
#endif


#ifndef SOCKETHTTP1_MAX_HEADERS
#define SOCKETHTTP1_MAX_HEADERS 100
#endif


#ifndef SOCKETHTTP1_MAX_HEADER_SIZE
#define SOCKETHTTP1_MAX_HEADER_SIZE (64 * 1024)
#endif


#ifndef SOCKETHTTP1_MAX_CHUNK_SIZE
#define SOCKETHTTP1_MAX_CHUNK_SIZE (16 * 1024 * 1024)
#endif


#ifndef SOCKETHTTP1_MAX_CHUNK_EXT
#define SOCKETHTTP1_MAX_CHUNK_EXT 1024
#endif


#ifndef SOCKETHTTP1_MAX_TRAILER_SIZE
#define SOCKETHTTP1_MAX_TRAILER_SIZE (4 * 1024)
#endif


#ifndef SOCKETHTTP1_MAX_HEADER_LINE
#define SOCKETHTTP1_MAX_HEADER_LINE (16 * 1024)
#endif


#ifndef SOCKETHTTP1_TRAILER_ENTRY_OVERHEAD
#define SOCKETHTTP1_TRAILER_ENTRY_OVERHEAD 32
#endif


#ifndef SOCKETHTTP1_INT_STRING_BUFSIZE
#define SOCKETHTTP1_INT_STRING_BUFSIZE 24
#endif


#ifndef SOCKETHTTP1_CONTENT_LENGTH_BUFSIZE
#define SOCKETHTTP1_CONTENT_LENGTH_BUFSIZE 48
#endif


extern const Except_T SocketHTTP1_ParseError;


extern const Except_T SocketHTTP1_SerializeError;


typedef enum
{
  HTTP1_PARSE_REQUEST,
  HTTP1_PARSE_RESPONSE
} SocketHTTP1_ParseMode;


typedef enum
{
  HTTP1_STATE_START,
  HTTP1_STATE_HEADERS,
  HTTP1_STATE_BODY,
  HTTP1_STATE_CHUNK_SIZE,
  HTTP1_STATE_CHUNK_DATA,
  HTTP1_STATE_CHUNK_END,
  HTTP1_STATE_TRAILERS,
  HTTP1_STATE_COMPLETE,
  HTTP1_STATE_ERROR
} SocketHTTP1_State;


typedef enum
{
  HTTP1_OK = 0,
  HTTP1_INCOMPLETE,
  HTTP1_ERROR,

  HTTP1_ERROR_LINE_TOO_LONG,
  HTTP1_ERROR_INVALID_METHOD,
  HTTP1_ERROR_INVALID_URI,
  HTTP1_ERROR_INVALID_VERSION,
  HTTP1_ERROR_INVALID_STATUS,
  HTTP1_ERROR_INVALID_HEADER_NAME,
  HTTP1_ERROR_INVALID_HEADER_VALUE,
  HTTP1_ERROR_HEADER_TOO_LARGE,
  HTTP1_ERROR_TOO_MANY_HEADERS,
  HTTP1_ERROR_INVALID_CONTENT_LENGTH,
  HTTP1_ERROR_INVALID_CHUNK_SIZE,
  HTTP1_ERROR_CHUNK_TOO_LARGE,
  HTTP1_ERROR_BODY_TOO_LARGE,
  HTTP1_ERROR_INVALID_TRAILER,
  HTTP1_ERROR_UNSUPPORTED_TRANSFER_CODING,
  HTTP1_ERROR_UNEXPECTED_EOF,
  HTTP1_ERROR_SMUGGLING_DETECTED

} SocketHTTP1_Result;


typedef enum
{
  HTTP1_BODY_NONE,
  HTTP1_BODY_CONTENT_LENGTH,
  HTTP1_BODY_CHUNKED,
  HTTP1_BODY_UNTIL_CLOSE
} SocketHTTP1_BodyMode;


typedef struct
{
  size_t max_request_line;
  size_t max_header_name;
  size_t max_header_value;
  size_t max_headers;
  size_t max_header_size;
  size_t max_chunk_size;
  size_t max_chunk_ext;
  size_t max_trailer_size;
  size_t max_header_line;
  size_t trailer_entry_overhead;

  int allow_obs_fold;
  int strict_mode;
  size_t max_decompressed_size;

} SocketHTTP1_Config;


typedef struct SocketHTTP1_Parser *SocketHTTP1_Parser_T;


extern void SocketHTTP1_config_defaults (SocketHTTP1_Config *config);


extern SocketHTTP1_Parser_T
SocketHTTP1_Parser_new (SocketHTTP1_ParseMode mode,
                        const SocketHTTP1_Config *config,
                        Arena_T arena);


extern void SocketHTTP1_Parser_free (SocketHTTP1_Parser_T *parser);


extern void SocketHTTP1_Parser_reset (SocketHTTP1_Parser_T parser);


extern SocketHTTP1_Result
SocketHTTP1_Parser_execute (SocketHTTP1_Parser_T parser,
                            const char *data,
                            size_t len,
                            size_t *consumed);


extern SocketHTTP1_State SocketHTTP1_Parser_state (SocketHTTP1_Parser_T parser);


extern const SocketHTTP_Request *
SocketHTTP1_Parser_get_request (SocketHTTP1_Parser_T parser);


extern const SocketHTTP_Response *
SocketHTTP1_Parser_get_response (SocketHTTP1_Parser_T parser);


extern SocketHTTP1_BodyMode
SocketHTTP1_Parser_body_mode (SocketHTTP1_Parser_T parser);


extern int64_t SocketHTTP1_Parser_content_length (SocketHTTP1_Parser_T parser);


extern int64_t SocketHTTP1_Parser_body_remaining (SocketHTTP1_Parser_T parser);


extern SocketHTTP1_Result
SocketHTTP1_Parser_read_body (SocketHTTP1_Parser_T parser,
                              const char *input,
                              size_t input_len,
                              size_t *consumed,
                              char *output,
                              size_t output_len,
                              size_t *written);


extern int SocketHTTP1_Parser_body_complete (SocketHTTP1_Parser_T parser);


extern SocketHTTP_Headers_T
SocketHTTP1_Parser_get_trailers (SocketHTTP1_Parser_T parser);


extern int SocketHTTP1_Parser_should_keepalive (SocketHTTP1_Parser_T parser);


extern int SocketHTTP1_Parser_is_upgrade (SocketHTTP1_Parser_T parser);


extern const char *
SocketHTTP1_Parser_upgrade_protocol (SocketHTTP1_Parser_T parser);


extern int SocketHTTP1_Parser_expects_continue (SocketHTTP1_Parser_T parser);


extern ssize_t SocketHTTP1_serialize_request (const SocketHTTP_Request *request,
                                              char *output,
                                              size_t output_size);


extern ssize_t
SocketHTTP1_serialize_response (const SocketHTTP_Response *response,
                                char *output,
                                size_t output_size);


extern ssize_t SocketHTTP1_serialize_headers (SocketHTTP_Headers_T headers,
                                              char *output,
                                              size_t output_size);


extern ssize_t SocketHTTP1_chunk_encode (const void *data,
                                         size_t len,
                                         char *output,
                                         size_t output_size);


extern ssize_t SocketHTTP1_chunk_final (char *output,
                                        size_t output_size,
                                        SocketHTTP_Headers_T trailers);


extern size_t SocketHTTP1_chunk_encode_size (size_t data_len);

#if SOCKETHTTP1_HAS_COMPRESSION


typedef struct SocketHTTP1_Decoder *SocketHTTP1_Decoder_T;


typedef struct SocketHTTP1_Encoder *SocketHTTP1_Encoder_T;


typedef enum
{
  HTTP1_COMPRESS_FAST = 1,
  HTTP1_COMPRESS_DEFAULT = 6,
  HTTP1_COMPRESS_BEST = 9
} SocketHTTP1_CompressLevel;


extern SocketHTTP1_Decoder_T
SocketHTTP1_Decoder_new (SocketHTTP_Coding coding,
                         const SocketHTTP1_Config *cfg,
                         Arena_T arena);


extern void SocketHTTP1_Decoder_free (SocketHTTP1_Decoder_T *decoder);


extern SocketHTTP1_Result
SocketHTTP1_Decoder_decode (SocketHTTP1_Decoder_T decoder,
                            const unsigned char *input,
                            size_t input_len,
                            size_t *consumed,
                            unsigned char *output,
                            size_t output_len,
                            size_t *written);


extern SocketHTTP1_Result
SocketHTTP1_Decoder_finish (SocketHTTP1_Decoder_T decoder,
                            unsigned char *output,
                            size_t output_len,
                            size_t *written);


extern SocketHTTP1_Encoder_T
SocketHTTP1_Encoder_new (SocketHTTP_Coding coding,
                         SocketHTTP1_CompressLevel level,
                         const SocketHTTP1_Config *cfg,
                         Arena_T arena);


extern void SocketHTTP1_Encoder_free (SocketHTTP1_Encoder_T *encoder);


extern ssize_t SocketHTTP1_Encoder_encode (SocketHTTP1_Encoder_T encoder,
                                           const unsigned char *input,
                                           size_t input_len,
                                           unsigned char *output,
                                           size_t output_len,
                                           int flush);


extern ssize_t SocketHTTP1_Encoder_finish (SocketHTTP1_Encoder_T encoder,
                                           unsigned char *output,
                                           size_t output_len);

#endif


extern const char *SocketHTTP1_result_string (SocketHTTP1_Result result);


#endif
