/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETHTTP_INCLUDED
#define SOCKETHTTP_INCLUDED

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#include "core/Arena.h"
#include "core/Except.h"
#include "core/SocketConfig.h"


#ifndef SOCKETHTTP_MAX_HEADER_NAME
#define SOCKETHTTP_MAX_HEADER_NAME 256
#endif


#ifndef SOCKETHTTP_MAX_HEADER_VALUE
#define SOCKETHTTP_MAX_HEADER_VALUE (8 * 1024)
#endif


#ifndef SOCKETHTTP_MAX_HEADER_SIZE
#define SOCKETHTTP_MAX_HEADER_SIZE (64 * 1024)
#endif


#ifndef SOCKETHTTP_MAX_HEADERS
#define SOCKETHTTP_MAX_HEADERS 100
#endif


#ifndef SOCKETHTTP_MAX_URI_LEN
#define SOCKETHTTP_MAX_URI_LEN (8 * 1024)
#endif


#define SOCKETHTTP_DATE_BUFSIZE 30


#define SOCKETHTTP_CONTENT_RANGE_BUFSIZE 80


#define HTTP_DEFAULT_PORT SOCKET_DEFAULT_HTTP_PORT


#define HTTPS_DEFAULT_PORT SOCKET_DEFAULT_HTTPS_PORT


#define HTTP_CHAR_NUL 0x00
#define HTTP_CHAR_CR 0x0D
#define HTTP_CHAR_LF 0x0A
#define HTTP_CHAR_SPACE 0x20
#define HTTP_CHAR_DEL 0x7F


#define HTTP_CHAR_UPPER_A 0x41
#define HTTP_CHAR_UPPER_Z 0x5A


#define HTTP_STATUS_CODE_MIN 100
#define HTTP_STATUS_CODE_MAX 599


extern const Except_T SocketHTTP_Failed;


extern const Except_T SocketHTTP_ParseError;


extern const Except_T SocketHTTP_InvalidURI;


extern const Except_T SocketHTTP_InvalidHeader;


typedef enum
{
  HTTP_VERSION_0_9 = 9,
  HTTP_VERSION_1_0 = 10,
  HTTP_VERSION_1_1 = 11,
  HTTP_VERSION_2 = 20,
  HTTP_VERSION_3 = 30
} SocketHTTP_Version;


extern const char *SocketHTTP_version_string (SocketHTTP_Version version);


extern SocketHTTP_Version
SocketHTTP_version_parse (const char *str, size_t len);


typedef enum
{
  HTTP_METHOD_GET = 0,

  HTTP_METHOD_HEAD,

  HTTP_METHOD_POST,

  HTTP_METHOD_PUT,

  HTTP_METHOD_DELETE,

  HTTP_METHOD_CONNECT,

  HTTP_METHOD_OPTIONS,

  HTTP_METHOD_TRACE,

  HTTP_METHOD_PATCH,

  HTTP_METHOD_UNKNOWN = -1
} SocketHTTP_Method;


typedef struct
{
  unsigned safe : 1;
  unsigned idempotent : 1;

  unsigned cacheable : 1;
  unsigned has_body : 1;
  unsigned response_body : 1;

} SocketHTTP_MethodProperties;


extern const char *SocketHTTP_method_name (SocketHTTP_Method method);


extern SocketHTTP_Method SocketHTTP_method_parse (const char *str, size_t len);


extern SocketHTTP_MethodProperties
SocketHTTP_method_properties (SocketHTTP_Method method);


extern int SocketHTTP_method_valid (const char *str, size_t len);


typedef enum
{

  HTTP_STATUS_CONTINUE = 100,
  HTTP_STATUS_SWITCHING_PROTOCOLS = 101,
  HTTP_STATUS_PROCESSING = 102,
  HTTP_STATUS_EARLY_HINTS = 103,


  HTTP_STATUS_OK = 200,
  HTTP_STATUS_CREATED = 201,
  HTTP_STATUS_ACCEPTED = 202,
  HTTP_STATUS_NON_AUTHORITATIVE = 203,
  HTTP_STATUS_NO_CONTENT = 204,
  HTTP_STATUS_RESET_CONTENT = 205,
  HTTP_STATUS_PARTIAL_CONTENT = 206,
  HTTP_STATUS_MULTI_STATUS = 207,
  HTTP_STATUS_ALREADY_REPORTED = 208,
  HTTP_STATUS_IM_USED = 226,


  HTTP_STATUS_MULTIPLE_CHOICES = 300,
  HTTP_STATUS_MOVED_PERMANENTLY = 301,
  HTTP_STATUS_FOUND = 302,
  HTTP_STATUS_SEE_OTHER = 303,
  HTTP_STATUS_NOT_MODIFIED = 304,
  HTTP_STATUS_USE_PROXY = 305,
  HTTP_STATUS_TEMPORARY_REDIRECT = 307,
  HTTP_STATUS_PERMANENT_REDIRECT = 308,


  HTTP_STATUS_BAD_REQUEST = 400,
  HTTP_STATUS_UNAUTHORIZED = 401,
  HTTP_STATUS_PAYMENT_REQUIRED = 402,
  HTTP_STATUS_FORBIDDEN = 403,
  HTTP_STATUS_NOT_FOUND = 404,
  HTTP_STATUS_METHOD_NOT_ALLOWED = 405,
  HTTP_STATUS_NOT_ACCEPTABLE = 406,
  HTTP_STATUS_PROXY_AUTH_REQUIRED = 407,
  HTTP_STATUS_REQUEST_TIMEOUT = 408,
  HTTP_STATUS_CONFLICT = 409,
  HTTP_STATUS_GONE = 410,
  HTTP_STATUS_LENGTH_REQUIRED = 411,
  HTTP_STATUS_PRECONDITION_FAILED = 412,
  HTTP_STATUS_CONTENT_TOO_LARGE = 413,
  HTTP_STATUS_URI_TOO_LONG = 414,
  HTTP_STATUS_UNSUPPORTED_MEDIA_TYPE = 415,
  HTTP_STATUS_RANGE_NOT_SATISFIABLE = 416,
  HTTP_STATUS_EXPECTATION_FAILED = 417,
  HTTP_STATUS_IM_A_TEAPOT = 418,
  HTTP_STATUS_MISDIRECTED_REQUEST = 421,
  HTTP_STATUS_UNPROCESSABLE_CONTENT = 422,
  HTTP_STATUS_LOCKED = 423,
  HTTP_STATUS_FAILED_DEPENDENCY = 424,
  HTTP_STATUS_TOO_EARLY = 425,
  HTTP_STATUS_UPGRADE_REQUIRED = 426,
  HTTP_STATUS_PRECONDITION_REQUIRED = 428,
  HTTP_STATUS_TOO_MANY_REQUESTS = 429,
  HTTP_STATUS_HEADER_TOO_LARGE = 431,
  HTTP_STATUS_UNAVAILABLE_LEGAL = 451,


  HTTP_STATUS_INTERNAL_ERROR = 500,
  HTTP_STATUS_NOT_IMPLEMENTED = 501,
  HTTP_STATUS_BAD_GATEWAY = 502,
  HTTP_STATUS_SERVICE_UNAVAILABLE = 503,
  HTTP_STATUS_GATEWAY_TIMEOUT = 504,
  HTTP_STATUS_VERSION_NOT_SUPPORTED = 505,
  HTTP_STATUS_VARIANT_ALSO_NEGOTIATES = 506,
  HTTP_STATUS_INSUFFICIENT_STORAGE = 507,
  HTTP_STATUS_LOOP_DETECTED = 508,
  HTTP_STATUS_NOT_EXTENDED = 510,
  HTTP_STATUS_NETWORK_AUTH_REQUIRED = 511
} SocketHTTP_StatusCode;


#define HTTP_STATUS_CODE_MIN 100

#define HTTP_STATUS_CODE_MAX 599


#define HTTP_STATUS_1XX_MIN HTTP_STATUS_CONTINUE
#define HTTP_STATUS_1XX_MAX 199
#define HTTP_STATUS_2XX_MIN HTTP_STATUS_OK
#define HTTP_STATUS_2XX_MAX 299
#define HTTP_STATUS_3XX_MIN HTTP_STATUS_MULTIPLE_CHOICES
#define HTTP_STATUS_3XX_MAX 399
#define HTTP_STATUS_4XX_MIN HTTP_STATUS_BAD_REQUEST
#define HTTP_STATUS_4XX_MAX 499
#define HTTP_STATUS_5XX_MIN HTTP_STATUS_INTERNAL_ERROR
#define HTTP_STATUS_5XX_MAX 599


#define HTTP_STATUS_IS_INFORMATIONAL(c) ((c) >= 100 && (c) < 200)
#define HTTP_STATUS_IS_SUCCESS(c) ((c) >= 200 && (c) < 300)
#define HTTP_STATUS_IS_REDIRECT(c) ((c) >= 300 && (c) < 400)
#define HTTP_STATUS_IS_CLIENT_ERROR(c) ((c) >= 400 && (c) < 500)
#define HTTP_STATUS_IS_SERVER_ERROR(c) ((c) >= 500 && (c) < 600)


typedef enum
{
  HTTP_STATUS_INFORMATIONAL = 1,
  HTTP_STATUS_SUCCESSFUL = 2,
  HTTP_STATUS_REDIRECTION = 3,
  HTTP_STATUS_CLIENT_ERROR = 4,
  HTTP_STATUS_SERVER_ERROR = 5
} SocketHTTP_StatusCategory;


extern const char *SocketHTTP_status_reason (int code);


extern SocketHTTP_StatusCategory SocketHTTP_status_category (int code);


extern int SocketHTTP_status_valid (int code);


typedef struct
{
  const char *name;
  size_t name_len;
  const char *value;
  size_t value_len;
} SocketHTTP_Header;


typedef struct SocketHTTP_Headers *SocketHTTP_Headers_T;


extern SocketHTTP_Headers_T SocketHTTP_Headers_new (Arena_T arena);


extern void SocketHTTP_Headers_clear (SocketHTTP_Headers_T headers);


extern int SocketHTTP_Headers_add (SocketHTTP_Headers_T headers,
                                   const char *name,
                                   const char *value);


extern int SocketHTTP_Headers_add_n (SocketHTTP_Headers_T headers,
                                     const char *name,
                                     size_t name_len,
                                     const char *value,
                                     size_t value_len);


extern int SocketHTTP_Headers_add_pseudo_n (SocketHTTP_Headers_T headers,
                                            const char *name,
                                            size_t name_len,
                                            const char *value,
                                            size_t value_len);


extern int SocketHTTP_Headers_add_ref (SocketHTTP_Headers_T headers,
                                       const char *name,
                                       size_t name_len,
                                       const char *value,
                                       size_t value_len);


extern int SocketHTTP_Headers_materialize (SocketHTTP_Headers_T headers);


extern int SocketHTTP_Headers_set (SocketHTTP_Headers_T headers,
                                   const char *name,
                                   const char *value);


extern const char *
SocketHTTP_Headers_get (SocketHTTP_Headers_T headers, const char *name);


extern const char *SocketHTTP_Headers_get_n (SocketHTTP_Headers_T headers,
                                             const char *name,
                                             size_t name_len);


extern int SocketHTTP_Headers_get_int (SocketHTTP_Headers_T headers,
                                       const char *name,
                                       int64_t *value);


extern size_t SocketHTTP_Headers_get_all (SocketHTTP_Headers_T headers,
                                          const char *name,
                                          const char **values,
                                          size_t max_values);


extern size_t SocketHTTP_Headers_get_all_n (SocketHTTP_Headers_T headers,
                                            const char *name,
                                            size_t name_len,
                                            const char **values,
                                            size_t max_values);


extern int
SocketHTTP_Headers_has (SocketHTTP_Headers_T headers, const char *name);


extern int SocketHTTP_Headers_has_n (SocketHTTP_Headers_T headers,
                                     const char *name,
                                     size_t name_len);


extern int SocketHTTP_Headers_contains (SocketHTTP_Headers_T headers,
                                        const char *name,
                                        const char *token);


extern int SocketHTTP_Headers_contains_n (SocketHTTP_Headers_T headers,
                                          const char *name,
                                          size_t name_len,
                                          const char *token,
                                          size_t token_len);


extern int
SocketHTTP_Headers_remove (SocketHTTP_Headers_T headers, const char *name);


extern int
SocketHTTP_Headers_remove_all (SocketHTTP_Headers_T headers, const char *name);


extern size_t SocketHTTP_Headers_count (SocketHTTP_Headers_T headers);


extern const SocketHTTP_Header *
SocketHTTP_Headers_at (SocketHTTP_Headers_T headers, size_t index);


typedef int (*SocketHTTP_HeaderCallback) (const char *name,
                                          size_t name_len,
                                          const char *value,
                                          size_t value_len,
                                          void *userdata);


extern int SocketHTTP_Headers_iterate (SocketHTTP_Headers_T headers,
                                       SocketHTTP_HeaderCallback callback,
                                       void *userdata);


extern int SocketHTTP_header_name_valid (const char *name, size_t len);


extern int SocketHTTP_header_value_valid (const char *value, size_t len);


typedef struct
{
  const char *scheme;

  size_t scheme_len;
  const char *userinfo;

  size_t userinfo_len;
  const char *host;

  size_t host_len;
  int port;
  const char *path;

  size_t path_len;
  const char *query;
  size_t query_len;
  const char *fragment;
  size_t fragment_len;
} SocketHTTP_URI;


typedef enum
{
  URI_PARSE_OK = 0,
  URI_PARSE_ERROR,
  URI_PARSE_INVALID_SCHEME,
  URI_PARSE_INVALID_HOST,

  URI_PARSE_INVALID_PORT,
  URI_PARSE_INVALID_PATH,

  URI_PARSE_INVALID_QUERY,
  URI_PARSE_TOO_LONG
} SocketHTTP_URIResult;


extern SocketHTTP_URIResult SocketHTTP_URI_parse (const char *uri,
                                                  size_t len,
                                                  SocketHTTP_URI *result,
                                                  Arena_T arena);


extern const char *SocketHTTP_URI_result_string (SocketHTTP_URIResult result);


extern int
SocketHTTP_URI_get_port (const SocketHTTP_URI *uri, int default_port);


extern int SocketHTTP_URI_is_secure (const SocketHTTP_URI *uri);


extern ssize_t SocketHTTP_URI_encode (const char *input,
                                      size_t len,
                                      char *output,
                                      size_t output_size);


extern ssize_t SocketHTTP_URI_decode (const char *input,
                                      size_t len,
                                      char *output,
                                      size_t output_size);


extern ssize_t SocketHTTP_URI_build (const SocketHTTP_URI *uri,
                                     char *output,
                                     size_t output_size);


extern int
SocketHTTP_date_parse (const char *date_str, size_t len, time_t *time_out);


extern int SocketHTTP_date_format (time_t t, char *output);

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcomment"
#endif


typedef struct
{
  const char *type;

  size_t type_len;
  const char *subtype;
  size_t subtype_len;
  const char *charset;
  size_t charset_len;
  const char *boundary;

  size_t boundary_len;
} SocketHTTP_MediaType;

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif


extern int SocketHTTP_MediaType_parse (const char *value,
                                       size_t len,
                                       SocketHTTP_MediaType *result,
                                       Arena_T arena);


extern int SocketHTTP_MediaType_matches (const SocketHTTP_MediaType *type,
                                         const char *pattern);


typedef struct
{
  const char *value;

  size_t value_len;
  float quality;

} SocketHTTP_QualityValue;


extern size_t SocketHTTP_parse_accept (const char *value,
                                       size_t len,
                                       SocketHTTP_QualityValue *results,
                                       size_t max_results,
                                       Arena_T arena);


typedef enum
{
  HTTP_CODING_IDENTITY = 0,
  HTTP_CODING_CHUNKED,
  HTTP_CODING_GZIP,
  HTTP_CODING_DEFLATE,
  HTTP_CODING_COMPRESS,
  HTTP_CODING_BR,
  HTTP_CODING_UNKNOWN = -1
} SocketHTTP_Coding;


extern SocketHTTP_Coding SocketHTTP_coding_parse (const char *name, size_t len);


extern const char *SocketHTTP_coding_name (SocketHTTP_Coding coding);


typedef struct
{
  SocketHTTP_Method method;
  SocketHTTP_Version version;


  const char *scheme;

  const char *authority;

  const char *path;


  SocketHTTP_Headers_T headers;


  int has_body;
  int64_t content_length;
} SocketHTTP_Request;


typedef struct
{
  SocketHTTP_Version version;
  int status_code;
  const char *reason_phrase;


  SocketHTTP_Headers_T headers;


  int has_body;
  int64_t content_length;

} SocketHTTP_Response;


#endif
