/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "socket/SocketProxy-private.h"
#include "socket/SocketProxy.h"

#include "core/SocketCrypto.h"

#include "http/SocketHTTP1.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>


#define CONN_ERROR_MSG(conn, ...) \
  snprintf ((conn)->error_buf, sizeof ((conn)->error_buf), __VA_ARGS__)


#define SOCKET_PROXY_CREDS_SEPARATOR_LEN 1


#define SOCKET_PROXY_CREDS_NULL_TERM 1


#define SOCKET_PROXY_CREDS_OVERHEAD \
  (SOCKET_PROXY_CREDS_SEPARATOR_LEN + SOCKET_PROXY_CREDS_NULL_TERM)


#define SOCKET_PROXY_CREDENTIALS_BUFSIZE                         \
  (SOCKET_PROXY_MAX_USERNAME_LEN + SOCKET_PROXY_MAX_PASSWORD_LEN \
   + SOCKET_PROXY_CREDS_OVERHEAD)


#define SOCKET_PROXY_BASIC_AUTH_PREFIX_LEN (sizeof ("Basic ") - 1)


#define SOCKET_PROXY_BASE64_PADDING 32


#define SOCKET_PROXY_AUTH_HEADER_BUFSIZE      \
  ((SOCKET_PROXY_CREDENTIALS_BUFSIZE * 4 / 3) \
   + SOCKET_PROXY_BASIC_AUTH_PREFIX_LEN + SOCKET_PROXY_BASE64_PADDING)


#define SOCKET_PROXY_CRLF_SIZE (sizeof ("\r\n") - 1)


static int
proxy_http_append_formatted (struct SocketProxy_Conn_T *conn,
                             char *buf,
                             size_t *len,
                             size_t *remaining,
                             const char *error_msg,
                             const char *fmt,
                             ...)
{
  va_list args;
  int n;

  va_start (args, fmt);
  n = vsnprintf (buf + *len, *remaining, fmt, args);
  va_end (args);

  if (n < 0 || (size_t)n >= *remaining)
    {
      CONN_ERROR_MSG (conn, "%s", error_msg);
      return -1;
    }

  *len += (size_t)n;
  *remaining -= (size_t)n;
  return 0;
}


static int
build_basic_auth (const char *username,
                  const char *password,
                  char *output,
                  size_t output_size)
{
  char credentials[SOCKET_PROXY_CREDENTIALS_BUFSIZE];
  size_t cred_len;
  ssize_t encoded_len;
  size_t base64_size;


  cred_len = (size_t)snprintf (
      credentials, sizeof (credentials), "%s:%s", username, password);
  if (cred_len >= sizeof (credentials))
    {
      SocketCrypto_secure_clear (credentials, sizeof (credentials));
      return -1;
    }


  base64_size = SocketCrypto_base64_encoded_size (cred_len);
  if (SOCKET_PROXY_BASIC_AUTH_PREFIX_LEN + base64_size > output_size)
    {
      SocketCrypto_secure_clear (credentials, sizeof (credentials));
      return -1;
    }


  memcpy (output, "Basic ", SOCKET_PROXY_BASIC_AUTH_PREFIX_LEN);


  encoded_len = SocketCrypto_base64_encode (
      credentials,
      cred_len,
      output + SOCKET_PROXY_BASIC_AUTH_PREFIX_LEN,
      output_size - SOCKET_PROXY_BASIC_AUTH_PREFIX_LEN);


  SocketCrypto_secure_clear (credentials, sizeof (credentials));

  return (encoded_len < 0) ? -1 : 0;
}


static int
append_request_line (struct SocketProxy_Conn_T *conn,
                     char *buf,
                     size_t *len,
                     size_t *remaining)
{
  return proxy_http_append_formatted (conn,
                                      buf,
                                      len,
                                      remaining,
                                      "Request line too long",
                                      "CONNECT %s:%d HTTP/1.1\r\n",
                                      conn->target_host,
                                      conn->target_port);
}


static int
append_host_header (struct SocketProxy_Conn_T *conn,
                    char *buf,
                    size_t *len,
                    size_t *remaining)
{
  return proxy_http_append_formatted (conn,
                                      buf,
                                      len,
                                      remaining,
                                      "Host header too long",
                                      "Host: %s:%d\r\n",
                                      conn->target_host,
                                      conn->target_port);
}


static int
append_auth_header (struct SocketProxy_Conn_T *conn,
                    char *buf,
                    size_t *len,
                    size_t *remaining)
{
  char auth_header[SOCKET_PROXY_AUTH_HEADER_BUFSIZE];
  int result;

  if (conn->username == NULL || conn->password == NULL)
    return 0;

  if (build_basic_auth (
          conn->username, conn->password, auth_header, sizeof (auth_header))
      < 0)
    {
      CONN_ERROR_MSG (conn, "Failed to build auth header");
      return -1;
    }

  result = proxy_http_append_formatted (conn,
                                        buf,
                                        len,
                                        remaining,
                                        "Auth header too long",
                                        "Proxy-Authorization: %s\r\n",
                                        auth_header);


  SocketCrypto_secure_clear (auth_header, sizeof (auth_header));

  return result;
}


static int
append_extra_headers (struct SocketProxy_Conn_T *conn,
                      char *buf,
                      size_t *len,
                      size_t *remaining)
{
  ssize_t headers_len;

  if (conn->extra_headers == NULL)
    return 0;

  headers_len = SocketHTTP1_serialize_headers (
      conn->extra_headers, buf + *len, *remaining);
  if (headers_len < 0)
    {
      CONN_ERROR_MSG (conn, "Extra headers too long");
      return -1;
    }

  *len += (size_t)headers_len;
  *remaining -= (size_t)headers_len;
  return 0;
}


static int
append_request_terminator (struct SocketProxy_Conn_T *conn,
                           char *buf,
                           size_t *len,
                           size_t *remaining)
{
  return proxy_http_append_formatted (
      conn, buf, len, remaining, "Request terminator too small", "\r\n");
}


int
proxy_http_send_connect (struct SocketProxy_Conn_T *conn)
{
  char *buf = (char *)conn->send_buf;
  size_t len = 0;
  size_t remaining = sizeof (conn->send_buf);


  if (append_request_line (conn, buf, &len, &remaining) < 0)
    return -1;


  if (append_host_header (conn, buf, &len, &remaining) < 0)
    return -1;


  if (append_auth_header (conn, buf, &len, &remaining) < 0)
    return -1;


  if (append_extra_headers (conn, buf, &len, &remaining) < 0)
    return -1;


  if (append_request_terminator (conn, buf, &len, &remaining) < 0)
    return -1;

  conn->send_len = len;
  conn->send_offset = 0;
  conn->proto_state = PROTO_STATE_HTTP_REQUEST_SENT;

  return 0;
}


static int
create_http_parser (struct SocketProxy_Conn_T *conn)
{
  SocketHTTP1_Config config;

  if (conn->http_parser != NULL)
    return 0;

  SocketHTTP1_config_defaults (&config);
  config.strict_mode = 1;

  conn->http_parser
      = SocketHTTP1_Parser_new (HTTP1_PARSE_RESPONSE, &config, conn->arena);
  if (conn->http_parser == NULL)
    {
      CONN_ERROR_MSG (conn, "Failed to create HTTP parser");
      return -1;
    }

  return 0;
}


static SocketProxy_Result
parse_http_response (struct SocketProxy_Conn_T *conn)
{
  SocketHTTP1_Result parse_result;
  size_t consumed;
  const SocketHTTP_Response *response;

  parse_result = SocketHTTP1_Parser_execute (conn->http_parser,
                                             (const char *)conn->recv_buf,
                                             conn->recv_len,
                                             &consumed);


  if (consumed > 0)
    {
      memmove (
          conn->recv_buf, conn->recv_buf + consumed, conn->recv_len - consumed);
      conn->recv_len -= consumed;
    }

  switch (parse_result)
    {
    case HTTP1_INCOMPLETE:
      return PROXY_IN_PROGRESS;

    case HTTP1_OK:
      response = SocketHTTP1_Parser_get_response (conn->http_parser);
      if (response == NULL)
        {
          CONN_ERROR_MSG (conn, "Failed to get parsed response");
          return PROXY_ERROR_PROTOCOL;
        }
      return proxy_http_status_to_result (response->status_code);

    case HTTP1_ERROR_SMUGGLING_DETECTED:
      CONN_ERROR_MSG (conn, "HTTP response smuggling detected");
      return PROXY_ERROR_PROTOCOL;

    default:
      CONN_ERROR_MSG (conn,
                      "HTTP parse error: %s",
                      SocketHTTP1_result_string (parse_result));
      return PROXY_ERROR_PROTOCOL;
    }
}


SocketProxy_Result
proxy_http_recv_response (struct SocketProxy_Conn_T *conn)
{
  if (create_http_parser (conn) < 0)
    return PROXY_ERROR_PROTOCOL;

  return parse_http_response (conn);
}


static SocketProxy_Result
handle_client_error_status (int status)
{
  switch (status)
    {
    case HTTP_STATUS_BAD_REQUEST:
      PROXY_ERROR_MSG ("HTTP 400 Bad Request");
      return PROXY_ERROR_PROTOCOL;

    case HTTP_STATUS_FORBIDDEN:
      PROXY_ERROR_MSG ("HTTP 403 Forbidden");
      return PROXY_ERROR_FORBIDDEN;

    case HTTP_STATUS_NOT_FOUND:
      PROXY_ERROR_MSG ("HTTP 404 Not Found");
      return PROXY_ERROR_HOST_UNREACHABLE;

    case HTTP_STATUS_PROXY_AUTH_REQUIRED:
      PROXY_ERROR_MSG ("HTTP 407 Proxy Authentication Required");
      return PROXY_ERROR_AUTH_REQUIRED;

    default:
      PROXY_ERROR_MSG ("HTTP %d Client Error", status);
      return PROXY_ERROR;
    }
}


static SocketProxy_Result
handle_server_error_status (int status)
{
  switch (status)
    {
    case HTTP_STATUS_INTERNAL_ERROR:
      PROXY_ERROR_MSG ("HTTP 500 Internal Server Error");
      return PROXY_ERROR;

    case HTTP_STATUS_BAD_GATEWAY:
      PROXY_ERROR_MSG ("HTTP 502 Bad Gateway");
      return PROXY_ERROR_HOST_UNREACHABLE;

    case HTTP_STATUS_SERVICE_UNAVAILABLE:
      PROXY_ERROR_MSG ("HTTP 503 Service Unavailable");
      return PROXY_ERROR;

    case HTTP_STATUS_GATEWAY_TIMEOUT:
      PROXY_ERROR_MSG ("HTTP 504 Gateway Timeout");
      return PROXY_ERROR_TIMEOUT;

    default:
      PROXY_ERROR_MSG ("HTTP %d Server Error", status);
      return PROXY_ERROR;
    }
}


SocketProxy_Result
proxy_http_status_to_result (int status)
{
  if (status >= HTTP_STATUS_2XX_MIN && status <= HTTP_STATUS_2XX_MAX)
    return PROXY_OK;


  if (status >= HTTP_STATUS_4XX_MIN && status <= HTTP_STATUS_4XX_MAX)
    return handle_client_error_status (status);


  if (status >= HTTP_STATUS_5XX_MIN)
    return handle_server_error_status (status);


  PROXY_ERROR_MSG ("Unexpected HTTP status: %d", status);
  return PROXY_ERROR_PROTOCOL;
}
