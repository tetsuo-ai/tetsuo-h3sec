/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "core/SocketUtil.h"
#include "http/SocketHPACK.h"
#include "http/SocketHTTP.h"
#include "http/SocketHTTP2-private.h"
#include "socket/Socket.h"

#if SOCKET_HAS_TLS
#include "tls/SocketTLS.h"
#include <openssl/ssl.h>
#endif


#define HTTP2_TE_HEADER_LEN 2
#define HTTP2_STATUS_CODE_LEN 3
#define HTTP2_TRAILERS_LEN STRLEN_LIT ("trailers")
#define HTTP2_CONNECT_METHOD_LEN STRLEN_LIT ("CONNECT")
#define DECIMAL_BASE 10


static const struct
{
  const char *name;
  size_t len;
} http2_forbidden_headers[]
    = { { "connection", STRLEN_LIT ("connection") },
        { "keep-alive", STRLEN_LIT ("keep-alive") },
        { "proxy-authenticate", STRLEN_LIT ("proxy-authenticate") },
        { "proxy-authorization", STRLEN_LIT ("proxy-authorization") },
        { "te", STRLEN_LIT ("te") },
        { "trailers", STRLEN_LIT ("trailers") },
        { "transfer-encoding", STRLEN_LIT ("transfer-encoding") },
        { "upgrade", STRLEN_LIT ("upgrade") } };

#define HTTP2_FORBIDDEN_HEADER_COUNT \
  (sizeof (http2_forbidden_headers) / sizeof (http2_forbidden_headers[0]))


static int
compare_forbidden_header (const void *key, const void *elem)
{
  const SocketHPACK_Header *header = (const SocketHPACK_Header *)key;
  const struct
  {
    const char *name;
    size_t len;
  } *entry = elem;


  if (header->name_len < entry->len)
    return -1;
  if (header->name_len > entry->len)
    return 1;


  return strncasecmp (header->name, entry->name, entry->len);
}

int
http2_field_has_uppercase (const char *name, size_t len)
{
  for (size_t i = 0; i < len; i++)
    {
      unsigned char c = (unsigned char)name[i];
      if (c >= HTTP_CHAR_UPPER_A && c <= HTTP_CHAR_UPPER_Z)
        return 1;
    }
  return 0;
}

int
http2_field_has_prohibited_chars (const char *data, size_t len)
{
  for (size_t i = 0; i < len; i++)
    {
      unsigned char c = (unsigned char)data[i];

      if (c == HTTP_CHAR_NUL || c == HTTP_CHAR_CR || c == HTTP_CHAR_LF)
        return 1;
    }
  return 0;
}

int
http2_field_name_has_prohibited_chars (const char *name, size_t len)
{
  for (size_t i = 0; i < len; i++)
    {
      unsigned char c = (unsigned char)name[i];


      if (c <= HTTP_CHAR_SPACE)
        return 1;


      if (c >= HTTP_CHAR_UPPER_A && c <= HTTP_CHAR_UPPER_Z)
        return 1;


      if (c >= HTTP_CHAR_DEL)
        return 1;


      if (c == ':' && i > 0)
        return 1;
    }
  return 0;
}

int
http2_field_has_boundary_whitespace (const char *value, size_t len)
{
  if (len == 0)
    return 0;


  unsigned char first = (unsigned char)value[0];
  if (first == ' ' || first == '\t')
    return 1;


  unsigned char last = (unsigned char)value[len - 1];
  if (last == ' ' || last == '\t')
    return 1;

  return 0;
}


int
http2_is_connection_header_forbidden (const SocketHPACK_Header *header)
{
  if (header == NULL || header->name == NULL)
    return 0;


  const void *found = bsearch (header,
                               http2_forbidden_headers,
                               HTTP2_FORBIDDEN_HEADER_COUNT,
                               sizeof (http2_forbidden_headers[0]),
                               compare_forbidden_header);

  if (found == NULL)
    return 0;


  const struct
  {
    const char *name;
    size_t len;
  } *entry = found;

  if (entry->len == HTTP2_TE_HEADER_LEN)
    return 0;

  return 1;
}

int
http2_validate_te_header (const char *value, size_t len)
{
  if (len == 0 || value == NULL)
    return 0;


  if (len == HTTP2_TRAILERS_LEN
      && memcmp (value, "trailers", HTTP2_TRAILERS_LEN) == 0)
    return 0;


  return -1;
}

int
http2_validate_regular_header (const SocketHPACK_Header *header)
{
  if (header == NULL)
    return -1;


  if (http2_field_name_has_prohibited_chars (header->name, header->name_len))
    return -1;


  if (http2_field_has_prohibited_chars (header->value, header->value_len))
    return -1;


  if (http2_field_has_boundary_whitespace (header->value, header->value_len))
    return -1;


  if (http2_is_connection_header_forbidden (header))
    return -1;


  if (header->name_len == STRLEN_LIT ("te")
      && memcmp (header->name, "te", STRLEN_LIT ("te")) == 0)
    {
      if (http2_validate_te_header (header->value, header->value_len) != 0)
        return -1;
    }

  return 0;
}


#if SOCKET_HAS_TLS


static int
pattern_contains (const char *cipher, const char *pattern)
{
  return strstr (cipher, pattern) != NULL;
}

static int
pattern_starts_with (const char *cipher, const char *pattern)
{
  return strncmp (cipher, pattern, strlen (pattern)) == 0;
}

static int
pattern_contains_excluding_3des (const char *cipher, const char *pattern)
{
  if (strstr (cipher, pattern) == NULL)
    return 0;
  if (strstr (cipher, "3DES") != NULL)
    return 0;
  if (strstr (cipher, "DES-CBC3") != NULL)
    return 0;
  return 1;
}


static const struct
{
  const char *pattern;
  int (*matcher) (const char *cipher, const char *pattern);
} forbidden_cipher_patterns[] = { { "NULL", pattern_contains },
                                  { "EXPORT", pattern_contains },
                                  { "RC4", pattern_contains },
                                  { "3DES", pattern_contains },
                                  { "DES-CBC3", pattern_contains },
                                  { "ADH", pattern_contains },
                                  { "AECDH", pattern_contains },
                                  { "aNULL", pattern_starts_with },
                                  { "-DES-", pattern_contains_excluding_3des },
                                  { "MD5", pattern_contains } };

#define FORBIDDEN_CIPHER_COUNT \
  (sizeof (forbidden_cipher_patterns) / sizeof (forbidden_cipher_patterns[0]))

static int
http2_is_cipher_forbidden (const char *cipher)
{
  if (cipher == NULL)
    return 1;

  for (size_t i = 0; i < FORBIDDEN_CIPHER_COUNT; i++)
    {
      if (forbidden_cipher_patterns[i].matcher (
              cipher, forbidden_cipher_patterns[i].pattern))
        return 1;
    }

  return 0;
}

#endif

SocketHTTP2_TLSResult
SocketHTTP2_validate_tls (Socket_T socket)
{
  if (socket == NULL)
    return HTTP2_TLS_NOT_ENABLED;

#if SOCKET_HAS_TLS

  const char *version_str = SocketTLS_get_version (socket);
  if (version_str == NULL)
    {
      return HTTP2_TLS_NOT_ENABLED;
    }


  int protocol_version = SocketTLS_get_protocol_version (socket);
  if (protocol_version < TLS1_2_VERSION)
    {
      return HTTP2_TLS_VERSION_TOO_LOW;
    }


  const char *alpn = SocketTLS_get_alpn_selected (socket);
  if (alpn == NULL || strcmp (alpn, "h2") != 0)
    {
      return HTTP2_TLS_ALPN_MISMATCH;
    }


  const char *cipher = SocketTLS_get_cipher (socket);
  if (http2_is_cipher_forbidden (cipher))
    {
      return HTTP2_TLS_CIPHER_FORBIDDEN;
    }

  return HTTP2_TLS_OK;

#else

  return HTTP2_TLS_NOT_ENABLED;
#endif
}

const char *
SocketHTTP2_tls_result_string (SocketHTTP2_TLSResult result)
{
  switch (result)
    {
    case HTTP2_TLS_OK:
      return "TLS requirements satisfied";
    case HTTP2_TLS_NOT_ENABLED:
      return "TLS not enabled (cleartext HTTP/2)";
    case HTTP2_TLS_VERSION_TOO_LOW:
      return "TLS version too low (RFC 9113 requires TLS 1.2+)";
    case HTTP2_TLS_CIPHER_FORBIDDEN:
      return "Forbidden cipher suite (RFC 9113 Appendix A)";
    case HTTP2_TLS_ALPN_MISMATCH:
      return "ALPN protocol is not 'h2' (RFC 9113 §9.2)";
    default:
      return "Unknown TLS validation error";
    }
}


static int
parse_decimal_uint64 (const char *value,
                      size_t len,
                      uint64_t *result,
                      uint64_t max_value)
{
  if (value == NULL || result == NULL || len == 0)
    return -1;

  uint64_t num = 0;
  for (size_t i = 0; i < len; i++)
    {
      unsigned char c = (unsigned char)value[i];


      if (c < '0' || c > '9')
        return -1;

      uint64_t digit = c - '0';


      if (num > (UINT64_MAX - digit) / 10)
        return -1;

      num = num * 10 + digit;


      if (num > max_value)
        return -1;
    }

  *result = num;
  return 0;
}

int
http2_parse_status_code (const char *value, size_t len, int *status)
{
  if (status == NULL || len != HTTP2_STATUS_CODE_LEN)
    return -1;

  uint64_t code;
  if (parse_decimal_uint64 (value, len, &code, HTTP_STATUS_CODE_MAX) < 0)
    return -1;


  if (code < HTTP_STATUS_CODE_MIN)
    return -1;

  *status = (int)code;
  return 0;
}

int
http2_parse_content_length (const char *value, size_t len, int64_t *cl)
{
  if (cl == NULL)
    return -1;

  uint64_t length;
  if (parse_decimal_uint64 (value, len, &length, INT64_MAX) < 0)
    return -1;

  *cl = (int64_t)length;
  return 0;
}


int
http2_validate_method_header (const SocketHPACK_Header *h,
                              int is_request,
                              HTTP2_PseudoHeaderState *state)
{
  if (h == NULL || state == NULL)
    return -1;

  state->has_method = 1;


  if (h->value_len == HTTP2_CONNECT_METHOD_LEN
      && memcmp (h->value, "CONNECT", HTTP2_CONNECT_METHOD_LEN) == 0)
    state->is_connect_method = 1;


  if (!is_request)
    return 0;

  if (SocketHTTP_method_parse (h->value, h->value_len) == HTTP_METHOD_UNKNOWN)
    return -1;

  return 0;
}

int
http2_validate_scheme_header (const SocketHPACK_Header *h,
                              HTTP2_PseudoHeaderState *state)
{
  if (h == NULL || state == NULL)
    return -1;

  state->has_scheme = 1;


  if (h->value_len == 0)
    return -1;


  for (size_t i = 0; i < h->value_len; i++)
    {
      unsigned char c = (unsigned char)h->value[i];
      if (i == 0)
        {
          if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')))
            return -1;
        }
      else
        {
          if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'))
            return -1;
        }
    }


  if (h->value_len == 4 && strncasecmp (h->value, "http", 4) == 0)
    return 0;
  if (h->value_len == 5 && strncasecmp (h->value, "https", 5) == 0)
    return 0;


  return -1;
}

int
http2_validate_authority_header (const SocketHPACK_Header *h,
                                 HTTP2_PseudoHeaderState *state)
{
  if (h == NULL || state == NULL)
    return -1;

  state->has_authority = 1;


  if (h->value_len == 0)
    return 0;


  int in_brackets = 0;
  const char *port_sep = NULL;

  for (size_t i = 0; i < h->value_len; i++)
    {
      unsigned char c = (unsigned char)h->value[i];


      if (c < 0x20 || c == 0x7F)
        return -1;


      if (c == '[')
        in_brackets = 1;
      else if (c == ']')
        in_brackets = 0;


      if (c == '@')
        return -1;


      if (c == ':' && !in_brackets)
        port_sep = &h->value[i];
    }


  if (port_sep != NULL)
    {
      size_t port_start = (size_t)(port_sep - h->value) + 1;
      size_t port_len = h->value_len - port_start;


      if (port_len == 0)
        return -1;


      for (size_t i = port_start; i < h->value_len; i++)
        {
          if (h->value[i] < '0' || h->value[i] > '9')
            return -1;
        }
    }

  return 0;
}

int
http2_validate_path_header (const SocketHPACK_Header *h,
                            HTTP2_PseudoHeaderState *state)
{
  if (h == NULL || state == NULL)
    return -1;

  state->has_path = 1;


  if (h->value_len == 0)
    return -1;


  if (h->value[0] != '/' && !(h->value_len == 1 && h->value[0] == '*'))
    return -1;


  for (size_t i = 0; i < h->value_len; i++)
    {
      unsigned char c = (unsigned char)h->value[i];

      if ((c < 0x20 && c != '\t') || c == 0x7F)
        return -1;
    }

  return 0;
}

int
http2_validate_status_header (const SocketHPACK_Header *h,
                              int is_request,
                              HTTP2_PseudoHeaderState *state)
{
  if (h == NULL || state == NULL)
    return -1;

  state->has_status = 1;


  if (is_request)
    return 0;

  int status;
  if (http2_parse_status_code (h->value, h->value_len, &status) < 0)
    return -1;

  return 0;
}

int
http2_validate_protocol_header (SocketHTTP2_Conn_T conn,
                                SocketHTTP2_Stream_T stream,
                                const SocketHPACK_Header *h,
                                HTTP2_PseudoHeaderState *state)
{
  if (conn == NULL || stream == NULL || h == NULL || state == NULL)
    return -1;


  if (conn->role != HTTP2_ROLE_SERVER)
    return -1;


  if (conn->local_settings[SETTINGS_IDX_ENABLE_CONNECT_PROTOCOL] == 0)
    return -1;

  state->has_protocol = 1;
  stream->is_extended_connect = 1;


  if (h->value_len == 0)
    return 0;


  if (h->value_len >= sizeof (stream->protocol))
    return -1;

  memcpy (stream->protocol, h->value, h->value_len);
  stream->protocol[h->value_len] = '\0';
  return 0;
}


int
http2_validate_standard_connect (const HTTP2_PseudoHeaderState *state)
{
  if (state == NULL)
    return -1;


  if (!state->has_authority)
    return -1;


  if (state->has_scheme || state->has_path)
    return -1;

  return 0;
}

int
http2_validate_extended_connect (const HTTP2_PseudoHeaderState *state)
{
  if (state == NULL)
    return -1;


  if (!state->has_scheme || !state->has_path || !state->has_authority)
    return -1;

  return 0;
}
