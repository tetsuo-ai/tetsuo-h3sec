/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSECURITY_INCLUDED
#define SOCKETSECURITY_INCLUDED

#include <assert.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>

#include "core/Except.h"
#include "core/SocketConfig.h"


#ifndef SOCKET_SECURITY_MAX_ALLOCATION
#define SOCKET_SECURITY_MAX_ALLOCATION (256UL * 1024 * 1024)
#endif


#ifndef SOCKET_SECURITY_MAX_BODY_SIZE
#define SOCKET_SECURITY_MAX_BODY_SIZE (100 * 1024 * 1024)
#endif


#ifndef SOCKET_SECURITY_MAX_DECOMPRESSED_SIZE
#define SOCKET_SECURITY_MAX_DECOMPRESSED_SIZE (100 * 1024 * 1024)
#endif


#ifndef SOCKET_SECURITY_MAX_REQUEST_TIMEOUT_MS
#define SOCKET_SECURITY_MAX_REQUEST_TIMEOUT_MS 60000
#endif


extern const Except_T SocketSecurity_SizeExceeded;


extern const Except_T SocketSecurity_ValidationFailed;


typedef struct SocketSecurityLimits
{
  size_t max_allocation;
  size_t max_buffer_size;
  size_t max_connections;
  size_t arena_max_alloc_size;
  size_t http_max_uri_length;
  size_t http_max_header_name;
  size_t http_max_header_value;
  size_t http_max_header_size;
  size_t http_max_headers;
  size_t http_max_body_size;
  size_t http1_max_request_line;
  size_t http1_max_chunk_size;
  size_t http2_max_concurrent_streams;
  size_t http2_max_frame_size;
  size_t http2_max_header_list_size;
  size_t tls_max_alpn_protocols;
  size_t tls_max_alpn_len;
  size_t tls_max_alpn_total_bytes;
  size_t hpack_max_table_size;
  size_t ws_max_frame_size;
  size_t ws_max_message_size;
  size_t tls_max_cert_chain_depth;
  size_t tls_session_cache_size;
  size_t ratelimit_conn_per_sec;
  size_t ratelimit_burst;
  size_t ratelimit_max_per_ip;
  int timeout_connect_ms;
  int timeout_dns_ms;
  int timeout_idle_ms;
  int timeout_request_ms;
} SocketSecurityLimits;


extern void SocketSecurity_get_limits (SocketSecurityLimits *limits);


extern size_t SocketSecurity_get_max_allocation (void);


extern void SocketSecurity_get_http_limits (size_t *max_uri,
                                            size_t *max_header_size,
                                            size_t *max_headers,
                                            size_t *max_body);


extern void
SocketSecurity_get_ws_limits (size_t *max_frame, size_t *max_message);


extern void SocketSecurity_get_arena_limits (size_t *max_alloc);


extern void SocketSecurity_get_hpack_limits (size_t *max_table);


extern int SocketSecurity_check_size (size_t size);


extern int SocketSecurity_check_multiply (size_t a, size_t b, size_t *result);


extern int SocketSecurity_check_add (size_t a, size_t b, size_t *result);


static inline size_t
SocketSecurity_safe_multiply (size_t a, size_t b)
{
  if (a == 0 || b == 0)
    return 0;
  if (a > SIZE_MAX / b)
    return SIZE_MAX;
  return a * b;
}


static inline size_t
SocketSecurity_safe_add (size_t a, size_t b)
{
  if (a > SIZE_MAX - b)
    return SIZE_MAX;
  return a + b;
}


static inline int
SocketSecurity_size_to_int (size_t len)
{
  return (len > (size_t)INT_MAX) ? INT_MAX : (int)len;
}


static inline int
SocketSecurity_has_tls (void)
{
#if SOCKET_HAS_TLS
  return 1;
#else
  return 0;
#endif
}


static inline int
SocketSecurity_has_compression (void)
{
#if SOCKETHTTP1_HAS_COMPRESSION
  return 1;
#else
  return 0;
#endif
}


static inline int
SocketSecurity_has_control_chars (const char *data, size_t len)
{
  if (data == NULL)
    return 1;
  for (size_t i = 0; i < len; i++)
    {
      unsigned char c = (unsigned char)data[i];
      if (c == 0x00 || c == 0x0D || c == 0x0A)
        return 1;
    }
  return 0;
}

#endif
