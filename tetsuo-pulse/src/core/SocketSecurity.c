/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "core/SocketSecurity.h"

#include <stddef.h>
#include <stdint.h>

const Except_T SocketSecurity_SizeExceeded
    = { &SocketSecurity_SizeExceeded, "Size exceeded" };
const Except_T SocketSecurity_ValidationFailed
    = { &SocketSecurity_ValidationFailed, "Validation failed" };

static SocketSecurityLimits default_limits = {
  .max_allocation = SOCKET_SECURITY_MAX_ALLOCATION,
  .max_buffer_size = 64 * 1024,
  .max_connections = 10000,
  .arena_max_alloc_size = SOCKET_SECURITY_MAX_ALLOCATION,
  .http_max_uri_length = 8192,
  .http_max_header_name = 256,
  .http_max_header_value = 8192,
  .http_max_header_size = 65536,
  .http_max_headers = 100,
  .http_max_body_size = SOCKET_SECURITY_MAX_BODY_SIZE,
  .http1_max_request_line = 8192,
  .http1_max_chunk_size = 16 * 1024 * 1024,
  .http2_max_concurrent_streams = 100,
  .http2_max_frame_size = 16384,
  .http2_max_header_list_size = 65536,
  .tls_max_alpn_protocols = 16,
  .tls_max_alpn_len = 255,
  .tls_max_alpn_total_bytes = 512,
  .hpack_max_table_size = 4096,
  .ws_max_frame_size = 16 * 1024 * 1024,
  .ws_max_message_size = 64 * 1024 * 1024,
  .tls_max_cert_chain_depth = 10,
  .tls_session_cache_size = 1024,
  .ratelimit_conn_per_sec = 100,
  .ratelimit_burst = 50,
  .ratelimit_max_per_ip = 100,
  .timeout_connect_ms = 30000,
  .timeout_dns_ms = 5000,
  .timeout_idle_ms = 60000,
  .timeout_request_ms = SOCKET_SECURITY_MAX_REQUEST_TIMEOUT_MS,
};

void
SocketSecurity_get_limits (SocketSecurityLimits *limits)
{
  if (limits)
    *limits = default_limits;
}

size_t
SocketSecurity_get_max_allocation (void)
{
  return default_limits.max_allocation;
}

void
SocketSecurity_get_http_limits (size_t *max_uri, size_t *max_header_size,
                                size_t *max_headers, size_t *max_body)
{
  if (max_uri)
    *max_uri = default_limits.http_max_uri_length;
  if (max_header_size)
    *max_header_size = default_limits.http_max_header_size;
  if (max_headers)
    *max_headers = default_limits.http_max_headers;
  if (max_body)
    *max_body = default_limits.http_max_body_size;
}

void
SocketSecurity_get_ws_limits (size_t *max_frame, size_t *max_message)
{
  if (max_frame)
    *max_frame = default_limits.ws_max_frame_size;
  if (max_message)
    *max_message = default_limits.ws_max_message_size;
}

void
SocketSecurity_get_arena_limits (size_t *max_alloc)
{
  if (max_alloc)
    *max_alloc = default_limits.arena_max_alloc_size;
}

void
SocketSecurity_get_hpack_limits (size_t *max_table)
{
  if (max_table)
    *max_table = default_limits.hpack_max_table_size;
}

int
SocketSecurity_check_size (size_t size)
{
  return size <= default_limits.max_allocation;
}

int
SocketSecurity_check_multiply (size_t a, size_t b, size_t *result)
{
  if (a == 0 || b == 0)
    {
      if (result)
        *result = 0;
      return 1;
    }
  if (a > SIZE_MAX / b)
    return 0;
  if (result)
    *result = a * b;
  return 1;
}

int
SocketSecurity_check_add (size_t a, size_t b, size_t *result)
{
  if (a > SIZE_MAX - b)
    return 0;
  if (result)
    *result = a + b;
  return 1;
}
