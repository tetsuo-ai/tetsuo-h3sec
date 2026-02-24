/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICTRANSPORT_INCLUDED
#define SOCKETQUICTRANSPORT_INCLUDED

#ifdef SOCKET_HAS_TLS

#include <stddef.h>
#include <stdint.h>

#include "core/Arena.h"
#include "quic/SocketQUICTransportParams.h"


typedef struct
{
  uint64_t idle_timeout_ms;
  uint64_t max_stream_data;
  uint64_t initial_max_data;
  uint64_t initial_max_streams_bidi;
  uint32_t connect_timeout_ms;
  const char *alpn;
  const char *ca_file;
  int verify_peer;
} SocketQUICTransportConfig;


typedef struct SocketQUICTransport *SocketQUICTransport_T;


typedef void (*SocketQUICTransport_StreamCB) (uint64_t stream_id,
                                              const uint8_t *data,
                                              size_t len,
                                              int fin,
                                              void *userdata);


void SocketQUICTransportConfig_defaults (SocketQUICTransportConfig *config);


SocketQUICTransport_T
SocketQUICTransport_new (Arena_T arena,
                         const SocketQUICTransportConfig *config);


int SocketQUICTransport_connect (SocketQUICTransport_T t,
                                 const char *host,
                                 int port);


int SocketQUICTransport_connect_start (SocketQUICTransport_T t,
                                       const char *host,
                                       int port);


int SocketQUICTransport_close (SocketQUICTransport_T t);


int SocketQUICTransport_send_stream (SocketQUICTransport_T t,
                                     uint64_t stream_id,
                                     const uint8_t *data,
                                     size_t len,
                                     int fin);


int SocketQUICTransport_send_stream_0rtt (SocketQUICTransport_T t,
                                          uint64_t stream_id,
                                          const uint8_t *data,
                                          size_t len,
                                          int fin);


int SocketQUICTransport_poll (SocketQUICTransport_T t, int timeout_ms);


void SocketQUICTransport_set_stream_callback (SocketQUICTransport_T t,
                                              SocketQUICTransport_StreamCB cb,
                                              void *userdata);


int SocketQUICTransport_is_connected (SocketQUICTransport_T t);


int SocketQUICTransport_set_resumption_ticket (
    SocketQUICTransport_T t,
    const uint8_t *ticket,
    size_t ticket_len,
    const SocketQUICTransportParams_T *saved_peer_params,
    const char *alpn,
    size_t alpn_len);


int
SocketQUICTransport_export_resumption (SocketQUICTransport_T t,
                                       uint8_t *ticket,
                                       size_t *ticket_len,
                                       SocketQUICTransportParams_T *peer_params,
                                       char *alpn,
                                       size_t *alpn_len);


uint64_t SocketQUICTransport_open_bidi_stream (SocketQUICTransport_T t);


int SocketQUICTransport_reset_stream (SocketQUICTransport_T t,
                                      uint64_t stream_id,
                                      uint64_t error_code);


int SocketQUICTransport_peer_close_received (SocketQUICTransport_T t);


uint64_t SocketQUICTransport_peer_close_error (SocketQUICTransport_T t);


int SocketQUICTransport_peer_close_is_app (SocketQUICTransport_T t);

#endif

#endif
