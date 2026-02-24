/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKET_PRIVATE_H_INCLUDED
#define SOCKET_PRIVATE_H_INCLUDED


#include "core/Arena.h"

#include "core/SocketConfig.h"

#include "core/SocketRateLimit.h"

#include "socket/Socket.h"

#include "socket/SocketCommon-private.h"

#include <stdatomic.h>


extern void socket_live_increment (void);


extern void socket_live_decrement (void);


extern int Socket_debug_live_count (void);


#if SOCKET_HAS_TLS


extern void socket_init_tls_fields (Socket_T sock);
#endif


struct Socket_T
{
  SocketBase_T base;


  SocketRateLimit_T bandwidth_limiter;


  _Atomic int freed;


#if SOCKET_HAS_TLS


  void *tls_ctx;


  void *tls_ssl;


  int tls_enabled;


  int tls_handshake_done;


  int tls_shutdown_done;


  int tls_last_handshake_state;


  char *tls_sni_hostname;


  void *tls_read_buf;


  void *tls_write_buf;


  size_t tls_read_buf_len;


  size_t tls_write_buf_len;


  SocketTimeouts_T tls_timeouts;


  int tls_renegotiation_count;


  int tls_ktls_enabled;


  int tls_ktls_tx_active;


  int tls_ktls_rx_active;


  int tls_key_update_count;


#endif
};

#endif
