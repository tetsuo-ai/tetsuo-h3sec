/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDGRAM_PRIVATE_H_INCLUDED
#define SOCKETDGRAM_PRIVATE_H_INCLUDED

#include "socket/SocketCommon-private.h"


struct SocketDgram_T
{
  SocketBase_T base;

#if SOCKET_HAS_TLS


  void *dtls_ctx;


  void *dtls_ssl;


  int dtls_enabled;


  int dtls_handshake_done;


  int dtls_shutdown_done;


  int dtls_last_handshake_state;
  int dtls_retransmit_count;


  size_t dtls_mtu;


  char *dtls_sni_hostname;


  char *dtls_peer_host;


  int dtls_peer_port;


  struct addrinfo *dtls_peer_res;


  int64_t dtls_peer_cache_ts;


  void *dtls_rbio;


  void *dtls_wbio;


  void *dtls_read_buf;


  void *dtls_write_buf;


  size_t dtls_read_buf_len;


  size_t dtls_write_buf_len;
#endif
};

#endif
