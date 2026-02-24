/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDTLS_INCLUDED
#define SOCKETDTLS_INCLUDED


#include "core/Except.h"
#include "socket/SocketDgram.h"

#if SOCKET_HAS_TLS


typedef struct SocketDTLSContext_T *SocketDTLSContext_T;


extern const Except_T SocketDTLS_Failed;


extern const Except_T SocketDTLS_HandshakeFailed;


extern const Except_T SocketDTLS_VerifyFailed;


extern const Except_T SocketDTLS_CookieFailed;


extern const Except_T SocketDTLS_TimeoutExpired;


extern const Except_T SocketDTLS_ShutdownFailed;


typedef enum
{
  DTLS_HANDSHAKE_NOT_STARTED = 0,
  DTLS_HANDSHAKE_IN_PROGRESS = 1,
  DTLS_HANDSHAKE_WANT_READ = 2,
  DTLS_HANDSHAKE_WANT_WRITE = 3,
  DTLS_HANDSHAKE_COOKIE_EXCHANGE = 4,
  DTLS_HANDSHAKE_COMPLETE = 5,
  DTLS_HANDSHAKE_ERROR = 6
} DTLSHandshakeState;


extern void SocketDTLS_enable (SocketDgram_T socket, SocketDTLSContext_T ctx);


extern void
SocketDTLS_set_peer (SocketDgram_T socket, const char *host, int port);


extern void
SocketDTLS_set_hostname (SocketDgram_T socket, const char *hostname);


extern void SocketDTLS_set_mtu (SocketDgram_T socket, size_t mtu);


extern DTLSHandshakeState SocketDTLS_handshake (SocketDgram_T socket);


extern DTLSHandshakeState
SocketDTLS_handshake_loop (SocketDgram_T socket, int timeout_ms);


extern DTLSHandshakeState SocketDTLS_listen (SocketDgram_T socket);


extern ssize_t
SocketDTLS_send (SocketDgram_T socket, const void *buf, size_t len);


extern ssize_t SocketDTLS_recv (SocketDgram_T socket, void *buf, size_t len);


extern ssize_t SocketDTLS_sendto (SocketDgram_T socket,
                                  const void *buf,
                                  size_t len,
                                  const char *host,
                                  int port);


extern ssize_t SocketDTLS_recvfrom (SocketDgram_T socket,
                                    void *buf,
                                    size_t len,
                                    char *host,
                                    size_t host_len,
                                    int *port);


extern const char *SocketDTLS_get_cipher (SocketDgram_T socket);


extern const char *SocketDTLS_get_version (SocketDgram_T socket);


extern long SocketDTLS_get_verify_result (SocketDgram_T socket);


extern int SocketDTLS_is_session_reused (SocketDgram_T socket);


extern const char *SocketDTLS_get_alpn_selected (SocketDgram_T socket);


extern size_t SocketDTLS_get_mtu (SocketDgram_T socket);


extern void SocketDTLS_shutdown (SocketDgram_T socket);


extern int SocketDTLS_is_shutdown (SocketDgram_T socket);


extern int SocketDTLS_is_enabled (SocketDgram_T socket);


extern int SocketDTLS_is_handshake_done (SocketDgram_T socket);


extern DTLSHandshakeState SocketDTLS_get_last_state (SocketDgram_T socket);

#endif


#endif
