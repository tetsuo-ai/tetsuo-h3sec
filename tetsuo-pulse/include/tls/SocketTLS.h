/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETTLS_INCLUDED
#define SOCKETTLS_INCLUDED

#include "core/Except.h"
#include "socket/Socket.h"

#if SOCKET_HAS_TLS

#include <openssl/x509.h>
#include <time.h>


#ifdef _WIN32
extern __declspec (thread) char tls_error_buf[];
#else
extern __thread char tls_error_buf[];
#endif

#define T SocketTLS_T
typedef struct T *T;


extern const Except_T SocketTLS_Failed;


extern const Except_T SocketTLS_HandshakeFailed;


extern const Except_T SocketTLS_VerifyFailed;


extern const Except_T SocketTLS_ProtocolError;


extern const Except_T SocketTLS_ShutdownFailed;


typedef enum
{
  TLS_HANDSHAKE_NOT_STARTED = 0,
  TLS_HANDSHAKE_IN_PROGRESS = 1,
  TLS_HANDSHAKE_WANT_READ = 2,
  TLS_HANDSHAKE_WANT_WRITE = 3,
  TLS_HANDSHAKE_COMPLETE = 4,
  TLS_HANDSHAKE_ERROR = 5
} TLSHandshakeState;


typedef enum
{
  TLS_VERIFY_NONE = 0,
  TLS_VERIFY_PEER = 1,
  TLS_VERIFY_FAIL_IF_NO_PEER_CERT = 2,
  TLS_VERIFY_CLIENT_ONCE = 4
} TLSVerifyMode;


typedef struct SocketTLSContext_T *SocketTLSContext_T;


extern void SocketTLS_enable (Socket_T socket, SocketTLSContext_T ctx);


extern int SocketTLS_disable (Socket_T socket);


extern void SocketTLS_set_hostname (Socket_T socket, const char *hostname);


extern TLSHandshakeState SocketTLS_handshake (Socket_T socket);


extern TLSHandshakeState
SocketTLS_handshake_loop (Socket_T socket, int timeout_ms);


extern TLSHandshakeState SocketTLS_handshake_loop_ex (Socket_T socket,
                                                      int timeout_ms,
                                                      int poll_interval_ms);


extern TLSHandshakeState SocketTLS_handshake_auto (Socket_T socket);


extern void SocketTLS_shutdown (Socket_T socket);


extern int SocketTLS_shutdown_send (Socket_T socket);


extern ssize_t SocketTLS_send (Socket_T socket, const void *buf, size_t len);


extern ssize_t SocketTLS_recv (Socket_T socket, void *buf, size_t len);


extern const char *SocketTLS_get_cipher (Socket_T socket);


extern const char *SocketTLS_get_version (Socket_T socket);


extern int SocketTLS_get_protocol_version (Socket_T socket);


extern long SocketTLS_get_verify_result (Socket_T socket);


extern const char *
SocketTLS_get_verify_error_string (Socket_T socket, char *buf, size_t size);


extern int SocketTLS_is_session_reused (Socket_T socket);


extern const char *SocketTLS_get_alpn_selected (Socket_T socket);


extern int
SocketTLS_session_save (Socket_T socket, unsigned char *buffer, size_t *len);


extern int SocketTLS_session_restore (Socket_T socket,
                                      const unsigned char *buffer,
                                      size_t len);


extern int SocketTLS_check_renegotiation (Socket_T socket);


extern int SocketTLS_disable_renegotiation (Socket_T socket);


extern int SocketTLS_get_renegotiation_count (Socket_T socket);


typedef struct SocketTLS_CertInfo
{
  char subject[256];
  char issuer[256];
  time_t not_before;
  time_t not_after;
  int version;
  char serial[64];
  char fingerprint[65];
} SocketTLS_CertInfo;


extern int
SocketTLS_get_peer_cert_info (Socket_T socket, SocketTLS_CertInfo *info);


extern time_t SocketTLS_get_cert_expiry (Socket_T socket);


extern int SocketTLS_get_cert_subject (Socket_T socket, char *buf, size_t len);


extern int SocketTLS_get_peer_cert_chain (Socket_T socket,
                                          X509 ***chain_out,
                                          int *chain_len);


extern int SocketTLS_get_ocsp_response_status (Socket_T socket);


extern int
SocketTLS_get_ocsp_next_update (Socket_T socket, time_t *next_update);


extern int SocketTLS_ktls_available (void);


extern void SocketTLS_enable_ktls (Socket_T socket);


extern int SocketTLS_is_ktls_tx_active (Socket_T socket);


extern int SocketTLS_is_ktls_rx_active (Socket_T socket);


extern ssize_t
SocketTLS_sendfile (Socket_T socket, int file_fd, off_t offset, size_t size);


extern int SocketTLS_optimize_handshake (Socket_T socket);


extern int SocketTLS_restore_tcp_defaults (Socket_T socket);


typedef enum
{
  SOCKET_EARLY_DATA_NOT_SENT = 0,
  SOCKET_EARLY_DATA_ACCEPTED = 1,
  SOCKET_EARLY_DATA_REJECTED = 2
} SocketTLS_EarlyDataStatus;


extern void SocketTLSContext_enable_early_data (SocketTLSContext_T ctx,
                                                uint32_t max_early_data);


extern void SocketTLSContext_disable_early_data (SocketTLSContext_T ctx);


extern int SocketTLS_write_early_data (Socket_T socket,
                                       const void *buf,
                                       size_t len,
                                       size_t *written);


extern int SocketTLS_read_early_data (Socket_T socket,
                                      void *buf,
                                      size_t len,
                                      size_t *readbytes);


extern SocketTLS_EarlyDataStatus
SocketTLS_get_early_data_status (Socket_T socket);


extern int
SocketTLS_request_key_update (Socket_T socket, int request_peer_update);


extern int SocketTLS_get_key_update_count (Socket_T socket);


extern void SocketTLSContext_create_sharded_cache (SocketTLSContext_T ctx,
                                                   size_t num_shards,
                                                   size_t sessions_per_shard,
                                                   long timeout_seconds);


extern void SocketTLSContext_get_sharded_stats (SocketTLSContext_T ctx,
                                                size_t *total_hits,
                                                size_t *total_misses,
                                                size_t *total_stores);


typedef struct TLSBufferPool *TLSBufferPool_T;


extern TLSBufferPool_T
TLSBufferPool_new (size_t buffer_size, size_t num_buffers, Arena_T arena);


extern void *TLSBufferPool_acquire (TLSBufferPool_T pool);


extern void TLSBufferPool_release (TLSBufferPool_T pool, void *buffer);


extern void TLSBufferPool_stats (TLSBufferPool_T pool,
                                 size_t *total,
                                 size_t *in_use,
                                 size_t *available);


extern void TLSBufferPool_free (TLSBufferPool_T *pool);

#undef T


#endif

#endif
