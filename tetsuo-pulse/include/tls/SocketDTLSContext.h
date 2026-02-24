/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDTLSCONTEXT_INCLUDED
#define SOCKETDTLSCONTEXT_INCLUDED


#include "core/Arena.h"
#include "core/Except.h"
#include "tls/SocketTLS.h"

#if SOCKET_HAS_TLS

#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>
#include <stddef.h>

#define T SocketDTLSContext_T


typedef struct T *T;


typedef struct SocketDgram_T *SocketDgram_T;


extern T SocketDTLSContext_new_server (const char *cert_file,
                                       const char *key_file,
                                       const char *ca_file);


extern T SocketDTLSContext_new_client (const char *ca_file);


extern void SocketDTLSContext_free (T *ctx_p);


extern void SocketDTLSContext_ref (T ctx);


extern void SocketDTLSContext_load_certificate (T ctx,
                                                const char *cert_file,
                                                const char *key_file);


extern void SocketDTLSContext_load_ca (T ctx, const char *ca_file);


extern void SocketDTLSContext_set_verify_mode (T ctx, TLSVerifyMode mode);


extern void SocketDTLSContext_enable_cookie_exchange (T ctx);


extern void SocketDTLSContext_set_cookie_secret (T ctx,
                                                 const unsigned char *secret,
                                                 size_t len);


extern void SocketDTLSContext_rotate_cookie_secret (T ctx);


extern void SocketDTLSContext_set_mtu (T ctx, size_t mtu);


extern size_t SocketDTLSContext_get_mtu (T ctx);


extern void SocketDTLSContext_set_min_protocol (T ctx, int version);


extern void SocketDTLSContext_set_max_protocol (T ctx, int version);


extern void SocketDTLSContext_set_cipher_list (T ctx, const char *ciphers);


extern void
SocketDTLSContext_set_alpn_protos (T ctx, const char **protos, size_t count);


extern void SocketDTLSContext_enable_session_cache (T ctx,
                                                    size_t max_sessions,
                                                    long timeout_seconds);


extern void SocketDTLSContext_get_cache_stats (T ctx,
                                               size_t *hits,
                                               size_t *misses,
                                               size_t *stores);


extern void SocketDTLSContext_set_timeout (T ctx, int initial_ms, int max_ms);


extern void *SocketDTLSContext_get_ssl_ctx (T ctx);


extern int SocketDTLSContext_is_server (T ctx);


extern int SocketDTLSContext_has_cookie_exchange (T ctx);


#undef T

#endif

#endif
