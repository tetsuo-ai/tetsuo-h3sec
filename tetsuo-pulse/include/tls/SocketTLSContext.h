/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETTLSCONTEXT_INCLUDED
#define SOCKETTLSCONTEXT_INCLUDED

#include "core/Arena.h"
#include "core/Except.h"
#include "tls/SocketTLS.h"
#include "tls/SocketTLSConfig.h"

#if SOCKET_HAS_TLS

#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>

#define T SocketTLSContext_T
typedef struct T *T;


extern T SocketTLSContext_new_server (const char *cert_file,
                                      const char *key_file,
                                      const char *ca_file);


extern T SocketTLSContext_new_client (const char *ca_file);


extern T SocketTLSContext_new (const SocketTLSConfig_T *config);


extern void SocketTLSContext_free (T *ctx_p);


extern void SocketTLSContext_load_certificate (T ctx,
                                               const char *cert_file,
                                               const char *key_file);


extern void SocketTLSContext_add_certificate (T ctx,
                                              const char *hostname,
                                              const char *cert_file,
                                              const char *key_file);


extern void SocketTLSContext_load_ca (T ctx, const char *ca_file);


extern void SocketTLSContext_set_verify_mode (T ctx, TLSVerifyMode mode);


typedef int (*SocketTLSVerifyCallback) (int preverify_ok,
                                        X509_STORE_CTX *x509_ctx,
                                        T tls_ctx,
                                        Socket_T socket,
                                        void *user_data);


extern void
SocketTLSContext_set_verify_callback (T ctx,
                                      SocketTLSVerifyCallback callback,
                                      void *user_data);


extern void SocketTLSContext_load_crl (T ctx, const char *crl_path);


extern void SocketTLSContext_refresh_crl (T ctx, const char *crl_path);


extern void SocketTLSContext_reload_crl (T ctx, const char *crl_path);


typedef void (*SocketTLSCrlCallback) (T ctx,
                                      const char *path,
                                      int success,
                                      void *user_data);


extern void
SocketTLSContext_set_crl_auto_refresh (T ctx,
                                       const char *crl_path,
                                       long interval_seconds,
                                       SocketTLSCrlCallback callback,
                                       void *user_data);


extern void SocketTLSContext_cancel_crl_auto_refresh (T ctx);


extern int SocketTLSContext_crl_check_refresh (T ctx);


extern long SocketTLSContext_crl_next_refresh_ms (T ctx);


extern void SocketTLSContext_set_ocsp_response (T ctx,
                                                const unsigned char *response,
                                                size_t len);


typedef OCSP_RESPONSE *(*SocketTLSOcspGenCallback) (SSL *ssl, void *arg);


extern void SocketTLSContext_set_ocsp_gen_callback (T ctx,
                                                    SocketTLSOcspGenCallback cb,
                                                    void *arg);


extern int SocketTLS_get_ocsp_status (Socket_T socket);


extern void SocketTLSContext_enable_ocsp_stapling (T ctx);


extern int SocketTLSContext_ocsp_stapling_enabled (T ctx);


typedef enum
{
  OCSP_MUST_STAPLE_DISABLED = 0,
  OCSP_MUST_STAPLE_AUTO = 1,
  OCSP_MUST_STAPLE_ALWAYS = 2
} OCSPMustStapleMode;


extern void
SocketTLSContext_set_ocsp_must_staple (T ctx, OCSPMustStapleMode mode);


extern OCSPMustStapleMode SocketTLSContext_get_ocsp_must_staple (T ctx);


extern int SocketTLSContext_cert_has_must_staple (const X509 *cert);


typedef X509 *(*SocketTLSCertLookupCallback) (X509_STORE_CTX *store_ctx,
                                              const X509_NAME *name,
                                              void *user_data);


extern void
SocketTLSContext_set_cert_lookup_callback (T ctx,
                                           SocketTLSCertLookupCallback callback,
                                           void *user_data);


extern void SocketTLSContext_set_min_protocol (T ctx, int version);


extern void SocketTLSContext_set_max_protocol (T ctx, int version);


extern void SocketTLSContext_set_cipher_list (T ctx, const char *ciphers);


extern int SocketTLSContext_validate_cipher_list (const char *ciphers);


extern void SocketTLSContext_set_ciphersuites (T ctx, const char *ciphersuites);


extern int SocketTLSContext_validate_ciphersuites (const char *ciphersuites);


extern void
SocketTLSContext_set_alpn_protos (T ctx, const char **protos, size_t count);


typedef const char *(*SocketTLSAlpnCallback) (const char **client_protos,
                                              size_t client_count,
                                              void *user_data);


extern void SocketTLSContext_set_alpn_callback (T ctx,
                                                SocketTLSAlpnCallback callback,
                                                void *user_data);


extern void
SocketTLSContext_set_session_id_context (T ctx,
                                         const unsigned char *context,
                                         size_t context_len);


extern void SocketTLSContext_enable_session_cache (T ctx,
                                                   size_t max_sessions,
                                                   long timeout_seconds);


extern void SocketTLSContext_set_session_cache_size (T ctx, size_t size);


extern void SocketTLSContext_get_cache_stats (T ctx,
                                              size_t *hits,
                                              size_t *misses,
                                              size_t *stores);


extern void SocketTLSContext_enable_session_tickets (T ctx,
                                                     const unsigned char *key,
                                                     size_t key_len);


extern void
SocketTLSContext_rotate_session_ticket_key (T ctx,
                                            const unsigned char *new_key,
                                            size_t new_key_len);


extern int SocketTLSContext_session_tickets_enabled (T ctx);


extern void SocketTLSContext_disable_session_tickets (T ctx);


extern void SocketTLSContext_add_pin (T ctx, const unsigned char *sha256_hash);


extern void SocketTLSContext_add_pin_hex (T ctx, const char *hex_hash);


extern void SocketTLSContext_add_pin_from_cert (T ctx, const char *cert_file);


extern void SocketTLSContext_add_pin_from_x509 (T ctx, const X509 *cert);


extern void SocketTLSContext_clear_pins (T ctx);


extern void SocketTLSContext_set_pin_enforcement (T ctx, int enforce);


extern int SocketTLSContext_get_pin_enforcement (T ctx);


extern size_t SocketTLSContext_get_pin_count (T ctx);


extern int SocketTLSContext_has_pins (T ctx);


extern int
SocketTLSContext_verify_pin (T ctx, const unsigned char *sha256_hash);


extern int SocketTLSContext_verify_cert_pin (T ctx, const X509 *cert);


extern const Except_T SocketTLS_PinVerifyFailed;


typedef enum
{
  CT_VALIDATION_PERMISSIVE = 0,
  CT_VALIDATION_STRICT = 1
} CTValidationMode;


extern void SocketTLSContext_enable_ct (T ctx, CTValidationMode mode);


extern int SocketTLSContext_ct_enabled (T ctx);


extern CTValidationMode SocketTLSContext_get_ct_mode (T ctx);


extern void SocketTLSContext_set_ctlog_list_file (T ctx, const char *log_file);


typedef int (*SocketTLSEarlyDataReplayCallback) (
    T ctx,
    const unsigned char *session_id,
    size_t session_id_len,
    void *user_data);


extern void SocketTLSContext_set_early_data_replay_callback (
    T ctx, SocketTLSEarlyDataReplayCallback callback, void *user_data);


extern void SocketTLSContext_require_early_data_replay (T ctx, int require);


extern int SocketTLSContext_has_early_data_replay_callback (T ctx);


extern int
SocketTLSContext_check_early_data_replay (T ctx,
                                          const unsigned char *session_id,
                                          size_t session_id_len);


extern void *SocketTLSContext_get_ssl_ctx (T ctx);


extern int SocketTLSContext_is_server (T ctx);


#undef T

#endif

#endif
