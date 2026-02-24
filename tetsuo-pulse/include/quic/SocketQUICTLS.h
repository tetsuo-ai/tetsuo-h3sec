/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICTLS_INCLUDED
#define SOCKETQUICTLS_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "core/Arena.h"
#include "core/SocketCrypto.h"
#include "quic/SocketQUICHandshake.h"


#define QUIC_TRANSPORT_PARAMS_EXT_TYPE 0x39


#define QUIC_ERROR_MISSING_TRANSPORT_PARAMS 0x016d


#define QUIC_ERROR_TRANSPORT_PARAMETER 0x08


typedef enum
{
  QUIC_TLS_OK = 0,
  QUIC_TLS_ERROR_NULL,
  QUIC_TLS_ERROR_INIT,
  QUIC_TLS_ERROR_CERT,
  QUIC_TLS_ERROR_KEY,
  QUIC_TLS_ERROR_ALPN,
  QUIC_TLS_ERROR_TRANSPORT,
  QUIC_TLS_ERROR_HANDSHAKE,
  QUIC_TLS_ERROR_SECRETS,
  QUIC_TLS_ERROR_ALERT,
  QUIC_TLS_ERROR_NO_TLS,
  QUIC_TLS_ERROR_WANT_READ,
  QUIC_TLS_ERROR_WANT_WRITE,
  QUIC_TLS_ERROR_LEVEL
} SocketQUICTLS_Result;


typedef struct SocketQUICTLSConfig
{
  const char *cert_file;
  const char *key_file;
  const char *ca_file;
  const char *alpn;
  int verify_peer;
  int enable_0rtt;
} SocketQUICTLSConfig_T;


extern SocketQUICTLS_Result
SocketQUICTLS_init_context (SocketQUICHandshake_T handshake,
                            const SocketQUICTLSConfig_T *config);


extern SocketQUICTLS_Result
SocketQUICTLS_create_ssl (SocketQUICHandshake_T handshake);


extern void SocketQUICTLS_free (SocketQUICHandshake_T handshake);


extern SocketQUICTLS_Result
SocketQUICTLS_do_handshake (SocketQUICHandshake_T handshake);


extern SocketQUICTLS_Result
SocketQUICTLS_provide_data (SocketQUICHandshake_T handshake,
                            SocketQUICCryptoLevel level,
                            const uint8_t *data,
                            size_t len);


extern SocketQUICTLS_Result
SocketQUICTLS_get_data (SocketQUICHandshake_T handshake,
                        SocketQUICCryptoLevel *level,
                        const uint8_t **data,
                        size_t *len);


extern SocketQUICTLS_Result
SocketQUICTLS_consume_data (SocketQUICHandshake_T handshake,
                            SocketQUICCryptoLevel level,
                            size_t len);


extern int SocketQUICTLS_is_complete (SocketQUICHandshake_T handshake);


extern int SocketQUICTLS_has_keys (SocketQUICHandshake_T handshake,
                                   SocketQUICCryptoLevel level);


extern SocketQUICTLS_Result
SocketQUICTLS_derive_keys (SocketQUICHandshake_T handshake,
                           SocketQUICCryptoLevel level);


extern SocketQUICTLS_Result
SocketQUICTLS_get_traffic_secrets (SocketQUICHandshake_T handshake,
                                   SocketQUICCryptoLevel level,
                                   uint8_t *write_secret,
                                   uint8_t *read_secret,
                                   size_t *secret_len);


extern uint64_t SocketQUICTLS_alert_to_error (uint8_t alert);


extern uint64_t SocketQUICTLS_get_error_code (SocketQUICHandshake_T handshake);


extern const char *
SocketQUICTLS_get_error_string (SocketQUICHandshake_T handshake);


extern SocketQUICTLS_Result
SocketQUICTLS_set_transport_params (SocketQUICHandshake_T handshake,
                                    const uint8_t *params,
                                    size_t len);


extern SocketQUICTLS_Result
SocketQUICTLS_get_peer_transport_params (SocketQUICHandshake_T handshake,
                                         const uint8_t **params,
                                         size_t *len);


extern SocketQUICTLS_Result
SocketQUICTLS_set_local_transport_params (SocketQUICHandshake_T handshake);


extern int
SocketQUICTLS_has_peer_transport_params (SocketQUICHandshake_T handshake);


extern SocketQUICTLS_Result
SocketQUICTLS_get_peer_params (SocketQUICHandshake_T handshake);


extern const char *SocketQUICTLS_result_string (SocketQUICTLS_Result result);


extern SocketQUICTLS_Result
SocketQUICTLS_check_alpn_negotiated (SocketQUICHandshake_T handshake);


extern SocketQUICTLS_Result
SocketQUICTLS_get_alpn (SocketQUICHandshake_T handshake,
                        const char **alpn,
                        size_t *len);


extern SocketQUICTLS_Result
SocketQUICTLS_enable_session_tickets (SocketQUICHandshake_T handshake);


extern SocketQUICTLS_Result
SocketQUICTLS_set_session (SocketQUICHandshake_T handshake,
                           const uint8_t *ticket,
                           size_t len);


extern SocketQUICTLS_Result
SocketQUICTLS_get_session_ticket (SocketQUICHandshake_T handshake,
                                  uint8_t *ticket,
                                  size_t *len);


extern int SocketQUICTLS_early_data_accepted (SocketQUICHandshake_T handshake);


extern SocketQUICTLS_Result
SocketQUICTLS_validate_0rtt_params (const SocketQUICTransportParams_T *original,
                                    const SocketQUICTransportParams_T *resumed);

#endif
