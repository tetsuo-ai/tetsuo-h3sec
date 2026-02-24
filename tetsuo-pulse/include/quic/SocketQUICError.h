/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICERROR_INCLUDED
#define SOCKETQUICERROR_INCLUDED

#include <stddef.h>
#include <stdint.h>


typedef struct SocketQUICConnection *SocketQUICConnection_T;
typedef struct SocketQUICStream *SocketQUICStream_T;


typedef enum
{


  QUIC_NO_ERROR = 0x00,


  QUIC_INTERNAL_ERROR = 0x01,


  QUIC_CONNECTION_REFUSED = 0x02,


  QUIC_FLOW_CONTROL_ERROR = 0x03,


  QUIC_STREAM_LIMIT_ERROR = 0x04,


  QUIC_STREAM_STATE_ERROR = 0x05,


  QUIC_FINAL_SIZE_ERROR = 0x06,


  QUIC_FRAME_ENCODING_ERROR = 0x07,


  QUIC_TRANSPORT_PARAMETER_ERROR = 0x08,


  QUIC_CONNECTION_ID_LIMIT_ERROR = 0x09,


  QUIC_PROTOCOL_VIOLATION = 0x0a,


  QUIC_INVALID_TOKEN = 0x0b,


  QUIC_APPLICATION_ERROR = 0x0c,


  QUIC_CRYPTO_BUFFER_EXCEEDED = 0x0d,


  QUIC_KEY_UPDATE_ERROR = 0x0e,


  QUIC_AEAD_LIMIT_REACHED = 0x0f,


  QUIC_NO_VIABLE_PATH = 0x10

} SocketQUIC_TransportError;


#define QUIC_CRYPTO_ERROR_BASE 0x0100


#define QUIC_CRYPTO_ERROR_MAX 0x01ff


#define QUIC_CRYPTO_ERROR(alert) (QUIC_CRYPTO_ERROR_BASE | ((alert) & 0xff))


#define QUIC_IS_CRYPTO_ERROR(code) \
  (((code) >= QUIC_CRYPTO_ERROR_BASE) && ((code) <= QUIC_CRYPTO_ERROR_MAX))


#define QUIC_CRYPTO_ALERT(code) ((code) & 0xff)


typedef enum
{
  TLS_ALERT_CLOSE_NOTIFY = 0,
  TLS_ALERT_UNEXPECTED_MESSAGE = 10,
  TLS_ALERT_BAD_RECORD_MAC = 20,
  TLS_ALERT_RECORD_OVERFLOW = 22,
  TLS_ALERT_HANDSHAKE_FAILURE = 40,
  TLS_ALERT_BAD_CERTIFICATE = 42,
  TLS_ALERT_UNSUPPORTED_CERTIFICATE = 43,
  TLS_ALERT_CERTIFICATE_REVOKED = 44,
  TLS_ALERT_CERTIFICATE_EXPIRED = 45,
  TLS_ALERT_CERTIFICATE_UNKNOWN = 46,
  TLS_ALERT_ILLEGAL_PARAMETER = 47,
  TLS_ALERT_UNKNOWN_CA = 48,
  TLS_ALERT_ACCESS_DENIED = 49,
  TLS_ALERT_DECODE_ERROR = 50,
  TLS_ALERT_DECRYPT_ERROR = 51,
  TLS_ALERT_PROTOCOL_VERSION = 70,
  TLS_ALERT_INSUFFICIENT_SECURITY = 71,
  TLS_ALERT_INTERNAL_ERROR = 80,
  TLS_ALERT_INAPPROPRIATE_FALLBACK = 86,
  TLS_ALERT_USER_CANCELED = 90,
  TLS_ALERT_MISSING_EXTENSION = 109,
  TLS_ALERT_UNSUPPORTED_EXTENSION = 110,
  TLS_ALERT_UNRECOGNIZED_NAME = 112,
  TLS_ALERT_BAD_CERTIFICATE_STATUS = 113,
  TLS_ALERT_UNKNOWN_PSK_IDENTITY = 115,
  TLS_ALERT_CERTIFICATE_REQUIRED = 116,
  TLS_ALERT_NO_APPLICATION_PROTOCOL = 120
} SocketTLS_Alert;


#define QUIC_ERROR_NO_APPLICATION_PROTOCOL 0x0178


extern const char *SocketQUIC_tls_alert_string (uint8_t alert);


#define QUIC_APPLICATION_ERROR_BASE 0x0200


#define QUIC_TRANSPORT_ERROR_MAX QUIC_NO_VIABLE_PATH


#define QUIC_ERROR_CODE_MAX ((uint64_t)0x3FFFFFFFFFFFFFFFULL)


#define QUIC_MAX_REASON_LENGTH 0xFFFF


typedef enum
{
  QUIC_ERROR_CATEGORY_TRANSPORT,
  QUIC_ERROR_CATEGORY_CRYPTO,
  QUIC_ERROR_CATEGORY_APPLICATION,
  QUIC_ERROR_CATEGORY_UNKNOWN
} SocketQUIC_ErrorCategory;


static inline SocketQUIC_ErrorCategory
SocketQUIC_error_category (uint64_t code)
{
  if (code <= QUIC_TRANSPORT_ERROR_MAX)
    return QUIC_ERROR_CATEGORY_TRANSPORT;

  if (QUIC_IS_CRYPTO_ERROR (code))
    return QUIC_ERROR_CATEGORY_CRYPTO;

  if (code >= QUIC_APPLICATION_ERROR_BASE)
    return QUIC_ERROR_CATEGORY_APPLICATION;

  return QUIC_ERROR_CATEGORY_UNKNOWN;
}


static inline int
SocketQUIC_error_is_valid (uint64_t code)
{
  return code <= QUIC_ERROR_CODE_MAX;
}


static inline int
SocketQUIC_is_transport_error (uint64_t code)
{
  return code <= QUIC_TRANSPORT_ERROR_MAX;
}


#define QUIC_CRYPTO_ERROR_STRING_MAX 64


extern const char *SocketQUIC_error_string (uint64_t code);


static inline const char *
SocketQUIC_error_category_string (SocketQUIC_ErrorCategory category)
{
  static const char *names[]
      = { "TRANSPORT", "CRYPTO", "APPLICATION", "UNKNOWN" };

  if (category > QUIC_ERROR_CATEGORY_UNKNOWN)
    return "UNKNOWN";

  return names[category];
}


extern int SocketQUIC_error_is_connection_fatal (uint64_t code);


extern size_t SocketQUIC_send_connection_close (SocketQUICConnection_T conn,
                                                uint64_t code,
                                                const char *reason,
                                                size_t reason_len,
                                                uint8_t *out,
                                                size_t out_len);


extern size_t SocketQUIC_send_stream_reset (SocketQUICStream_T stream,
                                            uint64_t code,
                                            uint64_t final_size,
                                            uint8_t *out,
                                            size_t out_len);


extern size_t SocketQUIC_send_stop_sending (SocketQUICStream_T stream,
                                            uint64_t code,
                                            uint8_t *out,
                                            size_t out_len);


#endif
