/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICError.h"

#include "core/SocketUtil.h"

#include <stdio.h>

static const char *transport_error_names[] = { "NO_ERROR",
                                               "INTERNAL_ERROR",
                                               "CONNECTION_REFUSED",
                                               "FLOW_CONTROL_ERROR",
                                               "STREAM_LIMIT_ERROR",
                                               "STREAM_STATE_ERROR",
                                               "FINAL_SIZE_ERROR",
                                               "FRAME_ENCODING_ERROR",
                                               "TRANSPORT_PARAMETER_ERROR",
                                               "CONNECTION_ID_LIMIT_ERROR",
                                               "PROTOCOL_VIOLATION",
                                               "INVALID_TOKEN",
                                               "APPLICATION_ERROR",
                                               "CRYPTO_BUFFER_EXCEEDED",
                                               "KEY_UPDATE_ERROR",
                                               "AEAD_LIMIT_REACHED",
                                               "NO_VIABLE_PATH" };

#define TRANSPORT_ERROR_COUNT \
  (sizeof (transport_error_names) / sizeof (transport_error_names[0]))

typedef struct
{
  uint8_t code;
  const char *name;
} TLSAlertEntry;

static const TLSAlertEntry tls_alert_names[]
    = { { 0, "close_notify" },
        { 10, "unexpected_message" },
        { 20, "bad_record_mac" },
        { 22, "record_overflow" },
        { 40, "handshake_failure" },
        { 42, "bad_certificate" },
        { 43, "unsupported_certificate" },
        { 44, "certificate_revoked" },
        { 45, "certificate_expired" },
        { 46, "certificate_unknown" },
        { 47, "illegal_parameter" },
        { 48, "unknown_ca" },
        { 49, "access_denied" },
        { 50, "decode_error" },
        { 51, "decrypt_error" },
        { 70, "protocol_version" },
        { 71, "insufficient_security" },
        { 80, "internal_error" },
        { 86, "inappropriate_fallback" },
        { 90, "user_canceled" },
        { 109, "missing_extension" },
        { 110, "unsupported_extension" },
        { 112, "unrecognized_name" },
        { 113, "bad_certificate_status_response" },
        { 115, "unknown_psk_identity" },
        { 116, "certificate_required" },
        { 120, "no_application_protocol" } };

#define TLS_ALERT_COUNT (sizeof (tls_alert_names) / sizeof (tls_alert_names[0]))

const char *
SocketQUIC_tls_alert_string (uint8_t alert)
{
  for (size_t i = 0; i < TLS_ALERT_COUNT; i++)
    {
      if (tls_alert_names[i].code == alert)
        return tls_alert_names[i].name;
    }
  return NULL;
}

const char *
SocketQUIC_error_string (uint64_t code)
{
  static __thread char crypto_buf[QUIC_CRYPTO_ERROR_STRING_MAX];


  if (code < TRANSPORT_ERROR_COUNT)
    return transport_error_names[code];


  if (QUIC_IS_CRYPTO_ERROR (code))
    {
      uint8_t alert = (uint8_t)QUIC_CRYPTO_ALERT (code);
      const char *name = SocketQUIC_tls_alert_string (alert);

      int ret;
      if (name != NULL)
        {
          ret = snprintf (
              crypto_buf, sizeof (crypto_buf), "CRYPTO_ERROR(%s)", name);
        }
      else
        {
          ret = snprintf (
              crypto_buf, sizeof (crypto_buf), "CRYPTO_ERROR(0x%02x)", alert);
        }


      if (SOCKET_SNPRINTF_CHECK (ret, sizeof (crypto_buf)) < 0)
        {
          return "CRYPTO_ERROR(UNKNOWN)";
        }

      return crypto_buf;
    }


  if (code >= QUIC_APPLICATION_ERROR_BASE)
    return "APPLICATION_PROTOCOL_ERROR";


  return "UNKNOWN_ERROR";
}
