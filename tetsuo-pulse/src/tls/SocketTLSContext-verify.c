/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#if SOCKET_HAS_TLS

#include "core/SocketSecurity.h"
#include "core/SocketUtil.h"
#include "tls/SocketTLS.h"
#include "tls/SocketTLS-private.h"
#include "tls/SocketSSL-internal.h"
#include <assert.h>


SOCKET_DECLARE_MODULE_EXCEPTION (SocketTLSContext);
#include <dirent.h>
#include <errno.h>
#include <openssl/ocsp.h>
#include <string.h>
#include <sys/stat.h>

#define T SocketTLSContext_T


#ifndef SOCKET_TLS_LEGACY_CIPHER_LIST
#define SOCKET_TLS_LEGACY_CIPHER_LIST \
  "HIGH:!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5:!PSK:!SRP:!CAMELLIA:!CBC"
#endif

static int internal_verify_callback (int pre_ok, X509_STORE_CTX *x509_ctx);


static int
verify_mode_to_openssl (TLSVerifyMode mode)
{
  switch (mode)
    {
    case TLS_VERIFY_NONE:
      return SSL_VERIFY_NONE;
    case TLS_VERIFY_PEER:
      return SSL_VERIFY_PEER;
    case TLS_VERIFY_FAIL_IF_NO_PEER_CERT:
      return SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    case TLS_VERIFY_CLIENT_ONCE:
      return SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE;
    default:

      SOCKET_LOG_ERROR_MSG ("Invalid TLSVerifyMode: %d, defaulting to "
                            "SSL_VERIFY_PEER for security",
                            (int)mode);
      return SSL_VERIFY_PEER;
    }
}


static int
needs_internal_callback (T ctx)
{
  return ctx->verify_callback != NULL || ctx->pinning.count > 0
         || ctx->ocsp_must_staple_mode != OCSP_MUST_STAPLE_DISABLED;
}


static void
apply_verify_settings (T ctx)
{
  int openssl_mode = verify_mode_to_openssl (ctx->verify_mode);
  SSL_verify_cb cb = needs_internal_callback (ctx)
                         ? (SSL_verify_cb)internal_verify_callback
                         : NULL;

  ERR_clear_error ();
  SSL_CTX_set_verify (ctx->ssl_ctx, openssl_mode, cb);
}


#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wclobbered"
#endif


static int
check_single_cert_pin (T ctx, X509 *cert)
{
  unsigned char hash[SOCKET_TLS_PIN_HASH_LEN];
  int result;

  if (tls_pinning_extract_spki_hash (cert, hash) != 0)
    return 0;

  pthread_mutex_lock (&ctx->pinning.lock);
  result = tls_pinning_find (ctx->pinning.pins, ctx->pinning.count, hash);
  pthread_mutex_unlock (&ctx->pinning.lock);

  return result;
}


static int
get_pin_enforcement (T ctx)
{
  int enforce;

  pthread_mutex_lock (&ctx->pinning.lock);
  enforce = ctx->pinning.enforce;
  pthread_mutex_unlock (&ctx->pinning.lock);

  return enforce;
}


static int
handle_pin_mismatch (T ctx, X509_STORE_CTX *x509_ctx)
{
  if (get_pin_enforcement (ctx))
    {
      X509_STORE_CTX_set_error (x509_ctx, X509_V_ERR_APPLICATION_VERIFICATION);
      return 0;
    }
  return 1;
}


static int
check_current_cert_pin (T ctx, X509_STORE_CTX *x509_ctx)
{
  X509 *cert = X509_STORE_CTX_get_current_cert (x509_ctx);

  if (cert && check_single_cert_pin (ctx, cert))
    return 1;

  return handle_pin_mismatch (ctx, x509_ctx);
}


static size_t
get_pin_count_locked (T ctx)
{
  size_t count;

  pthread_mutex_lock (&ctx->pinning.lock);
  count = ctx->pinning.count;
  pthread_mutex_unlock (&ctx->pinning.lock);

  return count;
}


static int
check_certificate_pins (T ctx, X509_STORE_CTX *x509_ctx)
{
  STACK_OF (X509) * chain;
  int match;
  int allocated = 0;

  assert (ctx);


  if (get_pin_count_locked (ctx) == 0)
    return 1;

  chain = X509_STORE_CTX_get0_chain (x509_ctx);
  if (!chain)
    {
      chain = X509_STORE_CTX_get1_chain (x509_ctx);
      if (!chain)
        return check_current_cert_pin (ctx, x509_ctx);
      allocated = 1;
    }

  match = tls_pinning_check_chain (ctx, chain);

  if (allocated)
    sk_X509_pop_free (chain, X509_free);

  if (match)
    return 1;

  return handle_pin_mismatch (ctx, x509_ctx);
}


static int
invoke_user_callback (T ctx,
                      int pre_ok,
                      X509_STORE_CTX *x509_ctx,
                      Socket_T sock)
{
  volatile int result = pre_ok;

  TRY
  {
    result = ctx->verify_callback (
        pre_ok, x509_ctx, ctx, sock, ctx->verify_user_data);
  }
  EXCEPT (SocketTLS_Failed)
  {
    result = 0;
    X509_STORE_CTX_set_error (x509_ctx, X509_V_ERR_APPLICATION_VERIFICATION);
  }
  ELSE
  {
    result = 0;
    X509_STORE_CTX_set_error (x509_ctx, X509_V_ERR_APPLICATION_VERIFICATION);
  }
  END_TRY;

  return result;
}


static int
get_verify_context (X509_STORE_CTX *x509_ctx, Socket_T *out_sock, T *out_ctx)
{
  SSL *ssl = X509_STORE_CTX_get_ex_data (x509_ctx,
                                         SSL_get_ex_data_X509_STORE_CTX_idx ());

  if (!ssl)
    return 0;

  *out_sock = (Socket_T)SSL_get_app_data (ssl);
  if (!*out_sock)
    return 0;

  *out_ctx = (T)(*out_sock)->tls_ctx;
  return *out_ctx != NULL;
}


typedef enum
{
  OCSP_VALIDATE_RETURN_CODE,
  OCSP_VALIDATE_RAISE,
} OcspValidateMode;


static int
validate_ocsp_response (const unsigned char *response,
                        size_t len,
                        int check_basic,
                        OcspValidateMode mode,
                        const char *context)
{
  const unsigned char *p = response;
  OCSP_RESPONSE *resp = d2i_OCSP_RESPONSE (NULL, &p, len);
  OCSP_BASICRESP *basic = NULL;
  int status;

  if (!resp)
    {
      if (mode == OCSP_VALIDATE_RAISE)
        RAISE_CTX_ERROR_MSG (SocketTLS_Failed, "Invalid OCSP response format");
      SOCKET_LOG_ERROR_MSG ("%s: Invalid OCSP response format", context);
      return 0;
    }

  status = OCSP_response_status (resp);
  if (status != OCSP_RESPONSE_STATUS_SUCCESSFUL)
    {
      OCSP_RESPONSE_free (resp);
      if (mode == OCSP_VALIDATE_RAISE)
        RAISE_CTX_ERROR_FMT (SocketTLS_Failed,
                             "OCSP response status not successful: %d",
                             status);
      SOCKET_LOG_ERROR_MSG (
          "%s: OCSP response status not successful: %d", context, status);
      return 0;
    }

  if (check_basic)
    {
      basic = OCSP_response_get1_basic (resp);
      if (!basic)
        {
          OCSP_RESPONSE_free (resp);
          if (mode == OCSP_VALIDATE_RAISE)
            RAISE_CTX_ERROR_MSG (
                SocketTLS_Failed,
                "OCSP response missing basic response structure");
          SOCKET_LOG_ERROR_MSG ("%s: OCSP response missing basic response",
                                context);
          return 0;
        }
      OCSP_BASICRESP_free (basic);
    }

  OCSP_RESPONSE_free (resp);
  return 1;
}


static int
check_ocsp_must_staple (T ctx, Socket_T sock, X509 *cert)
{
  int must_require_ocsp = 0;
  int ocsp_status;


  if (ctx->ocsp_must_staple_mode == OCSP_MUST_STAPLE_DISABLED)
    return 1;

  if (ctx->ocsp_must_staple_mode == OCSP_MUST_STAPLE_ALWAYS)
    {
      must_require_ocsp = 1;
    }
  else if (ctx->ocsp_must_staple_mode == OCSP_MUST_STAPLE_AUTO)
    {
      must_require_ocsp = SocketTLSContext_cert_has_must_staple (cert);
    }

  if (!must_require_ocsp)
    return 1;

  if (!sock || !sock->tls_ssl)
    {
      SOCKET_LOG_ERROR_MSG ("OCSP Must-Staple: SSL object not available");
      return 0;
    }


  ocsp_status = SocketTLS_get_ocsp_response_status (sock);
  if (ocsp_status == -1)
    {
      SOCKET_LOG_ERROR_MSG (
          "OCSP Must-Staple: Certificate requires OCSP stapling but no "
          "response was provided by the server");
      return 0;
    }
  if (ocsp_status == 0)
    {
      SOCKET_LOG_ERROR_MSG ("OCSP Must-Staple: Stapled OCSP response reports "
                            "certificate revoked");
      return 0;
    }
  if (ocsp_status != 1)
    {
      SOCKET_LOG_ERROR_MSG (
          "OCSP Must-Staple: Stapled OCSP response failed verification "
          "(status=%d)",
          ocsp_status);
      return 0;
    }

  SOCKET_LOG_DEBUG_MSG ("OCSP Must-Staple: Valid authenticated OCSP response");
  return 1;
}


static int
internal_verify_callback (int pre_ok, X509_STORE_CTX *x509_ctx)
{
  Socket_T sock;
  T ctx;
  int result;
  int depth;

  if (!get_verify_context (x509_ctx, &sock, &ctx))
    return pre_ok;


  if (ctx->verify_callback)
    {
      result = invoke_user_callback (ctx, pre_ok, x509_ctx, sock);
      if (!result)
        return 0;
      pre_ok = result;
    }

  depth = X509_STORE_CTX_get_error_depth (x509_ctx);


  if (ctx->pinning.count > 0)
    {
      if (depth == 0 && !check_certificate_pins (ctx, x509_ctx))
        return 0;
    }


  if (depth == 0 && ctx->ocsp_must_staple_mode != OCSP_MUST_STAPLE_DISABLED)
    {
      X509 *cert = X509_STORE_CTX_get_current_cert (x509_ctx);
      if (!check_ocsp_must_staple (ctx, sock, cert))
        {
          X509_STORE_CTX_set_error (x509_ctx,
                                    X509_V_ERR_APPLICATION_VERIFICATION);
          return 0;
        }
    }

  return pre_ok;
}

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

void
SocketTLSContext_set_verify_mode (T ctx, TLSVerifyMode mode)
{
  assert (ctx);
  assert (ctx->ssl_ctx);

  ctx->verify_mode = mode;
  apply_verify_settings (ctx);
}

void
SocketTLSContext_set_verify_callback (T ctx,
                                      SocketTLSVerifyCallback callback,
                                      void *user_data)
{
  assert (ctx);
  assert (ctx->ssl_ctx);

  ctx->verify_callback = callback;
  ctx->verify_user_data = user_data;
  apply_verify_settings (ctx);
}


static void
validate_crl_file_size (const char *path, const struct stat *st)
{
  size_t file_size;

  if (st->st_size < 0)
    RAISE_CTX_ERROR_FMT (SocketTLS_Failed,
                         "CRL file '%s' has invalid size: %ld bytes",
                         path,
                         (long)st->st_size);

  file_size = (size_t)st->st_size;
  if (file_size > SOCKET_TLS_MAX_CRL_SIZE
      || !SocketSecurity_check_size (file_size))
    RAISE_CTX_ERROR_FMT (SocketTLS_Failed,
                         "CRL file '%s' too large: %ld bytes (max %u)",
                         path,
                         (long)st->st_size,
                         SOCKET_TLS_MAX_CRL_SIZE);
}


static void
validate_crl_directory (const char *path)
{
  DIR *dirp;
  struct dirent *de;
  int file_count = 0;

  dirp = opendir (path);
  if (!dirp)
    RAISE_CTX_ERROR_FMT (SocketTLS_Failed,
                         "Cannot open CRL directory '%s': %s",
                         path,
                         Socket_safe_strerror (errno));

  while ((de = readdir (dirp)) != NULL)
    {
      if (de->d_type == DT_REG)
        {
          file_count++;
          if (file_count > SOCKET_TLS_MAX_CRL_FILES_IN_DIR)
            {
              closedir (dirp);
              RAISE_CTX_ERROR_FMT (SocketTLS_Failed,
                                   "CRL directory '%s' has too many "
                                   "files (%d > max %d): potential DoS",
                                   path,
                                   file_count,
                                   SOCKET_TLS_MAX_CRL_FILES_IN_DIR);
            }
        }
    }
  closedir (dirp);

  if (file_count == 0)
    SOCKET_LOG_WARN_MSG ("CRL directory '%s' contains no regular files", path);
}


static void
load_and_validate_crl (X509_STORE *store,
                       const char *crl_path,
                       int *is_directory)
{
  struct stat st;
  int ret;

  if (stat (crl_path, &st) != 0)
    RAISE_CTX_ERROR_FMT (SocketTLS_Failed,
                         "Invalid CRL path '%s': %s",
                         crl_path,
                         Socket_safe_strerror (errno));

  *is_directory = S_ISDIR (st.st_mode);


  if (*is_directory)
    validate_crl_directory (crl_path);
  else
    validate_crl_file_size (crl_path, &st);

  ret = *is_directory ? X509_STORE_load_locations (store, NULL, crl_path)
                      : X509_STORE_load_locations (store, crl_path, NULL);

  if (ret != 1)
    ctx_raise_openssl_error ("Failed to load CRL");
}

void
SocketTLSContext_load_crl (T ctx, const char *crl_path)
{
  X509_STORE *store;
  int is_directory;

  assert (ctx);
  assert (ctx->ssl_ctx);

  if (!crl_path || !*crl_path)
    RAISE_CTX_ERROR_MSG (SocketTLS_Failed, "CRL path cannot be NULL or empty");

  store = SSL_CTX_get_cert_store (ctx->ssl_ctx);
  if (!store)
    RAISE_CTX_ERROR_MSG (SocketTLS_Failed, "Failed to get certificate store");

  TRY
  {
    CRL_LOCK (ctx);
    load_and_validate_crl (store, crl_path, &is_directory);
    X509_STORE_set_flags (store,
                          X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL);
  }
  FINALLY
  {
    CRL_UNLOCK (ctx);
  }
  END_TRY;
}

void
SocketTLSContext_refresh_crl (T ctx, const char *crl_path)
{
  SOCKET_LOG_INFO_MSG ("Refreshing CRL from path '%s' (accumulates in store)",
                       crl_path);

  SocketTLSContext_load_crl (ctx, crl_path);
}

void
SocketTLSContext_reload_crl (T ctx, const char *crl_path)
{
  SocketTLSContext_refresh_crl (ctx, crl_path);
}


static void
apply_min_proto_fallback (T ctx, int version)
{
#if defined(SSL_OP_NO_SSLv2) && defined(SSL_OP_NO_SSLv3)
  long options = SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3;
  long current;

  if (version > TLS1_VERSION)
    options |= SSL_OP_NO_TLSv1;
  if (version > TLS1_1_VERSION)
    options |= SSL_OP_NO_TLSv1_1;
  if (version > TLS1_2_VERSION)
    options |= SSL_OP_NO_TLSv1_2;

  current = SSL_CTX_set_options (ctx->ssl_ctx, options);
  if (!(current & options))
    ctx_raise_openssl_error ("Failed to set minimum TLS protocol version");
#else
  TLS_UNUSED (ctx);
  TLS_UNUSED (version);
  ctx_raise_openssl_error (
      "Failed to set minimum TLS protocol version (fallback unavailable)");
#endif
}


static const char *
version_name (int version)
{
  switch (version)
    {
    case TLS1_VERSION:
      return "TLS 1.0";
    case TLS1_1_VERSION:
      return "TLS 1.1";
    case TLS1_2_VERSION:
      return "TLS 1.2";
    case TLS1_3_VERSION:
      return "TLS 1.3";
    default:
      return "Unknown";
    }
}

void
SocketTLSContext_set_min_protocol (T ctx, int version)
{
  assert (ctx);
  assert (ctx->ssl_ctx);


  if (version < TLS1_3_VERSION)
    {
      SOCKET_LOG_WARN_MSG (
          "SECURITY WARNING: Setting minimum TLS version to %s "
          "(0x%04X) - versions below TLS 1.3 have known vulnerabilities "
          "(POODLE, BEAST, Lucky13). Consider using TLS 1.3 (0x%04X) for "
          "production environments.",
          version_name (version),
          version,
          TLS1_3_VERSION);
    }

  if (SSL_CTX_set_min_proto_version (ctx->ssl_ctx, version) != 1)
    apply_min_proto_fallback (ctx, version);
}

void
SocketTLSContext_set_max_protocol (T ctx, int version)
{
  assert (ctx);
  assert (ctx->ssl_ctx);


  if (version != TLS1_VERSION && version != TLS1_1_VERSION
      && version != TLS1_2_VERSION && version != TLS1_3_VERSION && version != 0)
    {
      SOCKET_LOG_WARN_MSG (
          "Unknown TLS version constant 0x%04X passed to "
          "SocketTLSContext_set_max_protocol - this may not work as expected",
          version);
    }


  if (version < TLS1_3_VERSION && version != 0)
    {
      SOCKET_LOG_WARN_MSG (
          "SECURITY WARNING: Setting maximum TLS version to %s "
          "(0x%04X) - this limits connections to older protocols with known "
          "vulnerabilities. Ensure this is intentional.",
          version_name (version),
          version);
    }

  if (SSL_CTX_set_max_proto_version (ctx->ssl_ctx, version) != 1)
    ctx_raise_openssl_error ("Failed to set maximum TLS protocol version");
}

void
SocketTLSContext_set_cipher_list (T ctx, const char *ciphers)
{
  const char *list;

  assert (ctx);
  assert (ctx->ssl_ctx);

  list = ciphers ? ciphers : SOCKET_TLS_LEGACY_CIPHER_LIST;

  if (SSL_CTX_set_cipher_list (ctx->ssl_ctx, list) != 1)
    ctx_raise_openssl_error ("Failed to set cipher list");
}

int
SocketTLSContext_validate_cipher_list (const char *ciphers)
{
  SSL_CTX *tmp_ctx;
  int result;

  if (!ciphers || !*ciphers)
    return 0;


  tmp_ctx = SSL_CTX_new (TLS_method ());
  if (!tmp_ctx)
    {
      ERR_clear_error ();
      return 0;
    }


  result = SSL_CTX_set_cipher_list (tmp_ctx, ciphers);


  SSL_CTX_free (tmp_ctx);
  ERR_clear_error ();

  return result == 1 ? 1 : 0;
}

void
SocketTLSContext_set_ciphersuites (T ctx, const char *ciphersuites)
{
  const char *list;

  assert (ctx);
  assert (ctx->ssl_ctx);

  list = ciphersuites ? ciphersuites : SOCKET_TLS13_CIPHERSUITES;

  if (SSL_CTX_set_ciphersuites (ctx->ssl_ctx, list) != 1)
    ctx_raise_openssl_error ("Failed to set TLS 1.3 ciphersuites");
}

int
SocketTLSContext_validate_ciphersuites (const char *ciphersuites)
{
  SSL_CTX *tmp_ctx;
  int result;

  if (!ciphersuites || !*ciphersuites)
    return 0;


  tmp_ctx = SSL_CTX_new (TLS_method ());
  if (!tmp_ctx)
    {
      ERR_clear_error ();
      return 0;
    }


  SSL_CTX_set_min_proto_version (tmp_ctx, TLS1_3_VERSION);


  result = SSL_CTX_set_ciphersuites (tmp_ctx, ciphersuites);


  SSL_CTX_free (tmp_ctx);
  ERR_clear_error ();

  return result == 1 ? 1 : 0;
}


static int
encode_ocsp_response (OCSP_RESPONSE *resp, unsigned char **out_der)
{
  int len;

  *out_der = NULL;


  len = i2d_OCSP_RESPONSE (resp, NULL);
  if (len <= 0 || len > SOCKET_TLS_MAX_OCSP_RESPONSE_LEN)
    return 0;


  len = i2d_OCSP_RESPONSE (resp, out_der);


  return (len > 0) ? len : 0;
}


static int
status_cb_wrapper (SSL *ssl, void *arg)
{
  unsigned char *der = NULL;
  OCSP_RESPONSE *resp;
  int len;
  T ctx;

  TLS_UNUSED (arg);

  ctx = tls_context_get_from_ssl (ssl);
  if (!ctx || !ctx->ocsp_gen_cb)
    return SSL_TLSEXT_ERR_NOACK;

  resp = ctx->ocsp_gen_cb (ssl, ctx->ocsp_gen_arg);
  if (!resp)
    return SSL_TLSEXT_ERR_NOACK;

  len = encode_ocsp_response (resp, &der);
  OCSP_RESPONSE_free (resp);


  if (len == 0)
    {
      if (der)
        OPENSSL_free (der);
      return SSL_TLSEXT_ERR_NOACK;
    }


  SSL_set_tlsext_status_ocsp_resp (ssl, der, len);
  return SSL_TLSEXT_ERR_OK;
}


static void
validate_ocsp_response_size (size_t len)
{
  if (len > SOCKET_TLS_MAX_OCSP_RESPONSE_LEN)
    RAISE_CTX_ERROR_FMT (SocketTLS_Failed,
                         "OCSP response too large (%zu bytes, max %d)",
                         len,
                         SOCKET_TLS_MAX_OCSP_RESPONSE_LEN);
}

void
SocketTLSContext_set_ocsp_response (T ctx,
                                    const unsigned char *response,
                                    size_t len)
{
  unsigned char *copy;

  assert (ctx);
  assert (ctx->ssl_ctx);

  if (!response || len == 0)
    RAISE_CTX_ERROR_MSG (SocketTLS_Failed,
                         "Invalid OCSP response (null or zero length)");

  validate_ocsp_response_size (len);
  validate_ocsp_response (
      response, len, 1, OCSP_VALIDATE_RAISE, "OCSP response validation");

  copy = ctx_arena_alloc (ctx, len, "Failed to allocate OCSP response buffer");
  memcpy (copy, response, len);
  ctx->ocsp_response = copy;
  ctx->ocsp_len = len;
}

void
SocketTLSContext_set_ocsp_gen_callback (T ctx,
                                        SocketTLSOcspGenCallback cb,
                                        void *arg)
{
  assert (ctx);
  assert (ctx->ssl_ctx);

  ctx->ocsp_gen_cb = cb;
  ctx->ocsp_gen_arg = arg;

  ERR_clear_error ();
  SSL_CTX_set_tlsext_status_cb (ctx->ssl_ctx, status_cb_wrapper);
}


static int
validate_socket_for_ocsp (const Socket_T socket)
{
  return socket && socket->tls_enabled && socket->tls_ssl
         && socket->tls_handshake_done;
}


static int
get_ocsp_response_bytes (SSL *ssl, const unsigned char **resp_bytes)
{
  int len = SSL_get_tlsext_status_ocsp_resp (ssl, resp_bytes);

  return (len > 0 && *resp_bytes) ? len : 0;
}


static int
validate_ocsp_basic_response (OCSP_RESPONSE *resp)
{
  OCSP_BASICRESP *basic = OCSP_response_get1_basic (resp);

  if (!basic)
    return OCSP_RESPONSE_STATUS_INTERNALERROR;

  OCSP_BASICRESP_free (basic);
  return 1;
}

int
SocketTLS_get_ocsp_status (Socket_T socket)
{
  const unsigned char *resp_bytes;
  const unsigned char *p;
  OCSP_RESPONSE *resp;
  int resp_len;
  int status;
  SSL *ssl;

  if (!validate_socket_for_ocsp (socket))
    return 0;

  ssl = (SSL *)socket->tls_ssl;
  resp_len = get_ocsp_response_bytes (ssl, &resp_bytes);


  if (resp_len == 0 || resp_len > SOCKET_TLS_MAX_OCSP_RESPONSE_LEN)
    return 0;

  p = resp_bytes;
  resp = d2i_OCSP_RESPONSE (NULL, &p, resp_len);
  if (!resp)
    return OCSP_RESPONSE_STATUS_MALFORMEDREQUEST;

  status = OCSP_response_status (resp);
  if (status != OCSP_RESPONSE_STATUS_SUCCESSFUL)
    {
      OCSP_RESPONSE_free (resp);
      return status;
    }

  status = validate_ocsp_basic_response (resp);
  OCSP_RESPONSE_free (resp);

  return status;
}


#define OCSP_MUST_STAPLE_STATUS_REQUEST 5


#define MAX_TLSFEATURE_ENTRIES 100


static int
find_tlsfeature_extension (const X509 *cert)
{
  int idx = -1;


#ifdef NID_tlsfeature
  idx = X509_get_ext_by_NID ((X509 *)cert, NID_tlsfeature, -1);
  if (idx >= 0)
    return idx;
#endif


  {
    ASN1_OBJECT *obj = OBJ_txt2obj ("1.3.6.1.5.5.7.1.24", 1);
    if (obj)
      {
        idx = X509_get_ext_by_OBJ ((X509 *)cert, obj, -1);
        ASN1_OBJECT_free (obj);
      }
  }

  return idx;
}


static int
parse_tlsfeature_extension_for_status_request (const unsigned char *p,
                                               long ext_len)
{
  const unsigned char *end = p + ext_len;
  long seq_len;
  int tag, xclass;


  if (ASN1_get_object (&p, &seq_len, &tag, &xclass, ext_len) != 0)
    return 0;

  if (tag != V_ASN1_SEQUENCE)
    return 0;

  end = p + seq_len;


  int iteration = 0;
  while (p < end)
    {
      ASN1_INTEGER *aint = NULL;
      long value;


      if (++iteration > MAX_TLSFEATURE_ENTRIES)
        break;

      aint = d2i_ASN1_INTEGER (NULL, &p, end - p);
      if (!aint)
        break;

      value = ASN1_INTEGER_get (aint);
      ASN1_INTEGER_free (aint);


      if (value < 0)
        continue;


      if (value == OCSP_MUST_STAPLE_STATUS_REQUEST)
        return 1;
    }

  return 0;
}


int
SocketTLSContext_cert_has_must_staple (const X509 *cert)
{
  int idx = -1;
  ASN1_OCTET_STRING *ext_data;
  const unsigned char *p;
  long ext_len;

  if (!cert)
    return 0;


  idx = find_tlsfeature_extension (cert);

  if (idx < 0)
    return 0;

  X509_EXTENSION *ext = X509_get_ext ((X509 *)cert, idx);
  if (!ext)
    return 0;


  ext_data = X509_EXTENSION_get_data (ext);
  if (!ext_data)
    return 0;

  p = ASN1_STRING_get0_data (ext_data);
  ext_len = ASN1_STRING_length (ext_data);

  if (!p || ext_len <= 0)
    return 0;

  return parse_tlsfeature_extension_for_status_request (p, ext_len);
}

void
SocketTLSContext_set_ocsp_must_staple (T ctx, OCSPMustStapleMode mode)
{
  assert (ctx);
  assert (ctx->ssl_ctx);

  if (ctx->is_server)
    RAISE_CTX_ERROR_MSG (SocketTLS_Failed,
                         "OCSP Must-Staple is for client contexts only");

  if (mode < OCSP_MUST_STAPLE_DISABLED || mode > OCSP_MUST_STAPLE_ALWAYS)
    RAISE_CTX_ERROR_MSG (
        SocketTLS_Failed, "Invalid OCSP Must-Staple mode: %d", mode);

  ctx->ocsp_must_staple_mode = mode;


  if (mode != OCSP_MUST_STAPLE_DISABLED && !ctx->ocsp_stapling_enabled)
    {
      SOCKET_LOG_INFO_MSG ("Enabling OCSP stapling request (required for "
                           "Must-Staple enforcement)");
      SocketTLSContext_enable_ocsp_stapling (ctx);
    }


  apply_verify_settings (ctx);
}

OCSPMustStapleMode
SocketTLSContext_get_ocsp_must_staple (T ctx)
{
  assert (ctx);
  return (OCSPMustStapleMode)ctx->ocsp_must_staple_mode;
}

void
SocketTLSContext_enable_ocsp_stapling (T ctx)
{
  assert (ctx);
  assert (ctx->ssl_ctx);

  if (ctx->is_server)
    RAISE_CTX_ERROR_MSG (SocketTLS_Failed,
                         "OCSP stapling request is for client contexts only");

  if (SSL_CTX_set_tlsext_status_type (ctx->ssl_ctx, TLSEXT_STATUSTYPE_ocsp)
      != 1)
    ctx_raise_openssl_error ("Failed to enable OCSP stapling request");

  ctx->ocsp_stapling_enabled = 1;
}

int
SocketTLSContext_ocsp_stapling_enabled (T ctx)
{
  assert (ctx);
  return ctx->ocsp_stapling_enabled;
}


#if OPENSSL_VERSION_NUMBER >= SOCKET_OPENSSL_VERSION_3_0


static int x509_store_exdata_idx = -1;
static pthread_once_t x509_store_exdata_once = PTHREAD_ONCE_INIT;


static void
init_x509_store_exdata_index (void)
{
  x509_store_exdata_idx
      = X509_STORE_get_ex_new_index (0, NULL, NULL, NULL, NULL);
}


static int
get_x509_store_exdata_index (void)
{
  pthread_once (&x509_store_exdata_once, init_x509_store_exdata_index);
  return x509_store_exdata_idx;
}


static STACK_OF (X509)
    * cert_lookup_wrapper (X509_STORE_CTX *store_ctx, const X509_NAME *name)
{
  STACK_OF (X509) *result = NULL;


  X509_STORE *store = X509_STORE_CTX_get0_store (store_ctx);
  if (!store)
    return NULL;


  int idx = get_x509_store_exdata_index ();
  if (idx < 0)
    return NULL;

  T ctx = (T)X509_STORE_get_ex_data (store, idx);
  if (!ctx)
    return NULL;

  SocketTLSCertLookupCallback user_cb
      = (SocketTLSCertLookupCallback)ctx->cert_lookup_callback;
  if (!user_cb)
    return NULL;


  X509 *cert = user_cb (store_ctx, name, ctx->cert_lookup_user_data);
  if (!cert)
    return NULL;


  result = sk_X509_new_null ();
  if (!result)
    {
      X509_free (cert);
      return NULL;
    }

  if (!sk_X509_push (result, cert))
    {
      X509_free (cert);
      sk_X509_free (result);
      return NULL;
    }

  return result;
}

#endif

void
SocketTLSContext_set_cert_lookup_callback (T ctx,
                                           SocketTLSCertLookupCallback callback,
                                           void *user_data)
{
  assert (ctx);
  assert (ctx->ssl_ctx);

  ctx->cert_lookup_callback = (void *)callback;
  ctx->cert_lookup_user_data = user_data;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L


  X509_STORE *store = SSL_CTX_get_cert_store (ctx->ssl_ctx);
  if (!store)
    {
      RAISE_CTX_ERROR_MSG (
          SocketTLS_Failed,
          "Failed to get certificate store for lookup callback");
    }


  int exdata_idx = get_x509_store_exdata_index ();
  if (exdata_idx < 0)
    {
      RAISE_CTX_ERROR_MSG (SocketTLS_Failed,
                           "Failed to allocate X509_STORE ex_data index");
    }

  if (callback)
    {
      if (X509_STORE_set_ex_data (store, exdata_idx, ctx) != 1)
        {
          RAISE_CTX_ERROR_MSG (
              SocketTLS_Failed,
              "Failed to set ex_data on X509_STORE for callback context");
        }


      X509_STORE_set_lookup_certs (store, cert_lookup_wrapper);
    }
  else
    {
      X509_STORE_set_lookup_certs (store, NULL);
      X509_STORE_set_ex_data (store, exdata_idx, NULL);
    }
#else


  if (callback)
    {
      SOCKET_LOG_INFO_MSG (
          "Certificate lookup callback registered. On OpenSSL < 3.0, "
          "callback must be invoked from custom verify callbacks.");
    }
#endif
}

#undef T

#endif
