/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETTLS_PRIVATE_INCLUDED
#define SOCKETTLS_PRIVATE_INCLUDED

#if SOCKET_HAS_TLS

#include <ctype.h>
#include <pthread.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "core/Arena.h"
#include "core/Except.h"
#include "core/SocketCrypto.h"
#include "core/SocketUtil.h"
#include "core/HashTable.h"
#include "socket/Socket-private.h"
#include "tls/SocketSSL-internal.h"
#include "tls/SocketTLS.h"
#include "tls/SocketTLSConfig.h"
#include "tls/SocketTLSContext.h"
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/stack.h>
#include <openssl/x509.h>


#define RAISE_TLS_ERROR(exception) \
  SOCKET_RAISE_MODULE_ERROR (SocketTLS, exception)


#define RAISE_TLS_ERROR_MSG(exception, fmt, ...) \
  SOCKET_RAISE_MSG (SocketTLS, exception, fmt, ##__VA_ARGS__)


#define REQUIRE_TLS_ENABLED(socket, exception)                        \
  do                                                                  \
    {                                                                 \
      if (!(socket)->tls_enabled)                                     \
        RAISE_TLS_ERROR_MSG (exception, "TLS not enabled on socket"); \
    }                                                                 \
  while (0)


#define TLS_ERROR_MSG(msg) SOCKET_ERROR_MSG ("%s", msg)


#define TLS_ERROR_FMT(fmt, ...) SOCKET_ERROR_MSG (fmt, __VA_ARGS__)


#define VALIDATE_TLS_IO_READY(socket, exception)      \
  ({                                                  \
    if (!(socket)->tls_enabled)                       \
      {                                               \
        TLS_ERROR_MSG ("TLS not enabled on socket");  \
        RAISE_TLS_ERROR (exception);                  \
      }                                               \
    if (!(socket)->tls_handshake_done)                \
      {                                               \
        TLS_ERROR_MSG ("TLS handshake not complete"); \
        RAISE_TLS_ERROR (exception);                  \
      }                                               \
    SSL *_ssl = tls_socket_get_ssl (socket);          \
    if (!_ssl)                                        \
      {                                               \
        TLS_ERROR_MSG ("SSL object not available");   \
        RAISE_TLS_ERROR (exception);                  \
      }                                               \
    _ssl;                                             \
  })


static inline SSL *
tls_socket_get_ssl (Socket_T socket)
{
  if (!socket || !socket->tls_enabled || !socket->tls_ssl)
    return NULL;
  return (SSL *)socket->tls_ssl;
}


static inline TLSHandshakeState
tls_handle_ssl_error (Socket_T socket, SSL *ssl, int ssl_result)
{
  int ssl_error = SSL_get_error (ssl, ssl_result);

  switch (ssl_error)
    {
    case SSL_ERROR_NONE:
      socket->tls_handshake_done = 1;
      return TLS_HANDSHAKE_COMPLETE;

    case SSL_ERROR_WANT_READ:
      socket->tls_handshake_done = 0;
      errno = EAGAIN;
      return TLS_HANDSHAKE_WANT_READ;

    case SSL_ERROR_WANT_WRITE:
      socket->tls_handshake_done = 0;
      errno = EAGAIN;
      return TLS_HANDSHAKE_WANT_WRITE;

    case SSL_ERROR_ZERO_RETURN:


      socket->tls_handshake_done = 0;
      return TLS_HANDSHAKE_ERROR;

    case SSL_ERROR_SYSCALL:


      socket->tls_handshake_done = 0;
      if (errno == 0)
        errno = ECONNRESET;
      return TLS_HANDSHAKE_ERROR;

    case SSL_ERROR_SSL:


      socket->tls_handshake_done = 0;
      errno = EPROTO;
      return TLS_HANDSHAKE_ERROR;

    default:


      socket->tls_handshake_done = 0;
      errno = EIO;
      return TLS_HANDSHAKE_ERROR;
    }
}


static inline void tls_format_openssl_error (const char *context);


static inline ssize_t
tls_handle_ssl_write_result (SSL *ssl,
                             ssize_t ssl_result,
                             const char *operation)
{
  if (ssl_result > 0)
    return ssl_result;

  int ssl_error = SSL_get_error (ssl, (int)ssl_result);

  switch (ssl_error)
    {
    case SSL_ERROR_WANT_READ:
    case SSL_ERROR_WANT_WRITE:
      errno = EAGAIN;
      return 0;

    case SSL_ERROR_ZERO_RETURN:
      errno = 0;
      tls_format_openssl_error (
          operation ? operation : "TLS write: peer closed (zero return)");
      return -2;

    case SSL_ERROR_SYSCALL:
      if (errno == 0)
        errno = ECONNRESET;
      tls_format_openssl_error (operation ? operation
                                          : "TLS write syscall error");
      return -1;

    case SSL_ERROR_SSL:
      errno = EPROTO;
      tls_format_openssl_error (operation ? operation
                                          : "TLS write protocol error");
      return -1;

    default:
      errno = EIO;
      tls_format_openssl_error (operation ? operation
                                          : "TLS write unknown error");
      return -1;
    }
}


static inline void
tls_format_openssl_error (const char *context)
{
  ssl_format_openssl_error_to_buf (
      context, socket_error_buf, SOCKET_ERROR_BUFSIZE);
}


static inline int
tls_validate_file_path (const char *path)
{
  return ssl_validate_file_path (path, SOCKET_TLS_MAX_PATH_LEN);
}


extern int tls_get_alpn_ex_idx (void);


extern void tls_cleanup_alpn_temp (SSL *ssl);


static inline void
tls_secure_free_pkey (EVP_PKEY *pkey)
{
  if (!pkey)
    return;


  unsigned char *der = NULL;
  int der_len = i2d_PrivateKey (pkey, &der);
  if (der_len > 0)
    {
      SocketCrypto_secure_clear (der, (size_t)der_len);
      OPENSSL_free (der);
    }

  EVP_PKEY_free (pkey);
}


static inline int
tls_validate_hostname (const char *hostname)
{
  if (!hostname)
    return 0;

  size_t len = strlen (hostname);
  if (len == 0 || len > SOCKET_TLS_MAX_SNI_LEN)
    return 0;

  const char *p = hostname;
  int label_len = 0;
  int prev_hyphen = 0;

  while (*p)
    {
      if (*p == '.')
        {
          if (label_len == 0 || label_len > 63 || prev_hyphen)
            return 0;
          label_len = 0;
          prev_hyphen = 0;
        }
      else
        {
          if (!(isalnum ((unsigned char)*p) || *p == '-'))
            return 0;

          if (*p == '-' && label_len == 0)
            return 0;
          prev_hyphen = (*p == '-');
          label_len++;
          if (label_len > 63)
            return 0;
        }
      p++;
    }


  return (label_len > 0 && label_len <= 63 && !prev_hyphen);
}

#define T SocketTLSContext_T


typedef struct
{
  unsigned char hash[SOCKET_TLS_PIN_HASH_LEN];


} TLSCertPin;


typedef struct
{
  TLSCertPin *pins;
  size_t count;
  size_t capacity;
  int enforce;

  pthread_mutex_t lock;

} TLSContextPinning;


typedef struct
{
  char **hostnames;

  char **cert_files;
  char **key_files;
  STACK_OF (X509) * *chains;


  EVP_PKEY **pkeys;
  size_t count;
  size_t capacity;
} TLSContextSNICerts;


typedef struct
{
  const char **protocols;

  size_t count;
  const char *selected;

  SocketTLSAlpnCallback callback;
  void *callback_user_data;
} TLSContextALPN;


struct TLSSessionShard
{
  HashTable_T session_table;

  pthread_mutex_t mutex;
  size_t max_sessions;
  size_t current_count;
  size_t hits;
  size_t misses;
  size_t stores;
};
typedef struct TLSSessionShard TLSSessionShard_T;


struct TLSSessionCacheSharded
{
  TLSSessionShard_T *shards;
  size_t num_shards;
  size_t shard_mask;
};
typedef struct TLSSessionCacheSharded TLSSessionCacheSharded_T;


struct T
{
  SSL_CTX *ssl_ctx;
  Arena_T arena;
  int is_server;
  int session_cache_enabled;

  TLSSessionCacheSharded_T sharded_session_cache;

  int sharded_enabled;

  size_t session_cache_size;

  size_t cache_hits;
  size_t cache_misses;
  size_t cache_stores;
  pthread_mutex_t stats_mutex;


  unsigned char ticket_key[SOCKET_TLS_TICKET_KEY_LEN];


  int tickets_enabled;


  SocketTLSOcspGenCallback ocsp_gen_cb;

  void *ocsp_gen_arg;
  const unsigned char *ocsp_response;

  size_t ocsp_len;


  TLSContextSNICerts sni_certs;


  TLSContextALPN alpn;


  SocketTLSVerifyCallback verify_callback;

  void *verify_user_data;
  TLSVerifyMode verify_mode;


  TLSContextPinning pinning;


  int ct_enabled;
  CTValidationMode ct_mode;


  char *crl_refresh_path;

  long crl_refresh_interval;
  int64_t crl_next_refresh_ms;

  void *crl_callback;
  void *crl_user_data;

  pthread_mutex_t crl_mutex;


  int ocsp_stapling_enabled;
  int ocsp_must_staple_mode;


  void *cert_lookup_callback;
  void *cert_lookup_user_data;


  void *early_data_replay_callback;

  void *early_data_replay_user_data;
  int early_data_replay_required;
};


#define CRL_LOCK(ctx)                                              \
  do                                                               \
    {                                                              \
      int err = pthread_mutex_lock (&(ctx)->crl_mutex);            \
      if (err != 0)                                                \
        {                                                          \
          SOCKET_LOG_ERROR_MSG ("CRL mutex lock failed: %d", err); \
          RAISE_CTX_ERROR_MSG (                                    \
              SocketTLS_Failed, "CRL mutex lock failed: %d", err); \
        }                                                          \
    }                                                              \
  while (0)


#define CRL_UNLOCK(ctx)                                              \
  do                                                                 \
    {                                                                \
      int err = pthread_mutex_unlock (&(ctx)->crl_mutex);            \
      if (err != 0)                                                  \
        {                                                            \
          SOCKET_LOG_ERROR_MSG ("CRL mutex unlock failed: %d", err); \
          RAISE_CTX_ERROR_MSG (                                      \
              SocketTLS_Failed, "CRL mutex unlock failed: %d", err); \
        }                                                            \
    }                                                                \
  while (0)


#define RAISE_CTX_ERROR(exception) \
  SOCKET_RAISE_MODULE_ERROR (SocketTLSContext, exception)


#define RAISE_CTX_ERROR_MSG(exception, fmt, ...) \
  SOCKET_RAISE_MSG (SocketTLSContext, exception, fmt, ##__VA_ARGS__)


#define RAISE_CTX_ERROR_FMT(exception, fmt, ...) \
  SOCKET_RAISE_MSG (SocketTLSContext, exception, fmt, __VA_ARGS__)


#define TLS_UNUSED(x) SOCKET_SSL_UNUSED (x)


extern void ctx_raise_openssl_error (const char *context);


static inline char *
ctx_arena_strdup (SocketTLSContext_T ctx,
                  const char *str,
                  const char *error_msg)
{
  size_t len = strlen (str) + 1;
  char *copy = Arena_alloc (ctx->arena, len, __FILE__, __LINE__);
  if (!copy)
    {
      ctx_raise_openssl_error (error_msg);
    }
  memcpy (copy, str, len);
  return copy;
}


static inline void *
ctx_arena_alloc (SocketTLSContext_T ctx, size_t size, const char *error_msg)
{
  void *ptr = Arena_alloc (ctx->arena, size, __FILE__, __LINE__);
  if (!ptr)
    {
      ctx_raise_openssl_error (error_msg);
    }
  return ptr;
}


extern int tls_context_exdata_idx;


extern SocketTLSContext_T tls_context_get_from_ssl (const SSL *ssl);


extern SocketTLSContext_T tls_context_get_from_ssl_ctx (SSL_CTX *ssl_ctx);


extern SocketTLSContext_T
ctx_alloc_and_init (const SSL_METHOD *method, int is_server);


static inline void
tls_pinning_init (TLSContextPinning *pinning)
{
  pinning->pins = NULL;
  pinning->count = 0;
  pinning->capacity = 0;
  pinning->enforce = 1;
  pthread_mutex_init (&pinning->lock, NULL);
}


extern int
tls_pinning_extract_spki_hash (const X509 *cert, unsigned char *out_hash);


extern int
tls_pinning_check_chain (SocketTLSContext_T ctx, const STACK_OF (X509) * chain);


extern int tls_pinning_find (const TLSCertPin *pins,
                             size_t count,
                             const unsigned char *hash);


extern void ktls_on_handshake_complete (Socket_T socket);

#undef T

#endif

#endif
