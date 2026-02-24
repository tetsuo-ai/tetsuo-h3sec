/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDTLS_PRIVATE_INCLUDED
#define SOCKETDTLS_PRIVATE_INCLUDED

#if SOCKET_HAS_TLS

#include <pthread.h>
#include <stdatomic.h>
#include <string.h>

#include "core/Arena.h"
#include "core/Except.h"
#include "core/SocketUtil.h"
#include "socket/SocketDgram-private.h"
#include "tls/SocketDTLS.h"
#include "tls/SocketDTLSConfig.h"
#include "tls/SocketDTLSContext.h"
#include "tls/SocketSSL-internal.h"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>


#define RAISE_DTLS_ERROR(exception) \
  SOCKET_RAISE_MODULE_ERROR (SocketDTLS, exception)


#define RAISE_DTLS_ERROR_MSG(exception, msg) \
  do                                         \
    {                                        \
      SOCKET_ERROR_MSG (msg);                \
      RAISE_DTLS_ERROR (exception);          \
    }                                        \
  while (0)


#define REQUIRE_DTLS_ENABLED(socket, exception)                         \
  do                                                                    \
    {                                                                   \
      if (!(socket)->dtls_enabled)                                      \
        RAISE_DTLS_ERROR_MSG (exception, "DTLS not enabled on socket"); \
    }                                                                   \
  while (0)


#define DTLS_ERROR_MSG(msg) SOCKET_ERROR_MSG (msg)


#define DTLS_ERROR_FMT(fmt, ...) SOCKET_ERROR_FMT (fmt, ##__VA_ARGS__)


#define VALIDATE_DTLS_IO_READY(socket, exception)       \
  ({                                                    \
    if (!(socket)->dtls_enabled)                        \
      {                                                 \
        DTLS_ERROR_MSG ("DTLS not enabled on socket");  \
        RAISE_DTLS_ERROR (exception);                   \
      }                                                 \
    if (!(socket)->dtls_handshake_done)                 \
      {                                                 \
        DTLS_ERROR_MSG ("DTLS handshake not complete"); \
        RAISE_DTLS_ERROR (exception);                   \
      }                                                 \
    SSL *ssl_conn = dtls_socket_get_ssl (socket);       \
    if (!ssl_conn)                                      \
      {                                                 \
        DTLS_ERROR_MSG ("SSL object not available");    \
        RAISE_DTLS_ERROR (exception);                   \
      }                                                 \
    ssl_conn;                                           \
  })


static inline SSL *
dtls_socket_get_ssl (SocketDgram_T socket)
{
  if (!socket || !socket->dtls_enabled || !socket->dtls_ssl)
    return NULL;
  return (SSL *)socket->dtls_ssl;
}


static inline DTLSHandshakeState
dtls_handle_ssl_error (SocketDgram_T socket, SSL *ssl, int ssl_result)
{
  int ssl_error = SSL_get_error (ssl, ssl_result);

  switch (ssl_error)
    {
    case SSL_ERROR_NONE:
      socket->dtls_handshake_done = 1;
      return DTLS_HANDSHAKE_COMPLETE;

    case SSL_ERROR_WANT_READ:
      socket->dtls_handshake_done = 0;
      errno = EAGAIN;
      return DTLS_HANDSHAKE_WANT_READ;

    case SSL_ERROR_WANT_WRITE:
      socket->dtls_handshake_done = 0;
      errno = EAGAIN;
      return DTLS_HANDSHAKE_WANT_WRITE;

    default:
      socket->dtls_handshake_done = 0;
      return DTLS_HANDSHAKE_ERROR;
    }
}


static inline void
dtls_format_openssl_error (const char *context)
{
  ssl_format_openssl_error_to_buf (
      context, socket_error_buf, SOCKET_ERROR_BUFSIZE);
}


static inline int
dtls_validate_file_path (const char *path)
{
  return ssl_validate_file_path (path, SOCKET_DTLS_MAX_PATH_LEN);
}

#define T SocketDTLSContext_T


typedef struct
{
  unsigned char secret[SOCKET_DTLS_COOKIE_SECRET_LEN];
  unsigned char prev_secret[SOCKET_DTLS_COOKIE_SECRET_LEN];

  int cookie_enabled;
  pthread_mutex_t secret_mutex;
} DTLSContextCookie;


typedef struct
{
  const char **protocols;
  size_t *lens;
  size_t count;
  const char *selected;
} DTLSContextALPN;


struct T
{
  SSL_CTX *ssl_ctx;
  Arena_T arena;
  atomic_int refcount;
  int is_server;
  size_t mtu;
  int session_cache_enabled;
  size_t session_cache_size;
  size_t cache_hits;
  size_t cache_misses;
  size_t cache_stores;
  pthread_mutex_t stats_mutex;


  DTLSContextCookie cookie;


  DTLSContextALPN alpn;


  int initial_timeout_ms;
  int max_timeout_ms;
};


#define RAISE_DTLS_CTX_ERROR(exception) \
  SOCKET_RAISE_MODULE_ERROR (SocketDTLSContext, exception)

#define RAISE_DTLS_CTX_ERROR_MSG(exception, msg) \
  SOCKET_RAISE_MSG (SocketDTLSContext, exception, msg)

#define RAISE_DTLS_CTX_ERROR_FMT(exception, fmt, ...) \
  SOCKET_RAISE_FMT (SocketDTLSContext, exception, fmt, ##__VA_ARGS__)


#define DTLS_UNUSED(x) SOCKET_SSL_UNUSED (x)


#define REQUIRE_DTLS_SSL(socket, exception)                           \
  ({                                                                  \
    if (!(socket)->dtls_enabled)                                      \
      RAISE_DTLS_ERROR_MSG (exception, "DTLS not enabled on socket"); \
    SSL *ssl_conn = dtls_socket_get_ssl (socket);                     \
    if (!ssl_conn)                                                    \
      RAISE_DTLS_ERROR_MSG (exception, "SSL object not available");   \
    ssl_conn;                                                         \
  })


extern int dtls_cookie_generate_cb (SSL *ssl,
                                    unsigned char *cookie,
                                    unsigned int *cookie_len);


extern int dtls_cookie_verify_cb (SSL *ssl,
                                  const unsigned char *cookie,
                                  unsigned int cookie_len);


extern int dtls_generate_cookie_hmac (const unsigned char *secret,
                                      const struct sockaddr *peer_addr,
                                      socklen_t peer_len,
                                      unsigned char *out_cookie);


extern SocketDTLSContext_T dtls_context_get_from_ssl (const SSL *ssl);

#undef T

#endif

#endif
