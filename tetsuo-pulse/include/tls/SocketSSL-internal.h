/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSSL_INTERNAL_INCLUDED
#define SOCKETSSL_INTERNAL_INCLUDED

#if SOCKET_HAS_TLS

#include <ctype.h>
#include <string.h>
#include <sys/stat.h>

#include "core/SocketCrypto.h"
#include "core/SocketUtil.h"
#include <openssl/err.h>
#include <openssl/ssl.h>


#define SOCKET_SSL_UNUSED(x) (void)(x)


#define SOCKET_OPENSSL_VERSION_3_0 0x30000000L


#ifndef SOCKET_SSL_MAX_PATH_LEN
#if defined(SOCKET_TLS_MAX_PATH_LEN)
#define SOCKET_SSL_MAX_PATH_LEN SOCKET_TLS_MAX_PATH_LEN
#elif defined(SOCKET_DTLS_MAX_PATH_LEN)
#define SOCKET_SSL_MAX_PATH_LEN SOCKET_DTLS_MAX_PATH_LEN
#else
#define SOCKET_SSL_MAX_PATH_LEN 4096
#endif
#endif


static inline int
ssl_contains_path_traversal (const char *path, size_t len)
{
  if (strstr (path, "..") != NULL)
    return 1;

  (void)len;
  return 0;
}


static inline int
ssl_contains_control_chars (const char *path, size_t len)
{
  for (size_t i = 0; i < len; i++)
    {
      unsigned char c = (unsigned char)path[i];

      if (c < 0x20 || c == 0x7F)
        return 1;
    }
  return 0;
}


static inline int
ssl_validate_file_path (const char *path, size_t max_len)
{
  if (!path || !*path)
    return 0;

  size_t len = strlen (path);


  if (len == 0 || len > max_len)
    return 0;


  if (ssl_contains_control_chars (path, len))
    return 0;


  if (ssl_contains_path_traversal (path, len))
    return 0;


  struct stat sb;
  if (lstat (path, &sb) == 0)
    {
      if (S_ISLNK (sb.st_mode))
        return 0;
    }


  return 1;
}


static inline void
ssl_secure_clear_buf (void *buf, size_t size)
{
  if (buf)
    SocketCrypto_secure_clear (buf, size);
}


static inline void
ssl_secure_clear_hostname (const char *hostname)
{
  if (hostname)
    {
      size_t len = strlen (hostname) + 1;
      SocketCrypto_secure_clear ((void *)hostname, len);
    }
}


#ifndef SOCKET_SSL_OPENSSL_ERRSTR_BUFSIZE
#define SOCKET_SSL_OPENSSL_ERRSTR_BUFSIZE 256
#endif


static inline void
ssl_format_openssl_error_to_buf (const char *context,
                                 char *buf,
                                 size_t buf_size)
{
  unsigned long err;
  char err_str[SOCKET_SSL_OPENSSL_ERRSTR_BUFSIZE];


  if (!buf || buf_size == 0)
    {
      ERR_clear_error ();
      return;
    }


  err = ERR_get_error ();

  if (err != 0)
    {
      ERR_error_string_n (err, err_str, sizeof (err_str));


      if (context && *context)
        {
          snprintf (buf, buf_size, "%s: %s", context, err_str);
        }
      else
        {
          snprintf (buf, buf_size, "%s", err_str);
        }
    }
  else
    {
      if (context && *context)
        {
          snprintf (buf,
                    buf_size,
                    "%s: Unknown error (no OpenSSL error code)",
                    context);
        }
      else
        {
          snprintf (buf, buf_size, "Unknown error (no OpenSSL error code)");
        }
    }


  ERR_clear_error ();
}


static inline int
ssl_apply_sni_hostname (SSL *ssl, const char *hostname)
{
  int mode = SSL_get_verify_mode (ssl);
  SSL_verify_cb cb = SSL_get_verify_callback (ssl);
  SSL_set_verify (ssl, mode | SSL_VERIFY_PEER, cb);


  if (SSL_set_tlsext_host_name (ssl, hostname) != 1)
    return -1;


  if (SSL_set1_host (ssl, hostname) != 1)
    return -2;

  return 0;
}


static inline int
ssl_handle_handshake_result (SSL *ssl, int ssl_result, int *handshake_done_flag)
{
  if (ssl_result == 1)
    {
      if (handshake_done_flag)
        *handshake_done_flag = 1;
      return 0;
    }


  int ssl_error = SSL_get_error (ssl, ssl_result);

  switch (ssl_error)
    {
    case SSL_ERROR_WANT_READ:
      return 1;

    case SSL_ERROR_WANT_WRITE:
      return 2;

    default:

      return -1;
    }
}


static inline SSL *
ssl_get_from_opaque (void *ssl_ptr, int enabled_flag)
{
  if (!enabled_flag || !ssl_ptr)
    return NULL;
  return (SSL *)ssl_ptr;
}

#endif

#endif
