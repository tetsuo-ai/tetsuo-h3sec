/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#if SOCKET_HAS_TLS

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "tls/SocketTLS-private.h"
#include "tls/SocketTLSConfig.h"


#include "core/Except.h"
SOCKET_DECLARE_MODULE_EXCEPTION (SocketTLS);


#define TLS_CHECK_WRITE_ERROR(result)       \
  do                                        \
    {                                       \
      if ((result) < -1)                    \
        RAISE (Socket_Closed);              \
      else if ((result) < 0)                \
        RAISE_TLS_ERROR (SocketTLS_Failed); \
    }                                       \
  while (0)


#ifdef __linux__
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 13, 0)
#define SOCKET_HAS_KERNEL_TLS 1
#else
#define SOCKET_HAS_KERNEL_TLS 0
#endif
#else
#define SOCKET_HAS_KERNEL_TLS 0
#endif


#if OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined(OPENSSL_NO_KTLS)
#define SOCKET_HAS_OPENSSL_KTLS 1
#include <openssl/bio.h>
#else
#define SOCKET_HAS_OPENSSL_KTLS 0
#endif


static int
ktls_check_kernel_support (void)
{
#if !SOCKET_HAS_KERNEL_TLS
  return 0;
#else

  struct stat st;


  if (stat ("/sys/module/tls", &st) == 0)
    return 1;


  if (stat ("/proc/net/tls_stat", &st) == 0)
    return 1;


  return 0;
#endif
}


static int
ktls_check_openssl_support (void)
{
#if !SOCKET_HAS_OPENSSL_KTLS
  return 0;
#else

  return 1;
#endif
}


static void
ktls_update_offload_status (Socket_T socket)
{
  assert (socket);


  socket->tls_ktls_tx_active = 0;
  socket->tls_ktls_rx_active = 0;

  if (!socket->tls_ktls_enabled || !socket->tls_ssl)
    return;

#if SOCKET_HAS_OPENSSL_KTLS
  SSL *ssl = (SSL *)socket->tls_ssl;
  BIO *wbio = SSL_get_wbio (ssl);
  BIO *rbio = SSL_get_rbio (ssl);

  if (wbio && BIO_get_ktls_send (wbio))
    {
      socket->tls_ktls_tx_active = 1;
      SOCKET_LOG_DEBUG_MSG ("kTLS TX offload activated for fd=%d",
                            Socket_fd (socket));
    }

  if (rbio && BIO_get_ktls_recv (rbio))
    {
      socket->tls_ktls_rx_active = 1;
      SOCKET_LOG_DEBUG_MSG ("kTLS RX offload activated for fd=%d",
                            Socket_fd (socket));
    }
#endif
}


int
SocketTLS_ktls_available (void)
{
  return ktls_check_kernel_support () && ktls_check_openssl_support ();
}


void
SocketTLS_enable_ktls (Socket_T socket)
{
  assert (socket);


  if (!socket->tls_enabled)
    {
      RAISE_TLS_ERROR_MSG (SocketTLS_Failed,
                           "Cannot enable kTLS: TLS not enabled on socket");
    }


  if (socket->tls_handshake_done)
    {
      SOCKET_LOG_WARN_MSG (
          "kTLS enable called after handshake - no effect for fd=%d",
          Socket_fd (socket));
      return;
    }


  socket->tls_ktls_enabled = 1;

#if SOCKET_HAS_OPENSSL_KTLS
  SSL *ssl = (SSL *)socket->tls_ssl;
  if (ssl)
    {
      SSL_set_options (ssl, SSL_OP_ENABLE_KTLS);
      SOCKET_LOG_DEBUG_MSG ("kTLS enabled via SSL_OP_ENABLE_KTLS for fd=%d",
                            Socket_fd (socket));
    }
#else

  SOCKET_LOG_DEBUG_MSG ("kTLS requested but not available at compile time");
#endif
}


int
SocketTLS_is_ktls_tx_active (Socket_T socket)
{
  if (!socket)
    return -1;

  if (!socket->tls_enabled || !socket->tls_handshake_done)
    return -1;

  return socket->tls_ktls_tx_active ? 1 : 0;
}


int
SocketTLS_is_ktls_rx_active (Socket_T socket)
{
  if (!socket)
    return -1;

  if (!socket->tls_enabled || !socket->tls_handshake_done)
    return -1;

  return socket->tls_ktls_rx_active ? 1 : 0;
}


static int
tls_ssl_write_chunk (SSL *ssl,
                     const unsigned char *buf,
                     size_t len,
                     size_t *bytes_sent)
{
  *bytes_sent = 0;
  while (*bytes_sent < len)
    {
      ssize_t remaining = (ssize_t)(len - *bytes_sent);
      int to_send = (remaining > INT_MAX) ? INT_MAX : (int)remaining;

      int ret_raw = SSL_write (ssl, buf + *bytes_sent, to_send);
      ssize_t ret = tls_handle_ssl_write_result (
          ssl, ret_raw, "SSL_write in sendfile fallback");
      TLS_CHECK_WRITE_ERROR (ret);
      *bytes_sent += (size_t)ret;
      if (ret == 0)
        return 1;
    }
  return 0;
}

static ssize_t
tls_sendfile_fallback (SSL *ssl, int file_fd, off_t offset, size_t size)
{
  unsigned char buf[SOCKET_TLS_KTLS_SENDFILE_BUFSIZE];
  ssize_t total_sent = 0;

  if (offset != 0)
    {
      if (lseek (file_fd, offset, SEEK_SET) == (off_t)-1)
        return -1;
    }

  while ((size_t)total_sent < size)
    {
      size_t to_read = size - (size_t)total_sent;
      if (to_read > sizeof (buf))
        to_read = sizeof (buf);

      ssize_t nread = read (file_fd, buf, to_read);
      if (nread < 0)
        {
          if (errno == EINTR)
            continue;
          return total_sent > 0 ? total_sent : -1;
        }
      if (nread == 0)
        break;

      size_t sent_chunk = 0;
      if (tls_ssl_write_chunk (ssl, buf, (size_t)nread, &sent_chunk) != 0)
        return total_sent + (ssize_t)sent_chunk;

      total_sent += nread;
    }

  return total_sent;
}


ssize_t
SocketTLS_sendfile (Socket_T socket, int file_fd, off_t offset, size_t size)
{
  assert (socket);


  SSL *ssl = VALIDATE_TLS_IO_READY (socket, SocketTLS_Failed);

  if (file_fd < 0)
    {
      errno = EBADF;
      return -1;
    }

  if (size == 0)
    return 0;

#if SOCKET_HAS_OPENSSL_KTLS

  if (socket->tls_ktls_tx_active)
    {
      ossl_ssize_t sent_raw = SSL_sendfile (ssl, file_fd, offset, size, 0);
      ssize_t sent
          = tls_handle_ssl_write_result (ssl, sent_raw, "SSL_sendfile");
      TLS_CHECK_WRITE_ERROR (sent);
      return sent;
    }
#endif


  return tls_sendfile_fallback (ssl, file_fd, offset, size);
}


void
ktls_on_handshake_complete (Socket_T socket)
{
  if (socket && socket->tls_ktls_enabled)
    {
      ktls_update_offload_status (socket);
    }
}

#endif
