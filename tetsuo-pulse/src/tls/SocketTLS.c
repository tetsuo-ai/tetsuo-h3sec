/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#if SOCKET_HAS_TLS

#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <openssl/bn.h>
#include <openssl/ocsp.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "core/SocketCrypto.h"
#include "core/SocketMetrics.h"
#include "core/SocketUtil.h"
#include "poll/SocketPoll.h"
#include "tls/SocketSSL-internal.h"
#include "tls/SocketTLS-private.h"
#include "tls/SocketTLSContext.h"


#define TLS_HANDSHAKE_POLL_CAPACITY 16

#define T SocketTLS_T

const Except_T SocketTLS_Failed = { &SocketTLS_Failed, "TLS operation failed" };
const Except_T SocketTLS_HandshakeFailed
    = { &SocketTLS_HandshakeFailed, "TLS handshake failed" };
const Except_T SocketTLS_VerifyFailed
    = { &SocketTLS_VerifyFailed, "TLS certificate verification failed" };
const Except_T SocketTLS_ProtocolError
    = { &SocketTLS_ProtocolError, "TLS protocol error" };
const Except_T SocketTLS_ShutdownFailed
    = { &SocketTLS_ShutdownFailed, "TLS shutdown failed" };

SOCKET_DECLARE_MODULE_EXCEPTION (SocketTLS);


static void *
tls_alloc_buf (Socket_T socket, const char *purpose)
{
  Arena_T arena = SocketBase_arena (socket->base);
  void *buf = Arena_alloc (arena, SOCKET_TLS_BUFFER_SIZE, __FILE__, __LINE__);
  if (!buf)
    RAISE_TLS_ERROR_MSG (
        SocketTLS_Failed, "Failed to allocate TLS %s buffer", purpose);
  return buf;
}


static void
allocate_tls_buffers (Socket_T socket)
{
  assert (socket);
  assert (SocketBase_arena (socket->base));

  if (!socket->tls_read_buf)
    {
      socket->tls_read_buf = tls_alloc_buf (socket, "read");
      socket->tls_read_buf_len = 0;
    }

  if (!socket->tls_write_buf)
    {
      socket->tls_write_buf = tls_alloc_buf (socket, "write");
      socket->tls_write_buf_len = 0;
    }
}


static void
free_tls_resources (Socket_T socket)
{
  assert (socket);

  if (socket->tls_ssl)
    {
      SSL *ssl = (SSL *)socket->tls_ssl;
      SSL_set_app_data (ssl, NULL);
      tls_cleanup_alpn_temp (ssl);
      SSL_free (ssl);
      socket->tls_ssl = NULL;
      socket->tls_ctx = NULL;
    }


  ssl_secure_clear_buf (socket->tls_read_buf, SOCKET_TLS_BUFFER_SIZE);
  ssl_secure_clear_buf (socket->tls_write_buf, SOCKET_TLS_BUFFER_SIZE);


  ssl_secure_clear_hostname (socket->tls_sni_hostname);
  socket->tls_sni_hostname = NULL;

  socket->tls_enabled = 0;
  socket->tls_handshake_done = 0;
  socket->tls_shutdown_done = 0;
  socket->tls_read_buf = NULL;
  socket->tls_write_buf = NULL;
  socket->tls_read_buf_len = 0;
  socket->tls_write_buf_len = 0;
}


static void
validate_tls_enable_preconditions (Socket_T socket)
{
  if (socket->tls_enabled)
    RAISE_TLS_ERROR_MSG (SocketTLS_Failed, "TLS already enabled on socket");

  int fd = SocketBase_fd (socket->base);
  if (fd < 0)
    RAISE_TLS_ERROR_MSG (SocketTLS_Failed, "Socket not connected (invalid fd)");
}


static void
require_client_hostname_verification (Socket_T socket, SocketTLSContext_T ctx)
{
  const char *hostname;

  if (!socket || !ctx)
    return;

  if (ctx->is_server || ctx->verify_mode == TLS_VERIFY_NONE)
    return;

  hostname = (const char *)socket->tls_sni_hostname;
  if (hostname && hostname[0] != '\0')
    return;

  RAISE_TLS_ERROR_MSG (SocketTLS_HandshakeFailed,
                       "Client hostname verification is not configured; call "
                       "SocketTLS_set_hostname() before SocketTLS_handshake()");
}


static SSL *
create_ssl_object (SocketTLSContext_T ctx)
{
  SSL *ssl = SSL_new ((SSL_CTX *)SocketTLSContext_get_ssl_ctx (ctx));
  if (!ssl)
    RAISE_TLS_ERROR_MSG (SocketTLS_Failed, "Failed to create SSL object");

  if (SocketTLSContext_is_server (ctx))
    SSL_set_accept_state (ssl);
  else
    SSL_set_connect_state (ssl);


  long mode = SSL_get_mode (ssl);
  SSL_set_mode (ssl,
                mode | SSL_MODE_ENABLE_PARTIAL_WRITE
                    | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
#ifdef SSL_MODE_AUTO_RETRY
                    SSL_MODE_AUTO_RETRY
#endif
  );

  return ssl;
}


static void
associate_ssl_with_fd (SSL *ssl, int fd)
{
  if (SSL_set_fd (ssl, fd) != 1)
    {
      tls_cleanup_alpn_temp (ssl);
      SSL_free (ssl);
      RAISE_TLS_ERROR_MSG (SocketTLS_Failed, "Failed to associate SSL with fd");
    }
}


static void
finalize_tls_state (Socket_T socket, SSL *ssl, SocketTLSContext_T ctx)
{
  socket->tls_ssl = (void *)ssl;
  socket->tls_ctx = (void *)ctx;
  SSL_set_app_data (ssl, socket);
  allocate_tls_buffers (socket);

  socket->tls_enabled = 1;
  socket->tls_handshake_done = 0;
  socket->tls_shutdown_done = 0;
}

void
SocketTLS_enable (Socket_T socket, SocketTLSContext_T ctx)
{
  if (!socket)
    RAISE_TLS_ERROR_MSG (SocketTLS_Failed, "Socket cannot be NULL");
  if (!ctx)
    RAISE_TLS_ERROR_MSG (SocketTLS_Failed, "TLS context cannot be NULL");
  if (!SocketTLSContext_get_ssl_ctx (ctx))
    RAISE_TLS_ERROR_MSG (SocketTLS_Failed, "TLS context has no SSL_CTX");

  validate_tls_enable_preconditions (socket);

  SSL *ssl = create_ssl_object (ctx);
  associate_ssl_with_fd (ssl, SocketBase_fd (socket->base));
  finalize_tls_state (socket, ssl, ctx);
}


static void
validate_hostname_nonempty (const char *hostname, size_t len)
{
  TLS_UNUSED (hostname);
  if (len == 0)
    RAISE_TLS_ERROR_MSG (SocketTLS_Failed, "Hostname cannot be empty");
}


static void
copy_hostname_to_socket (Socket_T socket, const char *hostname, size_t len)
{
  socket->tls_sni_hostname = Arena_alloc (
      SocketBase_arena (socket->base), len + 1, __FILE__, __LINE__);
  if (!socket->tls_sni_hostname)
    RAISE_TLS_ERROR_MSG (SocketTLS_Failed,
                         "Failed to allocate hostname buffer");

  memcpy ((char *)socket->tls_sni_hostname, hostname, len + 1);
}


static void
apply_sni_to_ssl (SSL *ssl, const char *hostname)
{
  int ret = ssl_apply_sni_hostname (ssl, hostname);
  if (ret == -1)
    RAISE_TLS_ERROR_MSG (SocketTLS_Failed, "Failed to set SNI hostname");
  if (ret == -2)
    RAISE_TLS_ERROR_MSG (SocketTLS_Failed,
                         "Failed to enable hostname verification");
}

void
SocketTLS_set_hostname (Socket_T socket, const char *hostname)
{
  assert (socket);

  if (!hostname)
    RAISE_TLS_ERROR_MSG (SocketTLS_Failed, "Hostname cannot be NULL");

  REQUIRE_TLS_ENABLED (socket, SocketTLS_Failed);

  size_t hostname_len = strlen (hostname);
  validate_hostname_nonempty (hostname, hostname_len);


  if (hostname_len > SOCKET_TLS_MAX_SNI_LEN)
    {
      TLS_ERROR_FMT ("Hostname too long for SNI (%zu > %d max)",
                     hostname_len,
                     SOCKET_TLS_MAX_SNI_LEN);
      RAISE_TLS_ERROR (SocketTLS_Failed);
    }

  if (!tls_validate_hostname (hostname))
    RAISE_TLS_ERROR_MSG (SocketTLS_Failed, "Invalid hostname format");

  copy_hostname_to_socket (socket, hostname, hostname_len);

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    RAISE_TLS_ERROR_MSG (SocketTLS_Failed, "SSL object not available");

  apply_sni_to_ssl (ssl, hostname);
}

TLSHandshakeState
SocketTLS_handshake (Socket_T socket)
{
  if (!socket)
    RAISE_TLS_ERROR_MSG (SocketTLS_HandshakeFailed, "Socket cannot be NULL");

  REQUIRE_TLS_ENABLED (socket, SocketTLS_HandshakeFailed);

  if (socket->tls_handshake_done)
    return TLS_HANDSHAKE_COMPLETE;

  SSL *ssl = tls_socket_get_ssl (socket);
  SocketTLSContext_T ctx = (SocketTLSContext_T)socket->tls_ctx;
  if (!ssl)
    {
      SocketMetrics_counter_inc (SOCKET_CTR_TLS_HANDSHAKES_FAILED);
      RAISE_TLS_ERROR_MSG (SocketTLS_HandshakeFailed,
                           "SSL object not available");
    }

  require_client_hostname_verification (socket, ctx);

  int result = SSL_do_handshake (ssl);
  if (result == 1)
    {
      socket->tls_handshake_done = 1;
      socket->tls_last_handshake_state = TLS_HANDSHAKE_COMPLETE;
      SocketMetrics_counter_inc (SOCKET_CTR_TLS_HANDSHAKES_TOTAL);


      ktls_on_handshake_complete (socket);

      return TLS_HANDSHAKE_COMPLETE;
    }

  TLSHandshakeState state = tls_handle_ssl_error (socket, ssl, result);
  if (state == TLS_HANDSHAKE_ERROR)
    {
      SocketMetrics_counter_inc (SOCKET_CTR_TLS_HANDSHAKES_TOTAL);
      SocketMetrics_counter_inc (SOCKET_CTR_TLS_HANDSHAKES_FAILED);
      tls_format_openssl_error ("Handshake failed");
      RAISE_TLS_ERROR (SocketTLS_HandshakeFailed);
    }

  socket->tls_last_handshake_state = state;
  return state;
}


static unsigned
state_to_poll_events (TLSHandshakeState state)
{
  switch (state)
    {
    case TLS_HANDSHAKE_WANT_READ:
      return POLL_READ;
    case TLS_HANDSHAKE_WANT_WRITE:
      return POLL_WRITE;
    default:
      return POLL_READ | POLL_WRITE;
    }
}


static int
do_handshake_poll_safe (Socket_T socket,
                        unsigned events,
                        int timeout_ms,
                        const char **error_out)
{
  SocketPoll_T poll = NULL;
  int result = 1;
  int saved_errno;

  *error_out = NULL;


  volatile int alloc_failed = 0;
  TRY
  {
    poll = SocketPoll_new (TLS_HANDSHAKE_POLL_CAPACITY);
  }
  ELSE
  {
    alloc_failed = 1;
  }
  END_TRY;

  if (alloc_failed || !poll)
    {
      *error_out = "Failed to create temporary poll instance";
      return -1;
    }


  volatile int add_failed = 0;
  TRY
  {
    SocketPoll_add (poll, socket, events, NULL);
  }
  ELSE
  {
    add_failed = 1;
  }
  END_TRY;

  if (add_failed)
    {
      SocketPoll_free (&poll);
      *error_out = "Failed to add socket to poll";
      return -1;
    }


  SocketEvent_T evs[TLS_HANDSHAKE_POLL_CAPACITY];
  SocketEvent_T *events_out = evs;
  int rc = SocketPoll_wait (poll, &events_out, timeout_ms);
  saved_errno = errno;


  SocketPoll_free (&poll);

  if (rc < 0)
    {
      if (saved_errno == EINTR)
        return 0;
      *error_out = strerror (saved_errno);
      return -1;
    }


  return result;
}


static int
do_handshake_poll (Socket_T socket, unsigned events, int timeout_ms)
{
  const char *error_msg = NULL;
  int result = do_handshake_poll_safe (socket, events, timeout_ms, &error_msg);

  if (result < 0)
    {
      TLS_ERROR_FMT ("SocketPoll failed: %s",
                     error_msg ? error_msg : "unknown error");
      RAISE_TLS_ERROR (SocketTLS_HandshakeFailed);
    }

  return result;
}


static int
disable_compute_shutdown_timeout (void)
{
  int timeout_ms = SOCKET_TLS_DEFAULT_SHUTDOWN_TIMEOUT_MS / 4;
  if (timeout_ms < SOCKET_TLS_MIN_SHUTDOWN_TIMEOUT_MS)
    timeout_ms = SOCKET_TLS_MIN_SHUTDOWN_TIMEOUT_MS;
  return timeout_ms;
}


static int
disable_handle_shutdown_result (Socket_T socket,
                                int result,
                                int *clean_shutdown_out)
{
  SSL *ssl = tls_socket_get_ssl (socket);

  if (result == 1)
    {
      *clean_shutdown_out = 1;
      socket->tls_shutdown_done = 1;
      return 0;
    }
  else if (result == 0)
    {
      result = SSL_shutdown (ssl);
      if (result == 1)
        {
          *clean_shutdown_out = 1;
          socket->tls_shutdown_done = 1;
        }
      return 0;
    }

  return 1;
}


static int
disable_handle_io_wait (Socket_T socket, SSL *ssl, int result, int64_t deadline)
{
  int err = SSL_get_error (ssl, result);

  if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
    {
      unsigned events = (err == SSL_ERROR_WANT_READ) ? POLL_READ : POLL_WRITE;
      int poll_timeout = SocketTimeout_poll_timeout (
          SOCKET_TLS_SHUTDOWN_POLL_INTERVAL_MS, deadline);

      if (poll_timeout > 0)
        {
          (void)do_handshake_poll (socket, events, poll_timeout);
          return 1;
        }
    }


  return 0;
}


static int
disable_perform_shutdown_loop (Socket_T socket, SSL *ssl, int timeout_ms)
{
  int clean_shutdown = 0;
  int64_t deadline = SocketTimeout_deadline_ms (timeout_ms);

  while (!SocketTimeout_expired (deadline))
    {
      int result = SSL_shutdown (ssl);


      if (!disable_handle_shutdown_result (socket, result, &clean_shutdown))
        break;


      if (!disable_handle_io_wait (socket, ssl, result, deadline))
        break;
    }

  return clean_shutdown;
}

int
SocketTLS_disable (Socket_T socket)
{
  if (!socket)
    RAISE_TLS_ERROR_MSG (SocketTLS_Failed, "Socket cannot be NULL");


  if (!socket->tls_enabled)
    return 0;

  int clean_shutdown = 0;


  if (socket->tls_shutdown_done)
    {
      clean_shutdown = 1;
    }
  else
    {
      SSL *ssl = tls_socket_get_ssl (socket);
      if (ssl)
        {
          int timeout_ms = disable_compute_shutdown_timeout ();
          clean_shutdown
              = disable_perform_shutdown_loop (socket, ssl, timeout_ms);
        }
    }


  free_tls_resources (socket);


  return clean_shutdown ? 1 : 0;
}


static void
validate_handshake_preconditions (Socket_T socket)
{
  REQUIRE_TLS_ENABLED (socket, SocketTLS_HandshakeFailed);

  int fd = SocketBase_fd (socket->base);
  if (fd < 0)
    RAISE_TLS_ERROR_MSG (SocketTLS_HandshakeFailed, "Invalid socket fd");
}


static void
handshake_record_duration (int64_t start_time_ms)
{
  if (start_time_ms > 0)
    {
      int64_t elapsed_ms = SocketTimeout_elapsed_ms (start_time_ms);
      SocketMetrics_histogram_observe (SOCKET_HIST_TLS_HANDSHAKE_TIME_MS,
                                       (double)elapsed_ms);
    }
}


static void
handshake_check_timeout (int64_t deadline,
                         int timeout_ms,
                         int64_t start_time_ms)
{
  if (!SocketTimeout_expired (deadline))
    return;

  int64_t elapsed_ms = (start_time_ms > 0)
                           ? SocketTimeout_elapsed_ms (start_time_ms)
                           : (int64_t)timeout_ms;

  SocketMetrics_counter_inc (SOCKET_CTR_TLS_HANDSHAKES_TOTAL);
  SocketMetrics_counter_inc (SOCKET_CTR_TLS_HANDSHAKES_FAILED);
  tls_format_openssl_error ("TLS handshake timeout");
  RAISE_TLS_ERROR_MSG (SocketTLS_HandshakeFailed,
                       "TLS handshake timeout after %lld ms (timeout: %d ms)",
                       (long long)elapsed_ms,
                       timeout_ms);
}


static int
handshake_wait_for_io (Socket_T socket,
                       TLSHandshakeState state,
                       int poll_interval_ms,
                       int64_t deadline)
{
  unsigned events = state_to_poll_events (state);
  int poll_timeout = SocketTimeout_poll_timeout (poll_interval_ms, deadline);

  const char *error_msg = NULL;
  int poll_result
      = do_handshake_poll_safe (socket, events, poll_timeout, &error_msg);

  if (poll_result < 0)
    {
      SocketMetrics_counter_inc (SOCKET_CTR_TLS_HANDSHAKES_TOTAL);
      SocketMetrics_counter_inc (SOCKET_CTR_TLS_HANDSHAKES_FAILED);
      TLS_ERROR_FMT ("SocketPoll_wait failed: %s",
                     error_msg ? error_msg : "unknown");
      RAISE_TLS_ERROR (SocketTLS_HandshakeFailed);
    }

  return poll_result;
}


static TLSHandshakeState
handshake_loop_internal (Socket_T socket,
                         int timeout_ms,
                         int poll_interval_ms,
                         int64_t start_time_ms)
{
  volatile int64_t deadline
      = (timeout_ms > 0) ? SocketTimeout_deadline_ms (timeout_ms) : 0LL;

  volatile TLSHandshakeState final_state = TLS_HANDSHAKE_ERROR;


  TRY
  {
    while (1)
      {
        TLSHandshakeState state = SocketTLS_handshake (socket);

        if (state == TLS_HANDSHAKE_COMPLETE)
          {
            handshake_record_duration (start_time_ms);
            final_state = state;
            break;
          }

        if (state == TLS_HANDSHAKE_ERROR)
          {
            final_state = state;
            break;
          }


        if (timeout_ms == 0)
          {
            final_state = state;
            break;
          }


        handshake_check_timeout (deadline, timeout_ms, start_time_ms);


        int poll_result
            = handshake_wait_for_io (socket, state, poll_interval_ms, deadline);


        (void)poll_result;
      }
  }
  EXCEPT (SocketTLS_HandshakeFailed)
  {
    final_state = TLS_HANDSHAKE_ERROR;
  }
  END_TRY;

  return final_state;
}

TLSHandshakeState
SocketTLS_handshake_loop (Socket_T socket, int timeout_ms)
{
  assert (socket);

  if (socket->tls_handshake_done)
    return TLS_HANDSHAKE_COMPLETE;

  validate_handshake_preconditions (socket);

  int64_t start_time_ms = Socket_get_monotonic_ms ();
  return handshake_loop_internal (
      socket, timeout_ms, SOCKET_TLS_POLL_INTERVAL_MS, start_time_ms);
}

TLSHandshakeState
SocketTLS_handshake_loop_ex (Socket_T socket,
                             int timeout_ms,
                             int poll_interval_ms)
{
  assert (socket);

  if (socket->tls_handshake_done)
    return TLS_HANDSHAKE_COMPLETE;

  validate_handshake_preconditions (socket);


  if (poll_interval_ms <= 0)
    poll_interval_ms = SOCKET_TLS_POLL_INTERVAL_MS;

  int64_t start_time_ms = Socket_get_monotonic_ms ();
  return handshake_loop_internal (
      socket, timeout_ms, poll_interval_ms, start_time_ms);
}

TLSHandshakeState
SocketTLS_handshake_auto (Socket_T socket)
{
  int timeout_ms;

  assert (socket);


  timeout_ms = socket->base->timeouts.operation_timeout_ms;
  if (timeout_ms <= 0)
    timeout_ms = SOCKET_TLS_DEFAULT_HANDSHAKE_TIMEOUT_MS;

  return SocketTLS_handshake_loop (socket, timeout_ms);
}


static int
shutdown_handle_ssl_error (Socket_T socket,
                           SSL *ssl,
                           int result,
                           unsigned *want_events_out)
{
  int ssl_error = SSL_get_error (ssl, result);

  *want_events_out = 0;

  switch (ssl_error)
    {
    case SSL_ERROR_WANT_READ:
      *want_events_out = POLL_READ;
      errno = EAGAIN;
      return 1;

    case SSL_ERROR_WANT_WRITE:
      *want_events_out = POLL_WRITE;
      errno = EAGAIN;
      return 1;

    case SSL_ERROR_SYSCALL:


      if (errno == EAGAIN || errno == EWOULDBLOCK)
        {
          *want_events_out = POLL_READ | POLL_WRITE;
          return 1;
        }
      if (errno == 0)
        errno = ECONNRESET;

      socket->tls_shutdown_done = 0;
      return 0;

    case SSL_ERROR_ZERO_RETURN:

      socket->tls_shutdown_done = 1;
      return 0;

    case SSL_ERROR_SSL:

      errno = EPROTO;
      tls_format_openssl_error ("TLS shutdown protocol error");
      return -1;

    default:

      errno = EIO;
      tls_format_openssl_error ("TLS shutdown unknown error");
      return -1;
    }
}


static int
shutdown_handle_result (Socket_T socket, SSL *ssl, int result)
{
  if (result == 1)
    {
      socket->tls_shutdown_done = 1;
      free_tls_resources (socket);
      return 0;
    }
  else if (result == 0)
    {
      return 1;
    }
  else
    {
      unsigned want_events = 0;
      int cont = shutdown_handle_ssl_error (socket, ssl, result, &want_events);
      if (cont < 0)
        {
          free_tls_resources (socket);
          RAISE_TLS_ERROR (SocketTLS_ShutdownFailed);
        }
      if (cont == 0)
        {
          free_tls_resources (socket);
          return 0;
        }

      return 1;
    }
}


static int
shutdown_wait_for_io (Socket_T socket, int64_t deadline)
{
  unsigned events = POLL_READ | POLL_WRITE;
  int poll_timeout
      = SocketTimeout_poll_timeout (SOCKET_TLS_POLL_INTERVAL_MS, deadline);
  if (poll_timeout < 0)
    return 0;
  if (!do_handshake_poll (socket, events, poll_timeout))
    return 1;
  return 1;
}


static void
shutdown_finalize (Socket_T socket, int timeout_ms)
{
  SSL *ssl = tls_socket_get_ssl (socket);
  if (ssl)
    {
      (void)SSL_shutdown (ssl);
    }


  socket->tls_shutdown_done = 0;
  free_tls_resources (socket);


  TLS_ERROR_FMT ("TLS shutdown timeout after %d ms", timeout_ms);
  RAISE_TLS_ERROR (SocketTLS_ShutdownFailed);
}

void
SocketTLS_shutdown (Socket_T socket)
{
  assert (socket);

  REQUIRE_TLS_ENABLED (socket, SocketTLS_ShutdownFailed);

  if (socket->tls_shutdown_done)
    return;


  int timeout_ms = socket->base->timeouts.operation_timeout_ms;
  if (timeout_ms <= 0)
    timeout_ms = SOCKET_TLS_DEFAULT_SHUTDOWN_TIMEOUT_MS;

  int64_t deadline = SocketTimeout_deadline_ms (timeout_ms);

  while (!SocketTimeout_expired (deadline))
    {
      SSL *ssl = tls_socket_get_ssl (socket);
      if (!ssl)
        {
          tls_format_openssl_error ("SSL object not available during shutdown");
          free_tls_resources (socket);
          RAISE_TLS_ERROR_MSG (SocketTLS_ShutdownFailed,
                               "SSL object lost during shutdown");
        }

      int result = SSL_shutdown (ssl);
      int cont = shutdown_handle_result (socket, ssl, result);
      if (cont == 0)
        return;


      if (!shutdown_wait_for_io (socket, deadline))
        break;
    }

  shutdown_finalize (socket, timeout_ms);
}


int
SocketTLS_shutdown_send (Socket_T socket)
{
  assert (socket);

  if (!socket->tls_enabled)
    return -1;

  if (socket->tls_shutdown_done)
    return 1;

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return -1;


  SSL_set_quiet_shutdown (ssl, 1);

  int result = SSL_shutdown (ssl);

  if (result >= 0)
    {
      socket->tls_shutdown_done = 1;
      return 1;
    }


  int ssl_error = SSL_get_error (ssl, result);

  switch (ssl_error)
    {
    case SSL_ERROR_WANT_READ:
    case SSL_ERROR_WANT_WRITE:
      errno = EAGAIN;
      return 0;

    case SSL_ERROR_SYSCALL:
      if (errno == EAGAIN || errno == EWOULDBLOCK)
        return 0;

      socket->tls_shutdown_done = 0;
      return 1;

    case SSL_ERROR_SSL:

      tls_format_openssl_error ("TLS shutdown_send protocol error");
      RAISE_TLS_ERROR (SocketTLS_ShutdownFailed);
      __builtin_unreachable ();

    default:

      socket->tls_shutdown_done = 1;
      return 1;
    }
}


ssize_t
SocketTLS_send (Socket_T socket, const void *buf, size_t len)
{
  assert (socket);
  assert (buf || len == 0);


  if (len == 0)
    return 0;

  SSL *ssl = VALIDATE_TLS_IO_READY (socket, SocketTLS_Failed);


  int write_len = (len > (size_t)INT_MAX) ? INT_MAX : (int)len;
  int result = SSL_write (ssl, buf, write_len);

  if (result > 0)
    {
      return (ssize_t)result;
    }

  ssize_t handled = tls_handle_ssl_write_result (ssl, result, "TLS send");
  if (handled < -1)
    {
      RAISE (Socket_Closed);
    }
  else if (handled < 0)
    {
      RAISE_TLS_ERROR (SocketTLS_Failed);
    }
  return handled;


  return -1;
}


static void
handle_ssl_read_syscall_error (int result)
{
  if (result == 0 && errno == 0)
    {
      errno = ECONNRESET;
      RAISE (Socket_Closed);
      __builtin_unreachable ();
    }

  tls_format_openssl_error ("TLS recv failed (syscall)");
  RAISE_TLS_ERROR (SocketTLS_Failed);
  __builtin_unreachable ();
}

static ssize_t
handle_ssl_read_error (SSL *ssl, int result, int ssl_error)
{
  (void)ssl;

  switch (ssl_error)
    {
    case SSL_ERROR_ZERO_RETURN:
      errno = 0;
      RAISE (Socket_Closed);
      __builtin_unreachable ();

    case SSL_ERROR_WANT_READ:
    case SSL_ERROR_WANT_WRITE:
      errno = EAGAIN;
      return 0;

    case SSL_ERROR_SYSCALL:
      handle_ssl_read_syscall_error (result);
      __builtin_unreachable ();

    case SSL_ERROR_SSL:
      errno = EPROTO;
      tls_format_openssl_error ("TLS recv failed (protocol)");
      RAISE_TLS_ERROR (SocketTLS_Failed);
      __builtin_unreachable ();

    default:
      errno = EIO;
      tls_format_openssl_error ("TLS recv failed (unknown)");
      RAISE_TLS_ERROR (SocketTLS_Failed);
    }

  return -1;
}


ssize_t
SocketTLS_recv (Socket_T socket, void *buf, size_t len)
{
  assert (socket);
  assert (buf || len == 0);


  if (len == 0)
    return 0;

  SSL *ssl = VALIDATE_TLS_IO_READY (socket, SocketTLS_Failed);


  int read_len = (len > (size_t)INT_MAX) ? INT_MAX : (int)len;
  int result = SSL_read (ssl, buf, read_len);

  if (result > 0)
    return (ssize_t)result;


  int ssl_error = SSL_get_error (ssl, result);

  return handle_ssl_read_error (ssl, result, ssl_error);
}

const char *
SocketTLS_get_cipher (Socket_T socket)
{
  assert (socket);

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return NULL;

  const SSL_CIPHER *cipher = SSL_get_current_cipher (ssl);
  return cipher ? SSL_CIPHER_get_name (cipher) : NULL;
}

const char *
SocketTLS_get_version (Socket_T socket)
{
  assert (socket);

  SSL *ssl = tls_socket_get_ssl (socket);
  return ssl ? SSL_get_version (ssl) : NULL;
}

int
SocketTLS_get_protocol_version (Socket_T socket)
{
  assert (socket);

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return 0;


  return SSL_version (ssl);
}

long
SocketTLS_get_verify_result (Socket_T socket)
{
  SSL *ssl;

  if (!socket || !socket->tls_enabled || !socket->tls_ssl
      || !socket->tls_handshake_done)
    {
      return X509_V_ERR_INVALID_CALL;
    }

  ssl = (SSL *)socket->tls_ssl;
  return SSL_get_verify_result (ssl);
}

const char *
SocketTLS_get_verify_error_string (Socket_T socket, char *buf, size_t size)
{
  if (!socket || !buf || size == 0)
    return NULL;

  long code = SocketTLS_get_verify_result (socket);
  if (code == X509_V_OK)
    return NULL;

  const char *code_str = X509_verify_cert_error_string (code);
  if (code_str)
    {
      (void)socket_util_safe_strncpy (buf, code_str, size);
      return buf;
    }

  unsigned long err = ERR_get_error ();
  if (err)
    {
      ERR_error_string_n (err, buf, size);
      ERR_clear_error ();
      return buf;
    }

  (void)socket_util_safe_strncpy (
      buf, "TLS verification failed (unknown error)", size);
  return buf;
}

int
SocketTLS_is_session_reused (Socket_T socket)
{
  assert (socket);


  if (!socket->tls_enabled)
    return -1;

  if (!socket->tls_handshake_done)
    return -1;

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return -1;


  return SSL_session_reused (ssl) ? 1 : 0;
}

const char *
SocketTLS_get_alpn_selected (Socket_T socket)
{
  assert (socket);

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return NULL;

  const unsigned char *alpn_data;
  unsigned int alpn_len;
  SSL_get0_alpn_selected (ssl, &alpn_data, &alpn_len);

  if (!alpn_data || alpn_len == 0 || alpn_len > SOCKET_TLS_MAX_ALPN_LEN)
    return NULL;

  char *proto_copy = Arena_alloc (
      SocketBase_arena (socket->base), alpn_len + 1, __FILE__, __LINE__);
  if (!proto_copy)
    return NULL;

  memcpy (proto_copy, alpn_data, alpn_len);
  proto_copy[alpn_len] = '\0';
  return proto_copy;
}


static SSL_SESSION *
session_get_if_valid (SSL *ssl)
{
  SSL_SESSION *session = SSL_get1_session (ssl);
  if (!session)
    return NULL;

  time_t session_timeout = SSL_SESSION_get_timeout (session);
  time_t session_time = SSL_SESSION_get_time (session);
  time_t now = time (NULL);

  if (session_time + session_timeout < now)
    {
      SSL_SESSION_free (session);
      return NULL;
    }

  return session;
}


static int
session_serialize (SSL_SESSION *session, unsigned char *buffer, size_t *len)
{
  int session_len = i2d_SSL_SESSION (session, NULL);
  if (session_len <= 0)
    {
      SSL_SESSION_free (session);
      return -1;
    }

  if (buffer == NULL || (size_t)session_len > *len)
    {
      *len = (size_t)session_len;
      SSL_SESSION_free (session);
      return 0;
    }

  unsigned char *p = buffer;
  int written = i2d_SSL_SESSION (session, &p);
  SSL_SESSION_free (session);

  if (written <= 0)
    return -1;

  *len = (size_t)written;
  return 1;
}

int
SocketTLS_session_save (Socket_T socket, unsigned char *buffer, size_t *len)
{
  assert (socket);
  assert (len);

  if (!socket->tls_enabled)
    return -1;

  if (!socket->tls_handshake_done)
    return -1;

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return -1;

  SSL_SESSION *session = session_get_if_valid (ssl);
  if (!session)
    return -1;

  return session_serialize (session, buffer, len);
}


int
SocketTLS_session_restore (Socket_T socket,
                           const unsigned char *buffer,
                           size_t len)
{
  assert (socket);
  assert (buffer);


  if (!socket->tls_enabled)
    return -1;


  if (socket->tls_handshake_done)
    {
      return -1;
    }

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return -1;


  if (len == 0 || len > (size_t)LONG_MAX)
    return 0;


  const unsigned char *p = buffer;
  SSL_SESSION *session = d2i_SSL_SESSION (NULL, &p, (long)len);
  if (!session)
    {
      return 0;
    }


  time_t session_timeout = SSL_SESSION_get_timeout (session);
  time_t session_time = SSL_SESSION_get_time (session);
  time_t now = time (NULL);

  if (session_time + session_timeout < now)
    {
      SSL_SESSION_free (session);
      return 0;
    }


  int ret = SSL_set_session (ssl, session);
  SSL_SESSION_free (session);

  if (!ret)
    {
      return 0;
    }

  return 1;
}


#if OPENSSL_VERSION_NUMBER >= 0x10101000L


static int
validate_renegotiation_allowed (Socket_T socket, SSL *ssl)
{
  if (socket->tls_renegotiation_count >= SOCKET_TLS_MAX_RENEGOTIATIONS)
    {
      SocketMetrics_counter_inc (SOCKET_CTR_TLS_RENEGOTIATIONS);
      TLS_ERROR_FMT ("Renegotiation limit exceeded (%d max)",
                     SOCKET_TLS_MAX_RENEGOTIATIONS);
      return -1;
    }

  if (!SSL_get_secure_renegotiation_support (ssl))
    {
      SocketMetrics_counter_inc (SOCKET_CTR_TLS_RENEGOTIATIONS);
      TLS_ERROR_MSG ("Insecure renegotiation not supported");
      return -1;
    }

  return 0;
}


static int
perform_renegotiation_handshake (Socket_T socket, SSL *ssl)
{
  int ret = SSL_do_handshake (ssl);
  if (ret == 1)
    {
      socket->tls_renegotiation_count++;
      SocketMetrics_counter_inc (SOCKET_CTR_TLS_RENEGOTIATIONS);
      return 1;
    }

  int ssl_error = SSL_get_error (ssl, ret);
  if (ssl_error == SSL_ERROR_WANT_READ || ssl_error == SSL_ERROR_WANT_WRITE)
    {
      errno = EAGAIN;
      return 0;
    }

  tls_format_openssl_error ("Renegotiation handshake failed");
  RAISE_TLS_ERROR (SocketTLS_ProtocolError);
  __builtin_unreachable ();
}
#endif

int
SocketTLS_check_renegotiation (Socket_T socket)
{
  assert (socket);

  if (!socket->tls_enabled)
    return -1;

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return -1;


  if (SSL_version (ssl) >= TLS1_3_VERSION)
    return 0;

#if OPENSSL_VERSION_NUMBER >= 0x10101000L
  if (SSL_renegotiate_pending (ssl))
    {
      if (validate_renegotiation_allowed (socket, ssl) != 0)
        return -1;
      return perform_renegotiation_handshake (socket, ssl);
    }
#else
  (void)socket;
#endif

  return 0;
}

int
SocketTLS_disable_renegotiation (Socket_T socket)
{
  assert (socket);

  if (!socket->tls_enabled)
    return -1;

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return -1;

#if OPENSSL_VERSION_NUMBER >= 0x10100000L


  SSL_set_options (ssl, SSL_OP_NO_RENEGOTIATION);
#endif


  socket->tls_renegotiation_count = 0;

  return 0;
}

int
SocketTLS_get_renegotiation_count (Socket_T socket)
{
  assert (socket);

  if (!socket->tls_enabled)
    return -1;

  return socket->tls_renegotiation_count;
}


static time_t
asn1_time_to_time_t (const ASN1_TIME *asn1)
{
  if (!asn1)
    return (time_t)-1;

  struct tm tm_time = { 0 };
  int ret = ASN1_TIME_to_tm (asn1, &tm_time);
  if (ret != 1)
    return (time_t)-1;

  return timegm (&tm_time);
}


static void
extract_cert_serial (X509 *cert, char *buf, size_t buf_size)
{
  ASN1_INTEGER *serial = X509_get_serialNumber (cert);
  if (!serial)
    return;

  BIGNUM *bn = ASN1_INTEGER_to_BN (serial, NULL);
  if (!bn)
    return;

  char *hex = BN_bn2hex (bn);
  if (hex)
    {
      (void)socket_util_safe_strncpy (buf, hex, buf_size);
      OPENSSL_free (hex);
    }
  BN_free (bn);
}


static void
extract_cert_fingerprint (X509 *cert, char *buf, size_t buf_size)
{
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int md_len = 0;

  if (!X509_digest (cert, EVP_sha256 (), md, &md_len))
    return;

  int expected_size = EVP_MD_size (EVP_sha256 ());
  size_t hash_len
      = (md_len > (unsigned)expected_size) ? (size_t)expected_size : md_len;
  SocketCrypto_hex_encode (md, hash_len, buf, buf_size);
}

int
SocketTLS_get_peer_cert_info (Socket_T socket, SocketTLS_CertInfo *info)
{
  assert (socket);
  assert (info);

  memset (info, 0, sizeof (*info));

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return -1;

  X509 *cert = SSL_get_peer_certificate (ssl);
  if (!cert)
    return 0;


  X509_NAME *subject_name = X509_get_subject_name (cert);
  if (subject_name)
    X509_NAME_oneline (subject_name, info->subject, sizeof (info->subject));


  X509_NAME *issuer_name = X509_get_issuer_name (cert);
  if (issuer_name)
    X509_NAME_oneline (issuer_name, info->issuer, sizeof (info->issuer));


  info->not_before = asn1_time_to_time_t (X509_get0_notBefore (cert));
  info->not_after = asn1_time_to_time_t (X509_get0_notAfter (cert));


  info->version = (int)X509_get_version (cert) + 1;

  extract_cert_serial (cert, info->serial, sizeof (info->serial));
  extract_cert_fingerprint (
      cert, info->fingerprint, sizeof (info->fingerprint));

  X509_free (cert);
  return 1;
}

time_t
SocketTLS_get_cert_expiry (Socket_T socket)
{
  assert (socket);

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return (time_t)-1;

  X509 *cert = SSL_get_peer_certificate (ssl);
  if (!cert)
    return (time_t)-1;

  time_t expiry = asn1_time_to_time_t (X509_get0_notAfter (cert));
  X509_free (cert);
  return expiry;
}

int
SocketTLS_get_cert_subject (Socket_T socket, char *buf, size_t len)
{
  assert (socket);
  assert (buf);
  assert (len > 0);

  buf[0] = '\0';

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return -1;

  X509 *cert = SSL_get_peer_certificate (ssl);
  if (!cert)
    return 0;

  X509_NAME *subject_name = X509_get_subject_name (cert);
  if (!subject_name)
    {
      X509_free (cert);
      return 0;
    }

  char *result = X509_NAME_oneline (subject_name, buf, (int)len);
  X509_free (cert);

  if (!result)
    return -1;

  return (int)strlen (buf);
}

int
SocketTLS_get_peer_cert_chain (Socket_T socket,
                               X509 ***chain_out,
                               int *chain_len)
{
  assert (socket);
  assert (chain_out);
  assert (chain_len);

  *chain_out = NULL;
  *chain_len = 0;

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return -1;


  STACK_OF (X509) *chain = SSL_get_peer_cert_chain (ssl);
  if (!chain)
    return 0;

  int num = sk_X509_num (chain);
  if (num <= 0)
    return 0;


  Arena_T arena = SocketBase_arena (socket->base);
  X509 **certs
      = Arena_alloc (arena, (size_t)num * sizeof (X509 *), __FILE__, __LINE__);
  if (!certs)
    return -1;


  for (int i = 0; i < num; i++)
    {
      certs[i] = sk_X509_value (chain, i);
    }

  *chain_out = certs;
  *chain_len = num;
  return 1;
}


#if !defined(OPENSSL_NO_OCSP)


static OCSP_BASICRESP *
ocsp_parse_response (SSL *ssl)
{
  const unsigned char *ocsp_resp;
  long ocsp_len = SSL_get_tlsext_status_ocsp_resp (ssl, &ocsp_resp);

  if (ocsp_len <= 0 || !ocsp_resp)
    return NULL;


  OCSP_RESPONSE *resp = d2i_OCSP_RESPONSE (NULL, &ocsp_resp, ocsp_len);
  if (!resp)
    return NULL;


  int response_status = OCSP_response_status (resp);
  if (response_status != OCSP_RESPONSE_STATUS_SUCCESSFUL)
    {
      OCSP_RESPONSE_free (resp);
      return NULL;
    }


  OCSP_BASICRESP *basic = OCSP_response_get1_basic (resp);
  OCSP_RESPONSE_free (resp);

  return basic;
}


static int
ocsp_verify_signature (OCSP_BASICRESP *basic, SSL *ssl)
{
  STACK_OF (X509) *chain = SSL_get_peer_cert_chain (ssl);
  SSL_CTX *ssl_ctx = SSL_get_SSL_CTX (ssl);
  X509_STORE *store = ssl_ctx ? SSL_CTX_get_cert_store (ssl_ctx) : NULL;

  if (!store)
    return -1;


  int verify_flags = OCSP_TRUSTOTHER;

  if (OCSP_basic_verify (basic, chain, store, verify_flags) != 1)
    return -1;

  return 0;
}


static X509 *
ocsp_find_issuer_in_chain (X509 *peer_cert, STACK_OF (X509) * chain)
{
  if (!peer_cert || !chain)
    return NULL;

  int n = sk_X509_num (chain);
  for (int i = 0; i < n; i++)
    {
      X509 *issuer = sk_X509_value (chain, i);
      if (!issuer || issuer == peer_cert)
        continue;


      if (X509_check_issued (issuer, peer_cert) == X509_V_OK)
        return issuer;
    }

  return NULL;
}


static int
ocsp_check_cert_status (OCSP_BASICRESP *basic, SSL *ssl, X509 *peer_cert)
{
  if (!basic || !ssl || !peer_cert)
    return -1;

  STACK_OF (X509) *chain = SSL_get_peer_cert_chain (ssl);
  X509 *issuer = ocsp_find_issuer_in_chain (peer_cert, chain);
  if (!issuer)
    return -1;

  OCSP_CERTID *id = OCSP_cert_to_id (NULL, peer_cert, issuer);
  if (!id)
    return -1;

  int reason = 0;
  ASN1_GENERALIZEDTIME *thisupd = NULL;
  ASN1_GENERALIZEDTIME *nextupd = NULL;
  ASN1_GENERALIZEDTIME *revtime = NULL;
  int status = V_OCSP_CERTSTATUS_UNKNOWN;

  int found = OCSP_resp_find_status (
      basic, id, &status, &reason, &revtime, &thisupd, &nextupd);
  OCSP_CERTID_free (id);

  if (found != 1)
    return -1;

  if (!OCSP_check_validity (
          thisupd, nextupd, SOCKET_TLS_OCSP_MAX_AGE_SECONDS, -1))
    return -1;

  switch (status)
    {
    case V_OCSP_CERTSTATUS_GOOD:
      return 1;
    case V_OCSP_CERTSTATUS_REVOKED:
      return 0;
    case V_OCSP_CERTSTATUS_UNKNOWN:
    default:
      return -1;
    }
}
#endif

int
SocketTLS_get_ocsp_response_status (Socket_T socket)
{
  assert (socket);

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return -1;

#if !defined(OPENSSL_NO_OCSP)

  const unsigned char *ocsp_resp_check;
  long ocsp_len_check = SSL_get_tlsext_status_ocsp_resp (ssl, &ocsp_resp_check);
  if (ocsp_len_check <= 0 || !ocsp_resp_check)
    return -1;


  OCSP_BASICRESP *basic = ocsp_parse_response (ssl);
  if (!basic)
    return -2;


  X509 *peer_cert = SSL_get_peer_certificate (ssl);
  if (!peer_cert)
    {
      OCSP_BASICRESP_free (basic);
      return -2;
    }


  if (ocsp_verify_signature (basic, ssl) != 0)
    {
      X509_free (peer_cert);
      OCSP_BASICRESP_free (basic);
      return -2;
    }


  int cert_status = ocsp_check_cert_status (basic, ssl, peer_cert);

  X509_free (peer_cert);
  OCSP_BASICRESP_free (basic);

  return cert_status;
#else
  (void)socket;
  return -1;
#endif
}

#if !defined(OPENSSL_NO_OCSP)


static int
ocsp_find_next_update (OCSP_BASICRESP *basic, time_t *next_update)
{
  int resp_count = OCSP_resp_count (basic);

  for (int i = 0; i < resp_count; i++)
    {
      OCSP_SINGLERESP *single = OCSP_resp_get0 (basic, i);
      if (!single)
        continue;

      ASN1_GENERALIZEDTIME *nextupd = NULL;
      (void)OCSP_single_get0_status (single, NULL, NULL, NULL, &nextupd);

      if (nextupd)
        {
          struct tm tm_time = { 0 };
          if (ASN1_TIME_to_tm (nextupd, &tm_time) == 1)
            {
              *next_update = timegm (&tm_time);
              return 1;
            }
        }
    }

  return -1;
}
#endif

int
SocketTLS_get_ocsp_next_update (Socket_T socket, time_t *next_update)
{
  assert (socket);
  assert (next_update);

  *next_update = (time_t)-1;

  SSL *ssl = tls_socket_get_ssl (socket);
  if (!ssl)
    return -1;

#if !defined(OPENSSL_NO_OCSP)
  const unsigned char *ocsp_resp;
  long ocsp_len = SSL_get_tlsext_status_ocsp_resp (ssl, &ocsp_resp);

  if (ocsp_len <= 0 || !ocsp_resp)
    return -1;

  OCSP_RESPONSE *resp = d2i_OCSP_RESPONSE (NULL, &ocsp_resp, ocsp_len);
  if (!resp)
    return -1;

  if (OCSP_response_status (resp) != OCSP_RESPONSE_STATUS_SUCCESSFUL)
    {
      OCSP_RESPONSE_free (resp);
      return -1;
    }

  OCSP_BASICRESP *basic = OCSP_response_get1_basic (resp);
  if (!basic)
    {
      OCSP_RESPONSE_free (resp);
      return -1;
    }

  int result = ocsp_find_next_update (basic, next_update);

  OCSP_BASICRESP_free (basic);
  OCSP_RESPONSE_free (resp);

  return result;
#else
  (void)socket;
  return -1;
#endif
}

#undef T

#endif
