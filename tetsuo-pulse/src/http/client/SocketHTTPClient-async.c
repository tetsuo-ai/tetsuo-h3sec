/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <assert.h>
#include <errno.h>
#include <string.h>

#include "http/SocketHTTPClient-private.h"
#include "socket/SocketAsync.h"


#define ASYNC_COMPLETION_POLL_TIMEOUT_MS 1


typedef struct AsyncIOState
{
  volatile int completed;
  volatile ssize_t bytes;
  volatile int error;
} AsyncIOState;


static void
async_io_callback (Socket_T socket, ssize_t bytes, int err, void *user_data)
{
  AsyncIOState *state = (AsyncIOState *)user_data;

  (void)socket;

  if (state == NULL)
    return;

  state->bytes = bytes;
  state->error = err;


  __atomic_store_n (&state->completed, 1, __ATOMIC_RELEASE);
}


static int
wait_for_completion (SocketHTTPClient_T client, AsyncIOState *state)
{
  int elapsed_ms = 0;
  int timeout_ms;
  int ret;

  assert (client != NULL);
  assert (client->async != NULL);
  assert (state != NULL);


  timeout_ms = client->config.request_timeout_ms;
  if (timeout_ms <= 0)
    timeout_ms = HTTPCLIENT_DEFAULT_REQUEST_TIMEOUT_MS;

  while (!__atomic_load_n (&state->completed, __ATOMIC_ACQUIRE))
    {
      if (elapsed_ms >= timeout_ms)
        {
          SocketLog_emitf (SOCKET_LOG_WARN,
                           "HTTPClient",
                           "Async operation timed out after %d ms",
                           elapsed_ms);
          errno = ETIMEDOUT;
          return -1;
        }


      ret = SocketAsync_process_completions (client->async,
                                             ASYNC_COMPLETION_POLL_TIMEOUT_MS);
      if (ret < 0)
        {
          SocketLog_emitf (SOCKET_LOG_ERROR,
                           "HTTPClient",
                           "Failed to process async completions");
          return -1;
        }

      elapsed_ms += ASYNC_COMPLETION_POLL_TIMEOUT_MS;
    }

  return 0;
}


static ssize_t
sync_send_fallback (Socket_T socket, const void *data, size_t len)
{
  volatile ssize_t sent = 0;

  TRY
  {
    sent = Socket_send (socket, data, len);
  }
  EXCEPT (Socket_Closed)
  {
    errno = EPIPE;
    return -1;
  }
  EXCEPT (Socket_Failed)
  {
    return -1;
  }
  END_TRY;

  return sent;
}


static ssize_t
sync_recv_fallback (Socket_T socket, void *buf, size_t len)
{
  volatile ssize_t recvd = 0;

  TRY
  {
    recvd = Socket_recv (socket, buf, len);
  }
  EXCEPT (Socket_Closed)
  {
    recvd = 0;
  }
  EXCEPT (Socket_Failed)
  {
    return -1;
  }
  END_TRY;

  return recvd;
}

int
httpclient_async_init (SocketHTTPClient_T client)
{
  volatile int result = -1;

  assert (client != NULL);


  if (!client->config.enable_async_io)
    return 0;

  if (client->async != NULL)
    return 0;

  TRY
  {
    client->async = SocketAsync_new (client->arena);
    if (client->async == NULL)
      goto cleanup;

    client->async_available = SocketAsync_is_available (client->async);
    const char *backend = SocketAsync_backend_name (client->async);

    if (client->async_available)
      SocketLog_emitf (SOCKET_LOG_INFO,
                       "HTTPClient",
                       "Async I/O enabled (backend: %s)",
                       backend);
    else
      {
        SocketLog_emitf (SOCKET_LOG_DEBUG,
                         "HTTPClient",
                         "Async I/O requested but not available (backend: %s)",
                         backend);
      }

    result = 0;

  cleanup:;
  }
  EXCEPT (SocketAsync_Failed)
  {
    SocketLog_emitf (SOCKET_LOG_WARN,
                     "HTTPClient",
                     "Failed to initialize async I/O, using sync fallback");
    client->async = NULL;
    client->async_available = 0;
    result = 0;
  }
  END_TRY;

  return result;
}

void
httpclient_async_cleanup (SocketHTTPClient_T client)
{
  if (client == NULL)
    return;

  if (client->async != NULL)
    {
      SocketAsync_cancel_all (client->async);


      SocketAsync_free (&client->async);
      client->async = NULL;
      client->async_available = 0;
    }
}

ssize_t
httpclient_io_send (SocketHTTPClient_T client,
                    Socket_T socket,
                    const void *data,
                    size_t len)
{
  AsyncIOState state;
  unsigned req_id;


  if (client == NULL || socket == NULL)
    {
      errno = EINVAL;
      return -1;
    }


  if (data == NULL && len > 0)
    {
      errno = EINVAL;
      return -1;
    }


  if (len == 0)
    return 0;


  if (!client->async_available || client->async == NULL)
    return sync_send_fallback (socket, data, len);


  state.completed = 0;
  state.bytes = 0;
  state.error = 0;


  req_id = SocketAsync_send (client->async,
                             socket,
                             data,
                             len,
                             async_io_callback,
                             (void *)&state,
                             ASYNC_FLAG_NONE);
  if (req_id == 0)
    {
      SocketLog_emitf (SOCKET_LOG_DEBUG,
                       "HTTPClient",
                       "Async send submission failed, falling back to sync");
      return sync_send_fallback (socket, data, len);
    }


  if (wait_for_completion (client, &state) < 0)
    {
      return -1;
    }


  if (state.error != 0)
    {
      errno = state.error;
      return -1;
    }

  return state.bytes;
}

ssize_t
httpclient_io_recv (SocketHTTPClient_T client,
                    Socket_T socket,
                    void *buf,
                    size_t len)
{
  AsyncIOState state;
  unsigned req_id;


  if (client == NULL || socket == NULL)
    {
      errno = EINVAL;
      return -1;
    }


  if (buf == NULL && len > 0)
    {
      errno = EINVAL;
      return -1;
    }


  if (len == 0)
    return 0;


  if (!client->async_available || client->async == NULL)
    return sync_recv_fallback (socket, buf, len);


  state.completed = 0;
  state.bytes = 0;
  state.error = 0;


  req_id = SocketAsync_recv (client->async,
                             socket,
                             buf,
                             len,
                             async_io_callback,
                             (void *)&state,
                             ASYNC_FLAG_NONE);
  if (req_id == 0)
    {
      SocketLog_emitf (SOCKET_LOG_DEBUG,
                       "HTTPClient",
                       "Async recv submission failed, falling back to sync");
      return sync_recv_fallback (socket, buf, len);
    }


  if (wait_for_completion (client, &state) < 0)
    {
      return -1;
    }


  if (state.error != 0)
    {
      if (state.error == ECONNRESET || state.error == EPIPE)
        return 0;
      errno = state.error;
      return -1;
    }

  return state.bytes;
}
