/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#ifdef __linux__
#include <fcntl.h>
#include <sys/sendfile.h>
#endif

#include "core/SocketConfig.h"
#include "core/SocketUtil.h"
#include "socket/Socket-private.h"
#include "socket/Socket.h"
#include "socket/SocketCommon.h"
#include "socket/SocketIO.h"


#ifndef SOCKET_SPLICE_CHUNK_SIZE
#define SOCKET_SPLICE_CHUNK_SIZE 65536
#endif

#define T Socket_T


typedef ssize_t (*SocketSendStepFn) (T socket, const void *buf, size_t len);
typedef ssize_t (*SocketRecvStepFn) (T socket, void *buf, size_t len);
typedef ssize_t (*SocketSendvStepFn) (T socket,
                                      const struct iovec *iov,
                                      int iovcnt);
typedef ssize_t (*SocketRecvvStepFn) (T socket, struct iovec *iov, int iovcnt);


SOCKET_DECLARE_MODULE_EXCEPTION (SocketIOV);


#define RAISE_MODULE_ERROR(e) SOCKET_RAISE_MODULE_ERROR (SocketIOV, e)


ssize_t
Socket_sendv (T socket, const struct iovec *iov, int iovcnt)
{
  return socket_sendv_internal (socket, iov, iovcnt, 0);
}

ssize_t
Socket_recvv (T socket, struct iovec *iov, int iovcnt)
{
  return socket_recvv_internal (socket, iov, iovcnt, 0);
}


static int
safe_add_off_t (off_t *offset, off_t increment)
{
  assert (offset);

#if defined(__has_builtin) && __has_builtin(__builtin_add_overflow)

  off_t new_offset;
  if (__builtin_add_overflow (*offset, increment, &new_offset))
    {
      SOCKET_ERROR_MSG ("File offset overflow: operation would exceed maximum "
                        "file offset");
      return -1;
    }
  *offset = new_offset;
  return 0;
#else


  if (increment > 0)
    {
      off_t max_off_t = (off_t)((1ULL << (sizeof (off_t) * 8 - 1)) - 1);
      if (*offset > 0 && increment > max_off_t - *offset)
        {
          SOCKET_ERROR_MSG (
              "File offset overflow: operation would exceed maximum file "
              "offset");
          return -1;
        }
    }
  else if (increment < 0)
    {
      off_t min_off_t = (off_t)(-(1LL << (sizeof (off_t) * 8 - 1)));
      if (*offset < 0 && increment < min_off_t - *offset)
        {
          SOCKET_ERROR_MSG (
              "File offset underflow: operation would go below minimum file "
              "offset");
          return -1;
        }
    }


  *offset += increment;
  return 0;
#endif
}

#if SOCKET_HAS_SENDFILE && defined(__linux__)


static ssize_t
socket_sendfile_linux (T socket, int file_fd, off_t *offset, size_t count)
{
  off_t off = offset ? *offset : 0;
  ssize_t result
      = sendfile (SocketBase_fd (socket->base), file_fd, &off, count);
  if (result >= 0 && offset)
    *offset = off;
  return result;
}
#endif

#if SOCKET_HAS_SENDFILE                                                     \
    && (defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) \
        || defined(__DragonFly__)                                           \
        || (defined(__APPLE__) && defined(__MACH__)))


static ssize_t
socket_sendfile_bsd (T socket, int file_fd, off_t *offset, size_t count)
{
  off_t max_off_t = (off_t)((1ULL << (sizeof (off_t) * 8 - 1)) - 1);
  if (count > (size_t)max_off_t)
    {
      errno = EOVERFLOW;
      return -1;
    }

  off_t len = (off_t)count;
  off_t off = offset ? *offset : 0;
  int result
      = sendfile (file_fd, SocketBase_fd (socket->base), off, &len, NULL, 0);


  if (result != 0)
    return -1;


  if (offset)
    {
      off_t new_offset = off;
      if (safe_add_off_t (&new_offset, len) < 0)
        {
          errno = EOVERFLOW;
          return -1;
        }
      *offset = new_offset;
    }


  if (len > SSIZE_MAX)
    {
      errno = EOVERFLOW;
      return -1;
    }

  return (ssize_t)len;
}
#endif


static ssize_t
sendfile_seek_to_offset (int file_fd, off_t *offset)
{
  if (offset && *offset != 0)
    {
      if (lseek (file_fd, *offset, SEEK_SET) < 0)
        return -1;
    }
  return 0;
}


static size_t
sendfile_transfer_loop (T socket, int file_fd, off_t *offset, size_t count)
{
  char buffer[SOCKET_SENDFILE_FALLBACK_BUFFER_SIZE];
  volatile size_t total_sent = 0;

  TRY
  {
    while (total_sent < count)
      {
        size_t to_read = (count - total_sent < sizeof (buffer))
                             ? (count - total_sent)
                             : sizeof (buffer);

        ssize_t read_bytes = read (file_fd, buffer, to_read);


        if (read_bytes == 0)
          break;

        if (read_bytes < 0)
          {
            if (errno == EINTR)
              continue;
            return (size_t)-1;
          }


        ssize_t sent_bytes = Socket_send (socket, buffer, (size_t)read_bytes);
        if (sent_bytes == 0)
          break;

        total_sent += (size_t)sent_bytes;

        if ((size_t)read_bytes < to_read)
          break;
      }
  }
  EXCEPT (Socket_Closed)
  RERAISE;
  EXCEPT (Socket_Failed)
  RERAISE;
  FINALLY
  {
    if (offset)
      {
        (void)safe_add_off_t (offset, (off_t)total_sent);
      }
  }
  END_TRY;

  return total_sent;
}


static ssize_t
socket_sendfile_fallback (T socket, int file_fd, off_t *offset, size_t count)
{
  if (sendfile_seek_to_offset (file_fd, offset) < 0)
    return -1;

  size_t result = sendfile_transfer_loop (socket, file_fd, offset, count);
  return (ssize_t)result;
}

ssize_t
Socket_sendfile (T socket, int file_fd, off_t *offset, size_t count)
{
  ssize_t result = -1;

  assert (socket);
  assert (file_fd >= 0);
  assert (count > 0);

#if SOCKET_HAS_TLS

  if (socket_is_tls_enabled (socket))
    {
      result = socket_sendfile_fallback (socket, file_fd, offset, count);
    }
  else
#endif
#if SOCKET_HAS_SENDFILE && defined(__linux__)
    {
      result = socket_sendfile_linux (socket, file_fd, offset, count);
    }
#elif SOCKET_HAS_SENDFILE                                                   \
    && (defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) \
        || defined(__DragonFly__)                                           \
        || (defined(__APPLE__) && defined(__MACH__)))
  {
    result = socket_sendfile_bsd (socket, file_fd, offset, count);
  }
#else
  {
    result = socket_sendfile_fallback (socket, file_fd, offset, count);
  }
#endif

  if (result < 0)
    {
      if (socketio_is_wouldblock ())
        return 0;
      if (socketio_is_connection_closed_send ())
        RAISE (Socket_Closed);
      SOCKET_ERROR_FMT (
          "Zero-copy file transfer failed (file_fd=%d, count=%zu)",
          file_fd,
          count);
      RAISE_MODULE_ERROR (Socket_Failed);
    }

  return result;
}

ssize_t
Socket_sendfileall (T socket, int file_fd, off_t *offset, size_t count)
{
  volatile size_t total_sent = 0;
  off_t current_offset = offset ? *offset : 0;

  assert (socket);
  assert (file_fd >= 0);
  assert (count > 0);

  TRY
  {
    while (total_sent < count)
      {
        off_t *current_offset_ptr = offset ? &current_offset : NULL;
        size_t remaining = count - total_sent;

        ssize_t sent
            = Socket_sendfile (socket, file_fd, current_offset_ptr, remaining);


        if (sent == 0)
          break;

        total_sent += (size_t)sent;


        if (!offset)
          continue;


        if (safe_add_off_t (&current_offset, (off_t)sent) < 0)
          break;
      }
  }
  EXCEPT (Socket_Closed)
  RERAISE;
  EXCEPT (Socket_Failed)
  RERAISE;
  FINALLY
  {
    if (offset)
      *offset = current_offset;
  }
  END_TRY;

  return (ssize_t)total_sent;
}

ssize_t
Socket_sendmsg (T socket, const struct msghdr *msg, int flags)
{
  ssize_t result;

  assert (socket);
  assert (msg);


  result = sendmsg (SocketBase_fd (socket->base), msg, flags | MSG_NOSIGNAL);
  if (result < 0)
    {
      if (socketio_is_wouldblock ())
        return 0;
      if (socketio_is_connection_closed_send ())
        RAISE (Socket_Closed);
      SOCKET_ERROR_FMT ("sendmsg failed (flags=0x%x)", flags | MSG_NOSIGNAL);
      RAISE_MODULE_ERROR (Socket_Failed);
    }

  return result;
}

ssize_t
Socket_recvmsg (T socket, struct msghdr *msg, int flags)
{
  ssize_t result;

  assert (socket);
  assert (msg);

  result = recvmsg (SocketBase_fd (socket->base), msg, flags);
  if (result < 0)
    {
      if (socketio_is_wouldblock ())
        return 0;
      if (socketio_is_connection_closed_recv ())
        RAISE (Socket_Closed);
      SOCKET_ERROR_FMT ("recvmsg failed (flags=0x%x)", flags);
      RAISE_MODULE_ERROR (Socket_Failed);
    }
  else if (result == 0)
    {
      RAISE (Socket_Closed);
    }

  return result;
}


ssize_t
Socket_sendall (T socket, const void *buf, size_t len)
{
  size_t total_sent = 0;
  const char *data = buf;

  assert (socket);
  assert (buf);
  assert (len > 0);

  while (total_sent < len)
    {
      ssize_t sent = Socket_send (socket, data + total_sent, len - total_sent);
      if (sent == 0)
        {
          return (ssize_t)total_sent;
        }
      total_sent += (size_t)sent;
    }

  return (ssize_t)total_sent;
}


ssize_t
Socket_recvall (T socket, void *buf, size_t len)
{
  size_t total_received = 0;
  char *data = buf;

  assert (socket);
  assert (buf);
  assert (len > 0);

  while (total_received < len)
    {
      ssize_t received
          = Socket_recv (socket, data + total_received, len - total_received);
      if (received == 0)
        {
          return (ssize_t)total_received;
        }
      total_received += (size_t)received;
    }

  return (ssize_t)total_received;
}


static int
sendvall_iteration (T socket,
                    struct iovec *iov_copy,
                    int iovcnt,
                    ssize_t *bytes_sent)
{
  int active_iovcnt = 0;
  struct iovec *active_iov
      = SocketCommon_find_active_iov (iov_copy, iovcnt, &active_iovcnt);

  if (active_iov == NULL)
    return 0;

  *bytes_sent
      = Socket_sendv (socket, (const struct iovec *)active_iov, active_iovcnt);
  if (*bytes_sent == 0)
    return 0;

  SocketCommon_advance_iov (iov_copy, iovcnt, (size_t)*bytes_sent);
  return 1;
}


static int
recvvall_iteration (T socket,
                    struct iovec *iov_copy,
                    int iovcnt,
                    ssize_t *bytes_received)
{
  int active_iovcnt = 0;
  struct iovec *active_iov
      = SocketCommon_find_active_iov (iov_copy, iovcnt, &active_iovcnt);

  if (active_iov == NULL)
    return 0;

  *bytes_received = Socket_recvv (socket, active_iov, active_iovcnt);
  if (*bytes_received == 0)
    return 0;

  SocketCommon_advance_iov (iov_copy, iovcnt, (size_t)*bytes_received);
  return 1;
}

ssize_t
Socket_sendvall (T socket, const struct iovec *iov, int iovcnt)
{
  struct iovec *iov_copy = NULL;
  volatile size_t total_sent = 0;
  size_t total_len;
  ssize_t sent;

  assert (socket);
  assert (iov);
  assert (iovcnt > 0);
  assert (iovcnt <= IOV_MAX);


  total_len = SocketCommon_calculate_total_iov_len (iov, iovcnt);
  iov_copy = SocketCommon_alloc_iov_copy (iov, iovcnt, Socket_Failed);

  TRY
  {
    while (total_sent < total_len
           && sendvall_iteration (socket, iov_copy, iovcnt, (ssize_t *)&sent))
      total_sent += (size_t)sent;
  }
  EXCEPT (Socket_Closed)
  RERAISE;
  EXCEPT (Socket_Failed)
  RERAISE;
  FINALLY
  {
    free (iov_copy);
  }
  END_TRY;

  return (ssize_t)total_sent;
}

ssize_t
Socket_recvvall (T socket, struct iovec *iov, int iovcnt)
{
  struct iovec *iov_copy = NULL;
  volatile size_t total_received = 0;
  size_t total_len;
  ssize_t received;

  assert (socket);
  assert (iov);
  assert (iovcnt > 0);
  assert (iovcnt <= IOV_MAX);


  total_len = SocketCommon_calculate_total_iov_len (iov, iovcnt);
  iov_copy = SocketCommon_alloc_iov_copy (iov, iovcnt, Socket_Failed);

  TRY
  {
    while (
        total_received < total_len
        && recvvall_iteration (socket, iov_copy, iovcnt, (ssize_t *)&received))
      total_received += (size_t)received;
  }
  EXCEPT (Socket_Closed)
  RERAISE;
  EXCEPT (Socket_Failed)
  RERAISE;
  FINALLY
  {
    free (iov_copy);
  }
  END_TRY;

  return (ssize_t)total_received;
}


static int
socket_wait_with_timeout (int fd,
                          short events,
                          int timeout_ms,
                          int64_t deadline_ms,
                          const char *op_name)
{
  int64_t remaining_ms;

  if (timeout_ms > 0)
    {
      remaining_ms = SocketTimeout_remaining_ms (deadline_ms);
      if (remaining_ms <= 0)
        return 0;

      if (SocketCommon_wait_for_fd (fd, events, (int)remaining_ms) <= 0)
        return 0;
    }
  else if (timeout_ms == -1)
    {
      if (SocketCommon_wait_for_fd (fd, events, -1) < 0)
        {
          SOCKET_ERROR_FMT ("poll() failed during %s", op_name);
          RAISE_MODULE_ERROR (Socket_Failed);
        }
    }

  return 1;
}


typedef ssize_t (*SocketIOFn) (T socket, void *buf, size_t len);


static ssize_t
socket_io_with_timeout (T socket,
                        void *buf,
                        size_t len,
                        int timeout_ms,
                        short poll_event,
                        SocketIOFn io_fn,
                        const char *op_name)
{
  volatile size_t total = 0;
  char *ptr;
  int fd;
  volatile int64_t deadline_ms;
  ssize_t result;

  assert (socket);
  assert (buf || len == 0);
  assert (io_fn);

  if (len == 0)
    return 0;

  fd = SocketBase_fd (socket->base);
  ptr = (char *)buf;
  deadline_ms = SocketTimeout_deadline_ms (timeout_ms);

  TRY
  {
    while (total < len)
      {
        if (!socket_wait_with_timeout (
                fd, poll_event, timeout_ms, deadline_ms, op_name))
          break;

        result = io_fn (socket, ptr + total, len - total);
        if (result > 0)
          total += (size_t)result;
        else if (result == 0)
          break;
      }
  }
  EXCEPT (Socket_Closed)
  RERAISE;
  EXCEPT (Socket_Failed)
  RERAISE;
  END_TRY;

  return (ssize_t)total;
}


static ssize_t
socket_send_with_timeout (T socket, const void *buf, size_t len, int timeout_ms)
{
  return socket_io_with_timeout (socket,
                                 (void *)buf,
                                 len,
                                 timeout_ms,
                                 POLLOUT,
                                 (SocketIOFn)Socket_send,
                                 "send");
}


static ssize_t
socket_recv_with_timeout (T socket, void *buf, size_t len, int timeout_ms)
{
  return socket_io_with_timeout (
      socket, buf, len, timeout_ms, POLLIN, (SocketIOFn)Socket_recv, "recv");
}


ssize_t
Socket_sendall_timeout (T socket, const void *buf, size_t len, int timeout_ms)
{
  return socket_send_with_timeout (socket, buf, len, timeout_ms);
}


ssize_t
Socket_recvall_timeout (T socket, void *buf, size_t len, int timeout_ms)
{
  return socket_recv_with_timeout (socket, buf, len, timeout_ms);
}


ssize_t
Socket_sendv_timeout (T socket,
                      const struct iovec *iov,
                      int iovcnt,
                      int timeout_ms)
{
  int fd;

  assert (socket);
  assert (iov);
  assert (iovcnt > 0);
  assert (iovcnt <= IOV_MAX);

  fd = SocketBase_fd (socket->base);


  if (timeout_ms != 0)
    {
      int ready = SocketCommon_wait_for_fd (fd, POLLOUT, timeout_ms);
      if (ready == 0)
        return 0;
      if (ready < 0)
        {
          SOCKET_ERROR_FMT ("poll() failed during sendv");
          RAISE_MODULE_ERROR (Socket_Failed);
        }
    }

  return socket_sendv_internal (socket, iov, iovcnt, 0);
}


ssize_t
Socket_recvv_timeout (T socket, struct iovec *iov, int iovcnt, int timeout_ms)
{
  int fd;

  assert (socket);
  assert (iov);
  assert (iovcnt > 0);
  assert (iovcnt <= IOV_MAX);

  fd = SocketBase_fd (socket->base);


  if (timeout_ms != 0)
    {
      int ready = SocketCommon_wait_for_fd (fd, POLLIN, timeout_ms);
      if (ready == 0)
        return 0;
      if (ready < 0)
        {
          SOCKET_ERROR_FMT ("poll() failed during recvv");
          RAISE_MODULE_ERROR (Socket_Failed);
        }
    }

  return socket_recvv_internal (socket, iov, iovcnt, 0);
}

#ifdef __linux__


static void
close_pipe_fds (int pipe_fds[2])
{
  close (pipe_fds[0]);
  close (pipe_fds[1]);
}


static ssize_t
handle_splice_error (int saved_errno, const char *direction)
{
  if (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK)
    return 0;

  if (saved_errno == EPIPE || saved_errno == ECONNRESET)
    {
      SOCKET_ERROR_MSG ("Connection closed during splice");
      RAISE_MODULE_ERROR (Socket_Closed);
    }

  SOCKET_ERROR_FMT ("splice() %s failed", direction);
  RAISE_MODULE_ERROR (Socket_Failed);
}


static void
splice_create_pipe (int pipe_fds[2])
{
  if (pipe (pipe_fds) < 0)
    {
      int saved_errno = errno;
      if (saved_errno == EMFILE || saved_errno == ENFILE)
        SOCKET_ERROR_FMT ("pipe() failed: too many open file descriptors "
                          "(consider increasing ulimit)");
      else if (saved_errno == ENOMEM)
        SOCKET_ERROR_FMT ("pipe() failed: insufficient kernel memory");
      else
        SOCKET_ERROR_FMT ("pipe() failed for splice");
      errno = saved_errno;
      RAISE_MODULE_ERROR (Socket_Failed);
    }
}

ssize_t
Socket_splice (T socket_in, T socket_out, size_t len)
{
  int fd_in, fd_out;
  int pipe_fds[2];
  ssize_t spliced_in, spliced_out;
  size_t chunk_size;

  assert (socket_in);
  assert (socket_out);

  fd_in = SocketBase_fd (socket_in->base);
  fd_out = SocketBase_fd (socket_out->base);
  chunk_size = (len > 0) ? len : SOCKET_SPLICE_CHUNK_SIZE;

  splice_create_pipe (pipe_fds);


  spliced_in = splice (fd_in,
                       NULL,
                       pipe_fds[1],
                       NULL,
                       chunk_size,
                       SPLICE_F_MOVE | SPLICE_F_NONBLOCK);

  if (spliced_in < 0)
    {
      int saved_errno = errno;
      close_pipe_fds (pipe_fds);
      return handle_splice_error (saved_errno, "from socket");
    }

  if (spliced_in == 0)
    {
      close_pipe_fds (pipe_fds);
      return 0;
    }


  spliced_out = splice (pipe_fds[0],
                        NULL,
                        fd_out,
                        NULL,
                        (size_t)spliced_in,
                        SPLICE_F_MOVE | SPLICE_F_NONBLOCK);

  close_pipe_fds (pipe_fds);

  if (spliced_out < 0)
    return handle_splice_error (errno, "to socket");

  return spliced_out;
}
#else

ssize_t
Socket_splice (T socket_in, T socket_out, size_t len)
{
  (void)socket_in;
  (void)socket_out;
  (void)len;
  return -1;
}
#endif


int
Socket_cork (T socket, int enable)
{
  int fd;
  int flag = enable ? 1 : 0;

  assert (socket);

  fd = SocketBase_fd (socket->base);

#if defined(__linux__) && defined(TCP_CORK)
  if (setsockopt (fd, IPPROTO_TCP, TCP_CORK, &flag, sizeof (flag)) < 0)
    return -1;
  return 0;
#elif (defined(__FreeBSD__) || defined(__APPLE__)) && defined(TCP_NOPUSH)
  if (setsockopt (fd, IPPROTO_TCP, TCP_NOPUSH, &flag, sizeof (flag)) < 0)
    return -1;
  return 0;
#else
  (void)fd;
  (void)flag;
  return -1;
#endif
}


ssize_t
Socket_peek (T socket, void *buf, size_t len)
{
  int fd;
  ssize_t result;

  assert (socket);
  assert (buf || len == 0);

  if (len == 0)
    return 0;

  fd = SocketBase_fd (socket->base);

  do
    {
      result = recv (fd, buf, len, MSG_PEEK | MSG_DONTWAIT);
    }
  while (result < 0 && errno == EINTR);

  if (result < 0)
    {
      if (errno == EAGAIN || errno == EWOULDBLOCK)
        return 0;
      if (errno == ECONNRESET || errno == EPIPE)
        {
          SOCKET_ERROR_MSG ("Connection closed during peek");
          RAISE_MODULE_ERROR (Socket_Closed);
        }
      SOCKET_ERROR_FMT ("recv(MSG_PEEK) failed");
      RAISE_MODULE_ERROR (Socket_Failed);
    }

  return result;
}


T
Socket_dup (T socket)
{
  int new_fd;
  T new_socket;

  assert (socket);

  new_fd = dup (SocketBase_fd (socket->base));
  if (new_fd < 0)
    {
      SOCKET_ERROR_FMT ("dup() failed");
      RAISE_MODULE_ERROR (Socket_Failed);
    }

  new_socket = Socket_new_from_fd (new_fd);
  if (!new_socket)
    {
      close (new_fd);
      SOCKET_ERROR_MSG ("Failed to create socket from duplicated fd");
      RAISE_MODULE_ERROR (Socket_Failed);
    }

  return new_socket;
}


T
Socket_dup2 (T socket, int target_fd)
{
  int new_fd;
  T new_socket;

  assert (socket);
  assert (target_fd >= 0);

  new_fd = dup2 (SocketBase_fd (socket->base), target_fd);
  if (new_fd < 0)
    {
      SOCKET_ERROR_FMT ("dup2() failed");
      RAISE_MODULE_ERROR (Socket_Failed);
    }

  new_socket = Socket_new_from_fd (new_fd);
  if (!new_socket)
    {
      close (new_fd);
      SOCKET_ERROR_MSG ("Failed to create socket from dup2'd fd");
      RAISE_MODULE_ERROR (Socket_Failed);
    }

  return new_socket;
}

#undef T
