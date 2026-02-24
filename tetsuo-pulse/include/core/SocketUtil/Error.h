/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETUTIL_ERROR_H
#define SOCKETUTIL_ERROR_H


#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "core/SocketError.h"
#include "core/SocketLog.h"


#define SOCKET_ERROR_FMT(fmt, ...)                                   \
  do                                                                 \
    {                                                                \
      socket_last_errno = errno;                                     \
      char tmp_buf[SOCKET_ERROR_BUFSIZE];                            \
      int _socket_error_ret                                          \
          = snprintf (tmp_buf,                                       \
                      sizeof (tmp_buf),                              \
                      fmt " (errno: %d - %s)",                       \
                      ##__VA_ARGS__,                                 \
                      socket_last_errno,                             \
                      Socket_safe_strerror (socket_last_errno));     \
      memcpy (socket_error_buf, tmp_buf, SOCKET_ERROR_BUFSIZE);      \
      socket_error_buf[SOCKET_ERROR_BUFSIZE - 1] = '\0';             \
      SOCKET_ERROR_APPLY_TRUNCATION (_socket_error_ret);             \
      (void)_socket_error_ret;                                       \
      SocketLog_emit (                                               \
          SOCKET_LOG_ERROR, SOCKET_LOG_COMPONENT, socket_error_buf); \
    }                                                                \
  while (0)


#define SOCKET_ERROR_MSG(fmt, ...)                                    \
  do                                                                  \
    {                                                                 \
      socket_last_errno = errno;                                      \
      char tmp_buf[SOCKET_ERROR_BUFSIZE];                             \
      int _socket_error_ret                                           \
          = snprintf (tmp_buf, sizeof (tmp_buf), fmt, ##__VA_ARGS__); \
      memcpy (socket_error_buf, tmp_buf, SOCKET_ERROR_BUFSIZE);       \
      socket_error_buf[SOCKET_ERROR_BUFSIZE - 1] = '\0';              \
      SOCKET_ERROR_APPLY_TRUNCATION (_socket_error_ret);              \
      (void)_socket_error_ret;                                        \
      SocketLog_emit (                                                \
          SOCKET_LOG_ERROR, SOCKET_LOG_COMPONENT, socket_error_buf);  \
    }                                                                 \
  while (0)

#endif
