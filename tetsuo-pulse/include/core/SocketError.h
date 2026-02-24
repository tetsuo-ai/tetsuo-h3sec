/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETERROR_INCLUDED
#define SOCKETERROR_INCLUDED


#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "core/SocketConfig.h"


typedef enum SocketErrorCode
{
  SOCKET_ERROR_NONE = 0,
  SOCKET_ERROR_EINVAL,
  SOCKET_ERROR_EACCES,
  SOCKET_ERROR_EADDRINUSE,
  SOCKET_ERROR_EADDRNOTAVAIL,
  SOCKET_ERROR_EAFNOSUPPORT,
  SOCKET_ERROR_EAGAIN,
  SOCKET_ERROR_EALREADY,
  SOCKET_ERROR_EBADF,
  SOCKET_ERROR_ECONNREFUSED,
  SOCKET_ERROR_ECONNRESET,
  SOCKET_ERROR_EFAULT,
  SOCKET_ERROR_EHOSTUNREACH,
  SOCKET_ERROR_EINPROGRESS,
  SOCKET_ERROR_EINTR,
  SOCKET_ERROR_EISCONN,
  SOCKET_ERROR_EMFILE,
  SOCKET_ERROR_ENETUNREACH,
  SOCKET_ERROR_ENOBUFS,
  SOCKET_ERROR_ENOMEM,
  SOCKET_ERROR_ENOTCONN,
  SOCKET_ERROR_ENOTSOCK,
  SOCKET_ERROR_EOPNOTSUPP,
  SOCKET_ERROR_EPIPE,
  SOCKET_ERROR_EPROTONOSUPPORT,
  SOCKET_ERROR_ETIMEDOUT,
  SOCKET_ERROR_EWOULDBLOCK,
  SOCKET_ERROR_UNKNOWN
} SocketErrorCode;


#ifdef _WIN32
extern __declspec (thread) char socket_error_buf[SOCKET_ERROR_BUFSIZE];
extern __declspec (thread) int socket_last_errno;
#else
extern __thread char socket_error_buf[SOCKET_ERROR_BUFSIZE];
extern __thread int socket_last_errno;
#endif


#define SOCKET_ERROR_APPLY_TRUNCATION(ret)                              \
  do                                                                    \
    {                                                                   \
      if ((ret) >= (int)SOCKET_ERROR_BUFSIZE)                           \
        {                                                               \
          socket_error_buf[SOCKET_ERROR_BUFSIZE - 1] = '\0';            \
          if (SOCKET_ERROR_BUFSIZE >= SOCKET_ERROR_TRUNCATION_SIZE + 1) \
            {                                                           \
              memcpy (socket_error_buf + SOCKET_ERROR_BUFSIZE           \
                          - SOCKET_ERROR_TRUNCATION_SIZE,               \
                      SOCKET_ERROR_TRUNCATION_MARKER,                   \
                      SOCKET_ERROR_TRUNCATION_SIZE - 1);                \
              socket_error_buf[SOCKET_ERROR_BUFSIZE - 1] = '\0';        \
            }                                                           \
        }                                                               \
    }                                                                   \
  while (0)


extern const char *Socket_GetLastError (void);


extern int Socket_geterrno (void);


extern SocketErrorCode Socket_geterrorcode (void);


const char *Socket_safe_strerror (int errnum);


#define SOCKET_ENOMEM "Out of memory"
#define SOCKET_EINVAL "Invalid argument"
#define SOCKET_ECONNREFUSED "Connection refused"
#define SOCKET_ETIMEDOUT "Operation timed out"
#define SOCKET_EADDRINUSE "Address already in use"
#define SOCKET_ENETUNREACH "Network unreachable"
#define SOCKET_EHOSTUNREACH "Host unreachable"
#define SOCKET_EPIPE "Broken pipe"
#define SOCKET_ECONNRESET "Connection reset by peer"


typedef enum SocketErrorCategory
{
  SOCKET_ERROR_CATEGORY_NETWORK = 0,
  SOCKET_ERROR_CATEGORY_PROTOCOL,

  SOCKET_ERROR_CATEGORY_APPLICATION,

  SOCKET_ERROR_CATEGORY_TIMEOUT,

  SOCKET_ERROR_CATEGORY_RESOURCE,
  SOCKET_ERROR_CATEGORY_UNKNOWN,
  SOCKET_ERROR_CATEGORY_COUNT
} SocketErrorCategory;


extern SocketErrorCategory SocketError_categorize_errno (int err);


extern const char *SocketError_category_name (SocketErrorCategory category);


extern int SocketError_is_retryable_errno (int err);

#endif
