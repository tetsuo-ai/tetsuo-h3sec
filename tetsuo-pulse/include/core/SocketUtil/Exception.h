/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETUTIL_EXCEPTION_H
#define SOCKETUTIL_EXCEPTION_H


#include "core/Except.h"
#include "core/SocketError.h"
#include "core/SocketUtil/Error.h"


#define SOCKET_DECLARE_MODULE_EXCEPTION(module_name) \
  static __thread Except_T module_name##_DetailedException


#define SOCKET_RAISE_MODULE_ERROR(module_name, exception)        \
  do                                                             \
    {                                                            \
      module_name##_DetailedException = (exception);             \
      module_name##_DetailedException.reason = socket_error_buf; \
      RAISE (module_name##_DetailedException);                   \
    }                                                            \
  while (0)


#define SOCKET_RAISE_FMT(module_name, exception, fmt, ...) \
  do                                                       \
    {                                                      \
      SOCKET_ERROR_FMT (fmt, ##__VA_ARGS__);               \
      SOCKET_RAISE_MODULE_ERROR (module_name, exception);  \
    }                                                      \
  while (0)


#define SOCKET_RAISE_MSG(module_name, exception, fmt, ...) \
  do                                                       \
    {                                                      \
      SOCKET_ERROR_MSG (fmt, ##__VA_ARGS__);               \
      SOCKET_RAISE_MODULE_ERROR (module_name, exception);  \
    }                                                      \
  while (0)


#endif
