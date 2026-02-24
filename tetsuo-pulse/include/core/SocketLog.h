/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETLOG_INCLUDED
#define SOCKETLOG_INCLUDED


#include <stdarg.h>
#include <stddef.h>

#include "core/SocketConfig.h"


typedef enum SocketLogLevel
{
  SOCKET_LOG_TRACE = 0,
  SOCKET_LOG_DEBUG,
  SOCKET_LOG_INFO,
  SOCKET_LOG_WARN,
  SOCKET_LOG_ERROR,
  SOCKET_LOG_FATAL
} SocketLogLevel;


typedef void (*SocketLogCallback) (void *userdata,
                                   SocketLogLevel level,
                                   const char *component,
                                   const char *message);


void SocketLog_setcallback (SocketLogCallback callback, void *userdata);


SocketLogCallback SocketLog_getcallback (void **userdata);


const char *SocketLog_levelname (SocketLogLevel level);


void SocketLog_emit (SocketLogLevel level,
                     const char *component,
                     const char *message);


void SocketLog_emitf (SocketLogLevel level,
                      const char *component,
                      const char *fmt,
                      ...) __attribute__ ((format (printf, 3, 4)));


void SocketLog_emitfv (SocketLogLevel level,
                       const char *component,
                       const char *fmt,
                       va_list args) __attribute__ ((format (printf, 3, 0)));


extern void SocketLog_setlevel (SocketLogLevel min_level);


extern SocketLogLevel SocketLog_getlevel (void);


#ifndef SOCKET_LOG_COMPONENT
#define SOCKET_LOG_COMPONENT "Socket"
#endif


#define SOCKET_LOG_TRACE_MSG(fmt, ...) \
  SocketLog_emitf (SOCKET_LOG_TRACE, SOCKET_LOG_COMPONENT, fmt, ##__VA_ARGS__)


#define SOCKET_LOG_DEBUG_MSG(fmt, ...) \
  SocketLog_emitf (SOCKET_LOG_DEBUG, SOCKET_LOG_COMPONENT, fmt, ##__VA_ARGS__)


#define SOCKET_LOG_INFO_MSG(fmt, ...) \
  SocketLog_emitf (SOCKET_LOG_INFO, SOCKET_LOG_COMPONENT, fmt, ##__VA_ARGS__)


#define SOCKET_LOG_WARN_MSG(fmt, ...) \
  SocketLog_emitf (SOCKET_LOG_WARN, SOCKET_LOG_COMPONENT, fmt, ##__VA_ARGS__)


#define SOCKET_LOG_ERROR_MSG(fmt, ...) \
  SocketLog_emitf (SOCKET_LOG_ERROR, SOCKET_LOG_COMPONENT, fmt, ##__VA_ARGS__)


#define SOCKET_LOG_FATAL_MSG(fmt, ...) \
  SocketLog_emitf (SOCKET_LOG_FATAL, SOCKET_LOG_COMPONENT, fmt, ##__VA_ARGS__)


#define SOCKET_LOG_TRACE_SAFE(msg) \
  SocketLog_emit (SOCKET_LOG_TRACE, SOCKET_LOG_COMPONENT, (msg))


#define SOCKET_LOG_DEBUG_SAFE(msg) \
  SocketLog_emit (SOCKET_LOG_DEBUG, SOCKET_LOG_COMPONENT, (msg))


#define SOCKET_LOG_INFO_SAFE(msg) \
  SocketLog_emit (SOCKET_LOG_INFO, SOCKET_LOG_COMPONENT, (msg))


#define SOCKET_LOG_WARN_SAFE(msg) \
  SocketLog_emit (SOCKET_LOG_WARN, SOCKET_LOG_COMPONENT, (msg))


#define SOCKET_LOG_ERROR_SAFE(msg) \
  SocketLog_emit (SOCKET_LOG_ERROR, SOCKET_LOG_COMPONENT, (msg))


#define SOCKET_LOG_FATAL_SAFE(msg) \
  SocketLog_emit (SOCKET_LOG_FATAL, SOCKET_LOG_COMPONENT, (msg))


#define SOCKET_LOG_ID_SIZE 37


typedef struct SocketLogContext
{
  char trace_id[SOCKET_LOG_ID_SIZE];
  char request_id[SOCKET_LOG_ID_SIZE];
  int connection_fd;
} SocketLogContext;


extern void SocketLog_setcontext (const SocketLogContext *ctx);


extern const SocketLogContext *SocketLog_getcontext (void);


extern void SocketLog_clearcontext (void);


typedef struct SocketLogField
{
  const char *key;
  const char *value;
} SocketLogField;


typedef void (*SocketLogStructuredCallback) (void *userdata,
                                             SocketLogLevel level,
                                             const char *component,
                                             const char *message,
                                             const SocketLogField *fields,
                                             size_t field_count,
                                             const SocketLogContext *context);


extern void
SocketLog_setstructuredcallback (SocketLogStructuredCallback callback,
                                 void *userdata);


extern void SocketLog_emit_structured (SocketLogLevel level,
                                       const char *component,
                                       const char *message,
                                       const SocketLogField *fields,
                                       size_t field_count);


#define SOCKET_LOG_FIELDS(...)       \
  (SocketLogField[]){ __VA_ARGS__ }, \
      (sizeof ((SocketLogField[]){ __VA_ARGS__ }) / sizeof (SocketLogField))

#endif
