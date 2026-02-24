/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETUTIL_MUTEXARENA_H
#define SOCKETUTIL_MUTEXARENA_H


#include <pthread.h>
#include <stdlib.h>

#include "core/Arena.h"
#include "core/Except.h"
#include "core/SocketError.h"
#include "core/SocketUtil/Exception.h"


#define SOCKET_MUTEX_LOCK_OR_RAISE(mutex_ptr, module, exc)   \
  do                                                         \
    {                                                        \
      int _lock_err = pthread_mutex_lock (mutex_ptr);        \
      if (_lock_err != 0)                                    \
        SOCKET_RAISE_MSG (module,                            \
                          exc,                               \
                          "pthread_mutex_lock failed: %s",   \
                          Socket_safe_strerror (_lock_err)); \
    }                                                        \
  while (0)


#define SOCKET_MUTEX_UNLOCK(mutex_ptr) (void)pthread_mutex_unlock (mutex_ptr)


#define SOCKET_WITH_MUTEX(mutex_ptr, module, exc, code)    \
  do                                                       \
    {                                                      \
      SOCKET_MUTEX_LOCK_OR_RAISE (mutex_ptr, module, exc); \
      TRY{ code } FINALLY                                  \
      {                                                    \
        SOCKET_MUTEX_UNLOCK (mutex_ptr);                   \
      }                                                    \
      END_TRY;                                             \
    }                                                      \
  while (0)


typedef enum
{
  SOCKET_MUTEX_SHUTDOWN = -1,
  SOCKET_MUTEX_UNINITIALIZED = 0,
  SOCKET_MUTEX_INITIALIZED = 1
} SocketMutexState;


#define SOCKET_MUTEX_ARENA_FIELDS \
  pthread_mutex_t mutex;          \
  Arena_T arena;                  \
  SocketMutexState initialized


#define SOCKET_MUTEX_ARENA_INIT(obj, module_name, exc_var)         \
  do                                                               \
    {                                                              \
      (obj)->initialized = SOCKET_MUTEX_UNINITIALIZED;             \
      if (pthread_mutex_init (&(obj)->mutex, NULL) != 0)           \
        {                                                          \
          SOCKET_RAISE_MSG (                                       \
              module_name, exc_var, "Failed to initialize mutex"); \
        }                                                          \
      (obj)->initialized = SOCKET_MUTEX_INITIALIZED;               \
    }                                                              \
  while (0)


#define SOCKET_MUTEX_ARENA_DESTROY(obj)                    \
  do                                                       \
    {                                                      \
      if ((obj)->initialized == SOCKET_MUTEX_INITIALIZED)  \
        {                                                  \
          pthread_mutex_destroy (&(obj)->mutex);           \
          (obj)->initialized = SOCKET_MUTEX_UNINITIALIZED; \
        }                                                  \
    }                                                      \
  while (0)


#define SOCKET_MUTEX_ARENA_ALLOC(obj, size)                              \
  ((obj)->arena ? Arena_alloc ((obj)->arena, (size), __FILE__, __LINE__) \
                : malloc (size))


#define SOCKET_MUTEX_ARENA_CALLOC(obj, count, size)                       \
  ((obj)->arena                                                           \
       ? Arena_calloc ((obj)->arena, (count), (size), __FILE__, __LINE__) \
       : calloc ((count), (size)))


#define SOCKET_MUTEX_ARENA_FREE(obj, ptr)        \
  do                                             \
    {                                            \
      if ((obj)->arena == NULL && (ptr) != NULL) \
        {                                        \
          free (ptr);                            \
        }                                        \
    }                                            \
  while (0)

#endif
