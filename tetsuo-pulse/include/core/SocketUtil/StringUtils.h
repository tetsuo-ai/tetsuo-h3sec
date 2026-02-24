/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETUTIL_STRINGUTILS_H
#define SOCKETUTIL_STRINGUTILS_H


#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include "core/Arena.h"


#define SOCKET_SNPRINTF_CHECK(ret, buflen) \
  ((ret) < 0 || (size_t)(ret) >= (buflen) ? -1 : (ret))


static inline char *
socket_util_arena_strdup (Arena_T arena, const char *str)
{
  size_t len;
  char *copy;

  if (str == NULL)
    return NULL;

  len = strlen (str);
  copy = Arena_alloc (arena, len + 1, __FILE__, __LINE__);
  if (copy != NULL)
    memcpy (copy, str, len + 1);

  return copy;
}


static inline char *
socket_util_arena_strndup (Arena_T arena, const char *str, size_t maxlen)
{
  size_t len;
  char *copy;

  if (str == NULL)
    return NULL;

  len = strnlen (str, maxlen);

  copy = Arena_alloc (arena, len + 1, __FILE__, __LINE__);
  if (copy != NULL)
    {
      memcpy (copy, str, len);
      copy[len] = '\0';
    }

  return copy;
}


static inline char *
socket_util_arena_strdup_len (Arena_T arena, const char *str, size_t len)
{
  char *copy;

  if (str == NULL)
    return NULL;

  copy = Arena_alloc (arena, len + 1, __FILE__, __LINE__);
  if (copy != NULL)
    {
      if (len > 0)
        memcpy (copy, str, len);
      copy[len] = '\0';
    }

  return copy;
}


static inline char *
arena_strndup (Arena_T arena, const char *src, size_t len)
{
  return socket_util_arena_strdup_len (arena, src, len);
}


static inline void
socket_util_safe_copy_ip (char *dest, const char *src, size_t max_len)
{
  if (max_len == 0)
    return;
  strncpy (dest, src, max_len - 1);
  dest[max_len - 1] = '\0';
}


static inline bool
socket_util_safe_strncpy (char *dest, const char *src, size_t max_len)
{
  size_t src_len;

  if (max_len == 0)
    return false;

  src_len = strlen (src);


#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstringop-truncation"
#endif
  strncpy (dest, src, max_len - 1);
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
  dest[max_len - 1] = '\0';


  return src_len < max_len;
}

#endif
