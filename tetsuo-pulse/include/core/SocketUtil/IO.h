/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETUTIL_IO_H
#define SOCKETUTIL_IO_H


#include <errno.h>
#include <stddef.h>
#include <unistd.h>


static inline int
socket_util_write_all_eintr (int fd, const void *buf, size_t len)
{
  const char *data = buf;
  size_t remaining = len;

  while (remaining > 0)
    {
      ssize_t n = write (fd, data, remaining);
      if (n <= 0)
        {
          if (n < 0 && errno == EINTR)
            continue;
          return -1;
        }
      data += n;
      remaining -= (size_t)n;
    }
  return 0;
}


static inline int
socket_util_read_all_eintr (int fd, void *buf, size_t len)
{
  char *data = buf;
  size_t remaining = len;

  while (remaining > 0)
    {
      ssize_t n = read (fd, data, remaining);
      if (n <= 0)
        {
          if (n < 0 && errno == EINTR)
            continue;
          return -1;
        }
      data += n;
      remaining -= (size_t)n;
    }
  return 0;
}

#endif
