/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETHTTP_PRIVATE_INCLUDED
#define SOCKETHTTP_PRIVATE_INCLUDED

#include "core/SocketUtil.h"
#include "http/SocketHTTP.h"
#include <string.h>

#define SOCKETHTTP_HEADER_BUCKETS 32
#define SOCKETHTTP_HEADER_BUCKET_MASK (SOCKETHTTP_HEADER_BUCKETS - 1)

typedef struct HeaderEntry
{
  char *name;
  size_t name_len;
  char *value;
  size_t value_len;
  unsigned hash;
  struct HeaderEntry *hash_next;
  struct HeaderEntry *list_next;
  struct HeaderEntry *list_prev;
  int is_ref;
} HeaderEntry;

struct SocketHTTP_Headers
{
  Arena_T arena;
  HeaderEntry *buckets[SOCKETHTTP_HEADER_BUCKETS];
  HeaderEntry *first;
  HeaderEntry *last;
  size_t count;
  size_t total_size;
  int dos_chain_warnings;
};

static inline int
sockethttp_name_equal (const char *a, size_t a_len, const char *b, size_t b_len)
{
  if (a_len != b_len)
    return 0;
  return strncasecmp (a, b, a_len) == 0;
}

typedef enum
{
  URI_STATE_START,
  URI_STATE_SCHEME,
  URI_STATE_SCHEME_COLON,
  URI_STATE_AUTHORITY_START,
  URI_STATE_AUTHORITY,
  URI_STATE_HOST,
  URI_STATE_HOST_IPV6,
  URI_STATE_PORT,
  URI_STATE_PATH,
  URI_STATE_QUERY,
  URI_STATE_FRAGMENT
} URIParserState;

extern const unsigned char sockethttp_tchar_table[256];
#define SOCKETHTTP_IS_TCHAR(c) (sockethttp_tchar_table[(unsigned char)(c)])

extern const unsigned char sockethttp_uri_unreserved[256];
#define SOCKETHTTP_IS_UNRESERVED(c) \
  (sockethttp_uri_unreserved[(unsigned char)(c)])

extern const unsigned char sockethttp_hex_value[256];
#define SOCKETHTTP_HEX_VALUE(c) (sockethttp_hex_value[(unsigned char)(c)])
#define HEX_INVALID 255

static inline const char *
sockethttp_skip_whitespace (const char *p)
{
  while (*p == ' ' || *p == '\t')
    p++;
  return p;
}

static inline const char *
sockethttp_skip_delimiters (const char *p)
{
  while (*p == ' ' || *p == '\t' || *p == ',')
    p++;
  return p;
}

static inline int
sockethttp_is_token_boundary (char c)
{
  return c == '\0' || c == ',' || c == ' ' || c == '\t';
}


static inline int
sockethttp_is_token_valid (const char *s, size_t len)
{
  for (size_t i = 0; i < len; i++)
    {
      if (!SOCKETHTTP_IS_TCHAR (s[i]))
        return 0;
    }
  return 1;
}


static inline int
is_default_http_port (int port, int is_https)
{
  return port == -1
         || port == (is_https ? HTTPS_DEFAULT_PORT : HTTP_DEFAULT_PORT);
}


static inline const char *
skip_ows (const char *p, const char *end)
{
  while (p < end && (*p == ' ' || *p == '\t'))
    p++;
  return p;
}

#endif
