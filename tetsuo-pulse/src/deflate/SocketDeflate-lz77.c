/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "deflate/SocketDeflate.h"

#include "core/Arena.h"

#include <string.h>


struct SocketDeflate_Matcher
{
  uint16_t head[DEFLATE_HASH_SIZE];


  uint16_t prev[DEFLATE_WINDOW_SIZE];


  const uint8_t *window;
  size_t window_size;


  int chain_limit;
  int good_length;
  int nice_length;

  Arena_T arena;
};


static inline uint32_t
deflate_hash3 (const uint8_t *s)
{
  return ((uint32_t)s[0] << 10) ^ ((uint32_t)s[1] << 5) ^ s[2];
}


SocketDeflate_Matcher_T
SocketDeflate_Matcher_new (Arena_T arena)
{
  SocketDeflate_Matcher_T matcher;

  matcher = ALLOC (arena, sizeof (*matcher));


  memset (matcher->head, 0, sizeof (matcher->head));


  memset (matcher->prev, 0, sizeof (matcher->prev));


  matcher->window = NULL;
  matcher->window_size = 0;


  matcher->chain_limit = DEFLATE_CHAIN_LIMIT;
  matcher->good_length = DEFLATE_GOOD_LENGTH;
  matcher->nice_length = DEFLATE_NICE_LENGTH;

  matcher->arena = arena;

  return matcher;
}

void
SocketDeflate_Matcher_init (SocketDeflate_Matcher_T matcher,
                            const uint8_t *data,
                            size_t size)
{
  memset (matcher->head, 0, sizeof (matcher->head));
  memset (matcher->prev, 0, sizeof (matcher->prev));


  matcher->window = data;
  matcher->window_size = size;
}

void
SocketDeflate_Matcher_set_limits (SocketDeflate_Matcher_T matcher,
                                  int chain_limit,
                                  int good_len,
                                  int nice_len)
{
  if (chain_limit > 0)
    matcher->chain_limit = chain_limit;
  if (good_len > 0)
    matcher->good_length = good_len;
  if (nice_len > 0)
    matcher->nice_length = nice_len;
}

void
SocketDeflate_Matcher_insert (SocketDeflate_Matcher_T matcher, size_t pos)
{
  uint32_t hash;
  size_t wrapped_pos;


  if (pos + DEFLATE_MIN_MATCH > matcher->window_size)
    return;

  hash = deflate_hash3 (matcher->window + pos) & (DEFLATE_HASH_SIZE - 1);
  wrapped_pos = pos & (DEFLATE_WINDOW_SIZE - 1);


  matcher->prev[wrapped_pos] = matcher->head[hash];


  matcher->head[hash] = (uint16_t)(pos + 1);
}


static uint16_t
get_next_in_chain (SocketDeflate_Matcher_T matcher, size_t cur)
{
  return matcher->prev[cur & (DEFLATE_WINDOW_SIZE - 1)];
}


static size_t
try_match (const uint8_t *scan,
           const uint8_t *scan_end,
           const uint8_t *cmp,
           size_t best_len)
{
  if (best_len >= DEFLATE_MIN_MATCH && cmp[best_len] != scan[best_len])
    return 0;


  if (cmp[0] != scan[0] || cmp[1] != scan[1] || cmp[2] != scan[2])
    return 0;


  const uint8_t *s = scan + DEFLATE_MIN_MATCH;
  const uint8_t *c = cmp + DEFLATE_MIN_MATCH;

  while (s < scan_end && *s == *c)
    {
      s++;
      c++;
    }

  return s - scan;
}

int
SocketDeflate_Matcher_find (SocketDeflate_Matcher_T matcher,
                            size_t pos,
                            SocketDeflate_Match *match)
{
  uint32_t hash;
  uint16_t cur_plus1;
  size_t best_len = DEFLATE_MIN_MATCH - 1;
  size_t best_dist = 0;
  size_t max_len;
  const uint8_t *window;
  const uint8_t *scan;
  const uint8_t *scan_end;


  if (pos + DEFLATE_MIN_MATCH > matcher->window_size)
    return 0;

  window = matcher->window;
  hash = deflate_hash3 (window + pos) & (DEFLATE_HASH_SIZE - 1);
  cur_plus1 = matcher->head[hash];

  if (cur_plus1 == 0)
    return 0;


  max_len = matcher->window_size - pos;
  if (max_len > DEFLATE_MAX_MATCH)
    max_len = DEFLATE_MAX_MATCH;

  scan = window + pos;
  scan_end = scan + max_len;


  for (int chain_count = 0; chain_count < matcher->chain_limit; chain_count++)
    {
      if (cur_plus1 == 0)
        break;

      size_t cur = cur_plus1 - 1;
      size_t dist = pos - cur;

      if (dist > DEFLATE_WINDOW_SIZE || dist == 0)
        break;

      size_t len = try_match (scan, scan_end, window + cur, best_len);

      if (len > best_len)
        {
          best_len = len;
          best_dist = dist;

          if (len >= (size_t)matcher->nice_length)
            break;
        }

      cur_plus1 = get_next_in_chain (matcher, cur);
    }

  if (best_len >= DEFLATE_MIN_MATCH)
    {
      match->length = (uint16_t)best_len;
      match->distance = (uint16_t)best_dist;
      return 1;
    }

  return 0;
}

int
SocketDeflate_Matcher_should_defer (SocketDeflate_Matcher_T matcher,
                                    size_t pos,
                                    unsigned int cur_len)
{
  SocketDeflate_Match lookahead;


  if (cur_len >= (unsigned int)matcher->good_length)
    return 0;


  if (pos + 1 + DEFLATE_MIN_MATCH <= matcher->window_size)
    {
      if (SocketDeflate_Matcher_find (matcher, pos + 1, &lookahead))
        {
          if (lookahead.length > cur_len)
            return 1;
        }
    }

  return 0;
}
