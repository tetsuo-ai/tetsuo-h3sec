/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNSCACHE_PRIVATE_H
#define SOCKETDNSCACHE_PRIVATE_H


#include <stdint.h>

#include "core/SocketUtil/Core.h"
#include "core/SocketUtil/Hash.h"


static inline unsigned
dns_cache_hash_tuple_raw (const char *name,
                          uint16_t qtype,
                          uint16_t qclass,
                          uint32_t seed)
{
  unsigned hash = SOCKET_UTIL_DJB2_SEED;


  hash = DJB2_STEP_XOR (hash, seed);


  for (const char *p = name; *p; p++)
    {
      unsigned char c = ASCII_TOLOWER ((unsigned char)*p);
      hash = DJB2_STEP_XOR (hash, c);
    }


  hash = DJB2_STEP_XOR (hash, qtype);
  hash = DJB2_STEP_XOR (hash, qclass);

  return hash;
}


static inline unsigned
dns_cache_hash_tuple (const char *name,
                      uint16_t qtype,
                      uint16_t qclass,
                      uint32_t seed,
                      unsigned table_size)
{
  return dns_cache_hash_tuple_raw (name, qtype, qclass, seed) % table_size;
}


#define DNS_LRU_REMOVE(head_ptr, tail_ptr, entry)        \
  do                                                     \
    {                                                    \
      if ((entry)->lru_prev)                             \
        (entry)->lru_prev->lru_next = (entry)->lru_next; \
      else                                               \
        (head_ptr) = (entry)->lru_next;                  \
                                                         \
      if ((entry)->lru_next)                             \
        (entry)->lru_next->lru_prev = (entry)->lru_prev; \
      else                                               \
        (tail_ptr) = (entry)->lru_prev;                  \
                                                         \
      (entry)->lru_prev = NULL;                          \
      (entry)->lru_next = NULL;                          \
    }                                                    \
  while (0)


#define DNS_LRU_INSERT_HEAD(head_ptr, tail_ptr, entry) \
  do                                                   \
    {                                                  \
      (entry)->lru_prev = NULL;                        \
      (entry)->lru_next = (head_ptr);                  \
                                                       \
      if ((head_ptr))                                  \
        (head_ptr)->lru_prev = (entry);                \
      else                                             \
        (tail_ptr) = (entry);                          \
                                                       \
      (head_ptr) = (entry);                            \
    }                                                  \
  while (0)


#define DNS_LRU_TOUCH(head_ptr, tail_ptr, entry)                 \
  do                                                             \
    {                                                            \
      if ((entry) != (head_ptr))                                 \
        {                                                        \
          DNS_LRU_REMOVE ((head_ptr), (tail_ptr), (entry));      \
          DNS_LRU_INSERT_HEAD ((head_ptr), (tail_ptr), (entry)); \
        }                                                        \
    }                                                            \
  while (0)

#endif
