/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "dns/SocketDNSServfailCache.h"
#include "dns/SocketDNSCache-private.h"
#include "core/Arena.h"
#include "core/SocketCrypto.h"
#include "core/SocketUtil.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define T SocketDNSServfailCache_T


#define SERVFAIL_HASH_SIZE 127


struct ServfailCacheEntry
{
  char name[DNS_SERVFAIL_MAX_NAME + 1];
  char nameserver[DNS_SERVFAIL_MAX_NS + 1];
  uint16_t qtype;
  uint16_t qclass;
  uint32_t ttl;
  int64_t insert_time_ms;
  struct ServfailCacheEntry *hash_next;
  struct ServfailCacheEntry *lru_prev;
  struct ServfailCacheEntry *lru_next;
};


struct T
{
  Arena_T arena;
  pthread_mutex_t mutex;

  struct ServfailCacheEntry *hash_table[SERVFAIL_HASH_SIZE];
  struct ServfailCacheEntry *lru_head;
  struct ServfailCacheEntry *lru_tail;

  size_t size;
  size_t max_entries;


  uint32_t hash_seed;


  uint64_t hits;
  uint64_t misses;
  uint64_t insertions;
  uint64_t evictions;
  uint64_t expirations;
};


static unsigned
compute_hash (T cache,
              const char *name,
              uint16_t qtype,
              uint16_t qclass,
              const char *nameserver)
{
  unsigned hash
      = dns_cache_hash_tuple_raw (name, qtype, qclass, cache->hash_seed);


  for (const char *p = nameserver; *p; p++)
    hash = DJB2_STEP_XOR (hash, (unsigned char)*p);

  return hash % SERVFAIL_HASH_SIZE;
}


#define lru_remove(cache, entry) \
  DNS_LRU_REMOVE ((cache)->lru_head, (cache)->lru_tail, (entry))
#define lru_add_head(cache, entry) \
  DNS_LRU_INSERT_HEAD ((cache)->lru_head, (cache)->lru_tail, (entry))
#define lru_touch(cache, entry) \
  DNS_LRU_TOUCH ((cache)->lru_head, (cache)->lru_tail, (entry))


static void
hash_remove (T cache, struct ServfailCacheEntry *entry, unsigned bucket)
{
  struct ServfailCacheEntry **pp = &cache->hash_table[bucket];
  while (*pp)
    {
      if (*pp == entry)
        {
          *pp = entry->hash_next;
          entry->hash_next = NULL;
          return;
        }
      pp = &(*pp)->hash_next;
    }
}


static void
entry_free (T cache, struct ServfailCacheEntry *entry)
{
  unsigned bucket = compute_hash (
      cache, entry->name, entry->qtype, entry->qclass, entry->nameserver);

  hash_remove (cache, entry, bucket);
  lru_remove (cache, entry);
  cache->size--;
}


static void
evict_lru (T cache)
{
  if (cache->lru_tail)
    {
      entry_free (cache, cache->lru_tail);
      cache->evictions++;
    }
}


static struct ServfailCacheEntry *
find_entry (T cache,
            const char *normalized_name,
            uint16_t qtype,
            uint16_t qclass,
            const char *nameserver)
{
  unsigned bucket
      = compute_hash (cache, normalized_name, qtype, qclass, nameserver);
  struct ServfailCacheEntry *entry = cache->hash_table[bucket];

  while (entry)
    {
      if (entry->qtype == qtype && entry->qclass == qclass
          && strcasecmp (entry->name, normalized_name) == 0
          && strcmp (entry->nameserver, nameserver) == 0)
        return entry;
      entry = entry->hash_next;
    }

  return NULL;
}


static void
hash_insert (T cache, struct ServfailCacheEntry *entry)
{
  unsigned bucket = compute_hash (
      cache, entry->name, entry->qtype, entry->qclass, entry->nameserver);
  entry->hash_next = cache->hash_table[bucket];
  cache->hash_table[bucket] = entry;
}


static struct ServfailCacheEntry *
entry_alloc (T cache)
{
  return Arena_alloc (
      cache->arena, sizeof (struct ServfailCacheEntry), __FILE__, __LINE__);
}


T
SocketDNSServfailCache_new (Arena_T arena)
{
  if (arena == NULL)
    return NULL;

  T cache = Arena_alloc (arena, sizeof (*cache), __FILE__, __LINE__);
  if (cache == NULL)
    return NULL;

  memset (cache, 0, sizeof (*cache));
  cache->arena = arena;
  cache->max_entries = DNS_SERVFAIL_DEFAULT_MAX;


  cache->hash_seed = SocketCrypto_random_uint32 ();

  if (pthread_mutex_init (&cache->mutex, NULL) != 0)
    return NULL;

  return cache;
}

void
SocketDNSServfailCache_free (T *cache)
{
  if (cache == NULL || *cache == NULL)
    return;

  pthread_mutex_destroy (&(*cache)->mutex);


  *cache = NULL;
}

SocketDNS_ServfailCacheResult
SocketDNSServfailCache_lookup (T cache,
                               const char *qname,
                               uint16_t qtype,
                               uint16_t qclass,
                               const char *nameserver,
                               SocketDNS_ServfailCacheEntry *entry)
{
  if (cache == NULL || qname == NULL || nameserver == NULL)
    return DNS_SERVFAIL_MISS;

  char normalized[DNS_SERVFAIL_MAX_NAME + 1];
  socket_util_normalize_hostname (normalized, qname, DNS_SERVFAIL_MAX_NAME + 1);

  int64_t now_ms = Socket_get_monotonic_ms ();
  SocketDNS_ServfailCacheResult result = DNS_SERVFAIL_MISS;

  pthread_mutex_lock (&cache->mutex);

  struct ServfailCacheEntry *found
      = find_entry (cache, normalized, qtype, qclass, nameserver);

  if (found)
    {
      if (socket_util_ttl_expired (found->insert_time_ms, found->ttl, now_ms))
        {
          entry_free (cache, found);
          cache->expirations++;
          found = NULL;
        }
      else
        {
          result = DNS_SERVFAIL_HIT;
          cache->hits++;
          lru_touch (cache, found);
        }
    }


  if (entry != NULL && found != NULL)
    {
      entry->original_ttl = found->ttl;
      entry->ttl_remaining = socket_util_ttl_remaining (
          found->insert_time_ms, found->ttl, now_ms);
      entry->insert_time_ms = found->insert_time_ms;
    }

  if (result == DNS_SERVFAIL_MISS)
    cache->misses++;

  pthread_mutex_unlock (&cache->mutex);

  return result;
}


int
SocketDNSServfailCache_insert (T cache,
                               const char *qname,
                               uint16_t qtype,
                               uint16_t qclass,
                               const char *nameserver,
                               uint32_t ttl)
{
  if (cache == NULL || qname == NULL || nameserver == NULL)
    return -1;


  if (cache->max_entries == 0)
    return -1;


  size_t qname_len = strlen (qname);
  if (qname_len > DNS_SERVFAIL_MAX_NAME)
    return -1;

  size_t ns_len = strlen (nameserver);
  if (ns_len > DNS_SERVFAIL_MAX_NS)
    return -1;

  char normalized[DNS_SERVFAIL_MAX_NAME + 1];
  socket_util_normalize_hostname (normalized, qname, DNS_SERVFAIL_MAX_NAME + 1);


  if (ttl > DNS_SERVFAIL_MAX_TTL)
    ttl = DNS_SERVFAIL_MAX_TTL;

  pthread_mutex_lock (&cache->mutex);


  struct ServfailCacheEntry *existing
      = find_entry (cache, normalized, qtype, qclass, nameserver);
  if (existing)
    {
      existing->ttl = ttl;
      existing->insert_time_ms = Socket_get_monotonic_ms ();
      lru_touch (cache, existing);
      pthread_mutex_unlock (&cache->mutex);
      return 0;
    }


  if (cache->max_entries > 0 && cache->size >= cache->max_entries)
    evict_lru (cache);


  struct ServfailCacheEntry *entry = entry_alloc (cache);
  if (entry == NULL)
    {
      pthread_mutex_unlock (&cache->mutex);
      return -1;
    }

  memset (entry, 0, sizeof (*entry));
  if (!socket_util_safe_strncpy (entry->name, normalized, sizeof (entry->name))
      || !socket_util_safe_strncpy (
          entry->nameserver, nameserver, sizeof (entry->nameserver)))
    {
      entry_free (cache, entry);
      pthread_mutex_unlock (&cache->mutex);
      return -1;
    }
  entry->qtype = qtype;
  entry->qclass = qclass;
  entry->ttl = ttl;
  entry->insert_time_ms = Socket_get_monotonic_ms ();

  hash_insert (cache, entry);
  lru_add_head (cache, entry);
  cache->size++;
  cache->insertions++;

  pthread_mutex_unlock (&cache->mutex);

  return 0;
}

int
SocketDNSServfailCache_remove (T cache,
                               const char *qname,
                               uint16_t qtype,
                               uint16_t qclass,
                               const char *nameserver)
{
  if (cache == NULL || qname == NULL || nameserver == NULL)
    return 0;

  char normalized[DNS_SERVFAIL_MAX_NAME + 1];
  socket_util_normalize_hostname (normalized, qname, DNS_SERVFAIL_MAX_NAME + 1);

  pthread_mutex_lock (&cache->mutex);

  struct ServfailCacheEntry *entry
      = find_entry (cache, normalized, qtype, qclass, nameserver);
  if (entry)
    {
      entry_free (cache, entry);
      pthread_mutex_unlock (&cache->mutex);
      return 1;
    }

  pthread_mutex_unlock (&cache->mutex);

  return 0;
}

int
SocketDNSServfailCache_remove_nameserver (T cache, const char *nameserver)
{
  if (cache == NULL || nameserver == NULL)
    return 0;

  int removed = 0;

  pthread_mutex_lock (&cache->mutex);


  for (unsigned i = 0; i < SERVFAIL_HASH_SIZE; i++)
    {
      struct ServfailCacheEntry **pp = &cache->hash_table[i];
      while (*pp)
        {
          struct ServfailCacheEntry *entry = *pp;
          if (strcmp (entry->nameserver, nameserver) == 0)
            {
              *pp = entry->hash_next;
              lru_remove (cache, entry);
              cache->size--;
              removed++;
            }
          else
            {
              pp = &entry->hash_next;
            }
        }
    }

  pthread_mutex_unlock (&cache->mutex);

  return removed;
}

void
SocketDNSServfailCache_clear (T cache)
{
  if (cache == NULL)
    return;

  pthread_mutex_lock (&cache->mutex);


  for (unsigned i = 0; i < SERVFAIL_HASH_SIZE; i++)
    cache->hash_table[i] = NULL;


  cache->lru_head = NULL;
  cache->lru_tail = NULL;
  cache->size = 0;

  pthread_mutex_unlock (&cache->mutex);
}

void
SocketDNSServfailCache_set_max_entries (T cache, size_t max_entries)
{
  if (cache == NULL)
    return;

  pthread_mutex_lock (&cache->mutex);
  cache->max_entries = max_entries;


  while (max_entries > 0 && cache->size > max_entries)
    evict_lru (cache);

  pthread_mutex_unlock (&cache->mutex);
}

void
SocketDNSServfailCache_stats (T cache, SocketDNS_ServfailCacheStats *stats)
{
  if (cache == NULL || stats == NULL)
    return;

  pthread_mutex_lock (&cache->mutex);

  stats->hits = cache->hits;
  stats->misses = cache->misses;
  stats->insertions = cache->insertions;
  stats->evictions = cache->evictions;
  stats->expirations = cache->expirations;
  stats->current_size = cache->size;
  stats->max_entries = cache->max_entries;

  uint64_t total = stats->hits + stats->misses;
  stats->hit_rate = (total > 0) ? ((double)stats->hits / total) : 0.0;

  pthread_mutex_unlock (&cache->mutex);
}

const char *
SocketDNSServfailCache_result_name (SocketDNS_ServfailCacheResult result)
{
  switch (result)
    {
    case DNS_SERVFAIL_MISS:
      return "MISS";
    case DNS_SERVFAIL_HIT:
      return "HIT";
    default:
      return "UNKNOWN";
    }
}

#undef T
