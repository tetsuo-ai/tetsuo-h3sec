/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "dns/SocketDNSDeadServer.h"
#include "core/Arena.h"
#include "core/SocketUtil.h"

#include <pthread.h>
#include <string.h>

#define T SocketDNSDeadServer_T


struct DeadServerEntry
{
  char address[DNS_DEAD_SERVER_MAX_ADDR + 1];
  int consecutive_failures;
  int64_t marked_dead_ms;
};


struct T
{
  Arena_T arena;
  pthread_mutex_t mutex;

  struct DeadServerEntry servers[DNS_DEAD_SERVER_MAX_TRACKED];
  int count;
  int threshold;


  uint64_t checks;
  uint64_t dead_hits;
  uint64_t alive_marks;
  uint64_t dead_marks;
  uint64_t expirations;
};


static struct DeadServerEntry *
find_entry (T tracker, const char *address)
{
  for (int i = 0; i < tracker->count; i++)
    {
      if (strcmp (tracker->servers[i].address, address) == 0)
        return &tracker->servers[i];
    }
  return NULL;
}


static void
remove_entry_at (T tracker, int index)
{
  if (index < 0 || index >= tracker->count)
    return;


  for (int i = index; i < tracker->count - 1; i++)
    tracker->servers[i] = tracker->servers[i + 1];

  tracker->count--;
}


static void
remove_entry (T tracker, struct DeadServerEntry *entry)
{
  int index = (int)(entry - tracker->servers);
  remove_entry_at (tracker, index);
}


static bool
entry_expired (const struct DeadServerEntry *entry, int64_t now_ms)
{
  if (entry->marked_dead_ms == 0)
    return false;

  return socket_util_ttl_expired (
      entry->marked_dead_ms, DNS_DEAD_SERVER_MAX_TTL, now_ms);
}


static uint32_t
entry_ttl_remaining (const struct DeadServerEntry *entry, int64_t now_ms)
{
  if (entry->marked_dead_ms == 0)
    return 0;

  return socket_util_ttl_remaining (
      entry->marked_dead_ms, DNS_DEAD_SERVER_MAX_TTL, now_ms);
}


T
SocketDNSDeadServer_new (Arena_T arena)
{
  if (arena == NULL)
    return NULL;

  T tracker = Arena_alloc (arena, sizeof (*tracker), __FILE__, __LINE__);
  if (tracker == NULL)
    return NULL;

  memset (tracker, 0, sizeof (*tracker));
  tracker->arena = arena;
  tracker->threshold = DNS_DEAD_SERVER_DEFAULT_THRESHOLD;

  if (pthread_mutex_init (&tracker->mutex, NULL) != 0)
    return NULL;

  return tracker;
}

void
SocketDNSDeadServer_free (T *tracker)
{
  if (tracker == NULL || *tracker == NULL)
    return;

  pthread_mutex_destroy (&(*tracker)->mutex);


  *tracker = NULL;
}

bool
SocketDNSDeadServer_is_dead (T tracker,
                             const char *address,
                             SocketDNS_DeadServerEntry *entry)
{
  if (tracker == NULL || address == NULL)
    return false;

  int64_t now_ms = Socket_get_monotonic_ms ();
  bool is_dead = false;

  pthread_mutex_lock (&tracker->mutex);

  tracker->checks++;

  struct DeadServerEntry *found = find_entry (tracker, address);
  if (found)
    {
      if (entry_expired (found, now_ms))
        {
          tracker->expirations++;
          remove_entry (tracker, found);
          found = NULL;
        }
      else if (found->marked_dead_ms > 0)
        {
          is_dead = true;
          tracker->dead_hits++;


          if (entry != NULL)
            {
              entry->ttl_remaining = entry_ttl_remaining (found, now_ms);
              entry->consecutive_failures = found->consecutive_failures;
              entry->marked_dead_ms = found->marked_dead_ms;
            }
        }
    }

  pthread_mutex_unlock (&tracker->mutex);

  return is_dead;
}

void
SocketDNSDeadServer_mark_failure (T tracker, const char *address)
{
  if (tracker == NULL || address == NULL)
    return;

  size_t addr_len = strlen (address);
  if (addr_len > DNS_DEAD_SERVER_MAX_ADDR)
    return;

  int64_t now_ms = Socket_get_monotonic_ms ();

  pthread_mutex_lock (&tracker->mutex);

  struct DeadServerEntry *entry = find_entry (tracker, address);

  if (entry)
    {
      entry->consecutive_failures++;


      if (entry->consecutive_failures >= tracker->threshold
          && entry->marked_dead_ms == 0)
        {
          entry->marked_dead_ms = now_ms;
          tracker->dead_marks++;
        }
    }
  else
    {
      if (tracker->count < DNS_DEAD_SERVER_MAX_TRACKED)
        {
          entry = &tracker->servers[tracker->count];
          memset (entry, 0, sizeof (*entry));
          strncpy (entry->address, address, DNS_DEAD_SERVER_MAX_ADDR);
          entry->address[DNS_DEAD_SERVER_MAX_ADDR] = '\0';
          entry->consecutive_failures = 1;
          entry->marked_dead_ms = 0;
          tracker->count++;


          if (entry->consecutive_failures >= tracker->threshold)
            {
              entry->marked_dead_ms = now_ms;
              tracker->dead_marks++;
            }
        }
    }

  pthread_mutex_unlock (&tracker->mutex);
}

void
SocketDNSDeadServer_mark_alive (T tracker, const char *address)
{
  if (tracker == NULL || address == NULL)
    return;

  pthread_mutex_lock (&tracker->mutex);

  struct DeadServerEntry *entry = find_entry (tracker, address);
  if (entry)
    {
      remove_entry (tracker, entry);
      tracker->alive_marks++;
    }

  pthread_mutex_unlock (&tracker->mutex);
}

int
SocketDNSDeadServer_prune (T tracker)
{
  if (tracker == NULL)
    return 0;

  int64_t now_ms = Socket_get_monotonic_ms ();
  int pruned = 0;

  pthread_mutex_lock (&tracker->mutex);


  for (int i = tracker->count - 1; i >= 0; i--)
    {
      struct DeadServerEntry *entry = &tracker->servers[i];

      if (entry->marked_dead_ms > 0 && entry_expired (entry, now_ms))
        {
          remove_entry_at (tracker, i);
          tracker->expirations++;
          pruned++;
        }
    }

  pthread_mutex_unlock (&tracker->mutex);

  return pruned;
}

void
SocketDNSDeadServer_clear (T tracker)
{
  if (tracker == NULL)
    return;

  pthread_mutex_lock (&tracker->mutex);

  tracker->count = 0;

  pthread_mutex_unlock (&tracker->mutex);
}

void
SocketDNSDeadServer_set_threshold (T tracker, int threshold)
{
  if (tracker == NULL)
    return;

  if (threshold < 1)
    threshold = 1;

  pthread_mutex_lock (&tracker->mutex);
  tracker->threshold = threshold;
  pthread_mutex_unlock (&tracker->mutex);
}

int
SocketDNSDeadServer_get_threshold (T tracker)
{
  if (tracker == NULL)
    return DNS_DEAD_SERVER_DEFAULT_THRESHOLD;

  int threshold;

  pthread_mutex_lock (&tracker->mutex);
  threshold = tracker->threshold;
  pthread_mutex_unlock (&tracker->mutex);

  return threshold;
}

void
SocketDNSDeadServer_stats (T tracker, SocketDNS_DeadServerStats *stats)
{
  if (tracker == NULL || stats == NULL)
    return;

  pthread_mutex_lock (&tracker->mutex);

  stats->checks = tracker->checks;
  stats->dead_hits = tracker->dead_hits;
  stats->alive_marks = tracker->alive_marks;
  stats->dead_marks = tracker->dead_marks;
  stats->expirations = tracker->expirations;
  stats->current_dead = 0;


  int64_t now_ms = Socket_get_monotonic_ms ();
  for (int i = 0; i < tracker->count; i++)
    {
      if (tracker->servers[i].marked_dead_ms > 0
          && !entry_expired (&tracker->servers[i], now_ms))
        {
          stats->current_dead++;
        }
    }

  stats->max_tracked = DNS_DEAD_SERVER_MAX_TRACKED;

  pthread_mutex_unlock (&tracker->mutex);
}

#undef T
