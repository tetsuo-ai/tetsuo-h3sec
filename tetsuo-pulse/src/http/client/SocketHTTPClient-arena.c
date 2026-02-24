/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "http/SocketHTTPClient-private.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>


#define ARENA_AVAILABLE 0
#define ARENA_IN_USE 1


typedef struct
{
  Arena_T request_arena;
  Arena_T response_arena;
  int response_arena_in_use;
} HTTPClientArenaCache;

static pthread_key_t arena_cache_key;
static pthread_once_t arena_cache_once = PTHREAD_ONCE_INIT;


static void
arena_cache_destructor (void *ptr)
{
  HTTPClientArenaCache *cache = ptr;

  if (!cache)
    return;


  if (cache->request_arena)
    Arena_dispose (&cache->request_arena);


  if (cache->response_arena && !cache->response_arena_in_use)
    Arena_dispose (&cache->response_arena);

  free (cache);
}


static void
arena_cache_init_key (void)
{
  int rc = pthread_key_create (&arena_cache_key, arena_cache_destructor);
  if (rc != 0)
    {
      fprintf (stderr, "FATAL: pthread_key_create failed: %d\n", rc);
      abort ();
    }
}


static HTTPClientArenaCache *
httpclient_get_arena_cache (void)
{
  HTTPClientArenaCache *cache;

  pthread_once (&arena_cache_once, arena_cache_init_key);

  cache = pthread_getspecific (arena_cache_key);
  if (cache != NULL)
    return cache;

  cache = calloc (1, sizeof (*cache));
  if (!cache)
    return NULL;

  int rc = pthread_setspecific (arena_cache_key, cache);
  if (rc != 0)
    {
      fprintf (stderr,
               "WARNING: pthread_setspecific failed: %d (falling back to "
               "non-cached arenas)\n",
               rc);
      free (cache);
      return NULL;
    }

  return cache;
}


Arena_T
httpclient_acquire_request_arena (void)
{
  HTTPClientArenaCache *cache = httpclient_get_arena_cache ();

  if (!cache)
    return Arena_new_unlocked ();


  if (cache->request_arena)
    {
      Arena_reset (cache->request_arena);
      return cache->request_arena;
    }


  cache->request_arena = Arena_new_unlocked ();
  return cache->request_arena;
}


void
httpclient_release_request_arena (Arena_T *arena_ptr)
{
  HTTPClientArenaCache *cache;

  if (!arena_ptr || !*arena_ptr)
    return;

  cache = httpclient_get_arena_cache ();

  if (cache && cache->request_arena == *arena_ptr)
    {
      Arena_reset (*arena_ptr);
      *arena_ptr = NULL;
      return;
    }


  Arena_dispose (arena_ptr);
}


Arena_T
httpclient_acquire_response_arena (void)
{
  HTTPClientArenaCache *cache = httpclient_get_arena_cache ();

  if (!cache)
    return Arena_new_unlocked ();


  if (cache->response_arena && !cache->response_arena_in_use)
    {
      Arena_reset (cache->response_arena);
      cache->response_arena_in_use = ARENA_IN_USE;
      return cache->response_arena;
    }


  if (!cache->response_arena)
    {
      cache->response_arena = Arena_new_unlocked ();
      cache->response_arena_in_use = ARENA_IN_USE;
      return cache->response_arena;
    }


  return Arena_new_unlocked ();
}


void
httpclient_release_response_arena (Arena_T *arena_ptr)
{
  HTTPClientArenaCache *cache;

  if (!arena_ptr || !*arena_ptr)
    return;

  cache = httpclient_get_arena_cache ();

  if (cache && cache->response_arena == *arena_ptr)
    {
      Arena_reset (*arena_ptr);
      cache->response_arena_in_use = ARENA_AVAILABLE;
      *arena_ptr = NULL;
      return;
    }


  Arena_dispose (arena_ptr);
}
