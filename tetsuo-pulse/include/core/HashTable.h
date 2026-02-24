/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef HASHTABLE_INCLUDED
#define HASHTABLE_INCLUDED


#include "core/Arena.h"
#include <stddef.h>

#define T HashTable_T
typedef struct T *T;


typedef unsigned (*HashTable_HashFunc) (const void *key,
                                        unsigned seed,
                                        unsigned table_size);


typedef int (*HashTable_CompareFunc) (const void *entry, const void *key);


typedef void **(*HashTable_GetNextPtrFunc) (void *entry);


typedef int (*HashTable_IterFunc) (void *entry, void *context);


typedef struct HashTable_Config
{
  size_t bucket_count;
  unsigned hash_seed;
  HashTable_HashFunc hash;
  HashTable_CompareFunc compare;
  HashTable_GetNextPtrFunc next_ptr;
} HashTable_Config;


extern T HashTable_new (Arena_T arena, const HashTable_Config *config);


extern void HashTable_free (T *table);


extern void *HashTable_find (T table, const void *key, void **prev_out);


extern void HashTable_insert (T table, void *entry, const void *key);


extern void
HashTable_remove (T table, void *entry, void *prev, const void *key);


extern void HashTable_foreach (T table, HashTable_IterFunc func, void *context);


extern size_t HashTable_bucket_count (T table);


extern unsigned HashTable_seed (T table);


extern void HashTable_clear (T table);


extern const Except_T HashTable_Failed;

#undef T
#endif
