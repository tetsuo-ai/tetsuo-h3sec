/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef ARENA_INCLUDED
#define ARENA_INCLUDED

#include <stddef.h>


#include "core/Except.h"


#define T Arena_T
typedef struct T *T;


extern const Except_T Arena_Failed;


extern T Arena_new (void);


extern T Arena_new_unlocked (void);


extern void Arena_dispose (T *ap);


extern void *Arena_alloc (T arena, size_t nbytes, const char *file, int line);


extern void *
Arena_calloc (T arena, size_t count, size_t nbytes, const char *file, int line);


extern void Arena_clear (T arena);


extern void Arena_reset (T arena);


#define ALLOC(arena, nbytes) \
  (Arena_alloc ((arena), (nbytes), __FILE__, __LINE__))


#define CALLOC(arena, count, nbytes) \
  (Arena_calloc ((arena), (count), (nbytes), __FILE__, __LINE__))

#undef T


#endif
