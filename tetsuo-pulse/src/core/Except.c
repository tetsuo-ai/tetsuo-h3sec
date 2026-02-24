/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

#include "core/Except.h"

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define EXCEPT_NORETURN _Noreturn
#elif defined(__GNUC__) || defined(__clang__)
#define EXCEPT_NORETURN __attribute__ ((noreturn))
#elif defined(_MSC_VER)
#define EXCEPT_NORETURN __declspec (noreturn)
#else
#define EXCEPT_NORETURN
#endif

#if defined(__GNUC__) || defined(__clang__)
#define EXCEPT_COLD __attribute__ ((cold))
#else
#define EXCEPT_COLD
#endif

#if defined(__GNUC__) || defined(__clang__)
#define EXCEPT_NONNULL(...) __attribute__ ((nonnull (__VA_ARGS__)))
#else
#define EXCEPT_NONNULL(...)
#endif

#define EXCEPT_UNKNOWN_FILE "unknown"


#ifndef SOCKET_EXCEPT_VERBOSE_UNCAUGHT
#ifdef NDEBUG
#define SOCKET_EXCEPT_VERBOSE_UNCAUGHT 0
#else
#define SOCKET_EXCEPT_VERBOSE_UNCAUGHT 1
#endif
#endif

#define EXCEPT_UNCAUGHT_FMT "Uncaught exception"
#define EXCEPT_NULL_PTR_FMT \
  "FATAL: Except_raise called with NULL exception pointer"
#define EXCEPT_PROG_ERROR_FMT \
  "This indicates a programming error in exception usage"
#define EXCEPT_ABORTING_FMT "aborting..."


#ifdef _WIN32
__declspec (thread) Except_Frame *Except_stack = NULL;
#else
__thread Except_Frame *Except_stack = NULL;
#endif

const Except_T Assert_Failed = { &Assert_Failed, "Assertion failed" };

static inline void
except_flush_stderr (void)
{
  fflush (stderr);
}

EXCEPT_NONNULL (1)
static void
except_emit_fatal (const char *message)
{
  assert (message != NULL);
  fprintf (stderr, "%s\n", message);
}

EXCEPT_NONNULL (1)
static void
except_emit_reason (const Except_T *e)
{
  assert (e != NULL);
  fprintf (
      stderr, ": %s", e->reason != NULL ? e->reason : "(no reason provided)");
}

static const char *
except_basename (const char *path)
{
  const char *last_sep = NULL;
  const char *p;

  if (path == NULL)
    return EXCEPT_UNKNOWN_FILE;

  for (p = path; *p != '\0'; p++)
    {
      if (*p == '/' || *p == '\\')
        last_sep = p;
    }

  return (last_sep != NULL) ? (last_sep + 1) : path;
}

#ifdef TESTING


const char *
except_basename_test_wrapper (const char *path)
{
  return except_basename (path);
}
#endif

static void
except_emit_location (const char *file, int line)
{
#if SOCKET_EXCEPT_VERBOSE_UNCAUGHT
  const char *display_file = file;
#else
  const char *display_file = except_basename (file);
#endif

  if (display_file != NULL && line > 0)
    {
      fprintf (stderr, " raised at %s:%d\n", display_file, line);
      return;
    }

  if (display_file != NULL)
    {
      fprintf (stderr, " raised at %s\n", display_file);
      return;
    }

  if (line > 0)
    {
      fprintf (stderr, " raised at line %d\n", line);
      return;
    }

  fprintf (stderr, " (location unknown)\n");
}

EXCEPT_COLD EXCEPT_NORETURN static void
except_finish_abort (void)
{
  except_emit_fatal (EXCEPT_ABORTING_FMT);
  except_flush_stderr ();
  abort ();
}

EXCEPT_COLD static void
except_validate_not_null (const Except_T *e)
{
  if (e != NULL)
    return;

  except_emit_fatal (EXCEPT_NULL_PTR_FMT);
  except_emit_fatal (EXCEPT_PROG_ERROR_FMT);
  except_finish_abort ();
}

EXCEPT_COLD
EXCEPT_NORETURN
EXCEPT_NONNULL (1)
static void
except_abort_uncaught (const Except_T *e, const char *file, int line)
{
  fprintf (stderr, "%s", EXCEPT_UNCAUGHT_FMT);
  except_emit_reason (e);
  except_emit_location (file, line);
  except_finish_abort ();
}

EXCEPT_NONNULL (1, 2)
static inline void
except_store_exception (Except_Frame *frame,
                        const Except_T *e,
                        const char *file,
                        int line)
{
  assert (frame != NULL);
  assert (e != NULL);

  frame->exception = e;
  frame->file = (file != NULL) ? file : EXCEPT_UNKNOWN_FILE;
  frame->line = (line > 0) ? line : 0;
}

EXCEPT_NONNULL (1)
static inline void
except_pop_frame (Except_Frame *frame)
{
  assert (frame != NULL);
  Except_stack = frame->prev;
}

EXCEPT_NORETURN
EXCEPT_NONNULL (1) static void except_jump_to_handler (Except_Frame *frame)
{
  assert (frame != NULL);


  longjmp (*(jmp_buf *)&frame->env, Except_raised);
}

EXCEPT_NORETURN void
Except_raise (const Except_T *e, const char *file, int line)
{
  Except_Frame *frame;

  except_validate_not_null (e);

  frame = Except_stack;

  if (frame == NULL)
    except_abort_uncaught (e, file, line);

  except_store_exception (frame, e, file, line);
  except_pop_frame (frame);
  except_jump_to_handler (frame);
}

#ifdef TESTING


void
test_wrapper_except_flush_stderr (void)
{
  except_flush_stderr ();
}


void
test_wrapper_except_emit_fatal (const char *message)
{
  except_emit_fatal (message);
}


void
test_wrapper_except_emit_reason (const Except_T *e)
{
  except_emit_reason (e);
}


void
test_wrapper_except_emit_location (const char *file, int line)
{
  except_emit_location (file, line);
}


void
test_wrapper_except_store_exception (Except_Frame *frame,
                                     const Except_T *e,
                                     const char *file,
                                     int line)
{
  except_store_exception (frame, e, file, line);
}


void
test_wrapper_except_pop_frame (Except_Frame *frame)
{
  except_pop_frame (frame);
}


const char *
test_wrapper_except_basename (const char *path)
{
  return except_basename (path);
}

#endif
