/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef EXCEPT_INCLUDED
#define EXCEPT_INCLUDED

#include <setjmp.h>


typedef struct Except_T
{
  const struct Except_T *type;
  const char *reason;
} Except_T;


typedef struct Except_Frame Except_Frame;
struct Except_Frame
{
  Except_Frame *prev;
  jmp_buf env;
  const char *file;
  int line;
  const Except_T *exception;
};


enum
{
  Except_entered = 0,
  Except_raised,
  Except_handled,
  Except_finalized
};


#ifdef _WIN32
extern __declspec (thread) Except_Frame *Except_stack;
#else
extern __thread Except_Frame *Except_stack;
#endif


extern const Except_T Assert_Failed;

#ifdef TESTING


extern const char *except_basename_test_wrapper (const char *path);
#endif


#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
extern _Noreturn void
Except_raise (const Except_T *e, const char *file, int line);
#elif defined(__GNUC__) || defined(__clang__)
extern void Except_raise (const Except_T *e, const char *file, int line)
    __attribute__ ((noreturn));
#elif defined(_MSC_VER)
extern __declspec (noreturn) void
Except_raise (const Except_T *e, const char *file, int line);
#else
extern void Except_raise (const Except_T *e, const char *file, int line);
#endif


#define RAISE(e) Except_raise (&(e), __FILE__, __LINE__)


#define RERAISE                                           \
  Except_raise ((const Except_T *)Except_frame.exception, \
                Except_frame.file,                        \
                Except_frame.line)


#define RETURN                                                    \
  switch (Except_stack = ((Except_Frame *)Except_stack)->prev, 0) \
  default:                                                        \
    return


#define EXCEPT_POP_FRAME_IF_ENTERED      \
  if (Except_flag == Except_entered)     \
    {                                    \
      Except_Frame *prev_frame = NULL;   \
      if (Except_stack != NULL)          \
        prev_frame = Except_stack->prev; \
      Except_stack = prev_frame;         \
    }


#define TRY                                            \
  do                                                   \
    {                                                  \
      volatile int Except_flag;                        \
      volatile Except_Frame Except_frame;              \
      jmp_buf *env_ptr = (jmp_buf *)&Except_frame.env; \
      Except_frame.prev = Except_stack;                \
      Except_frame.file = NULL;                        \
      Except_frame.line = 0;                           \
      Except_frame.exception = NULL;                   \
      Except_stack = (Except_Frame *)&Except_frame;    \
      Except_flag = setjmp (*env_ptr);                 \
      if (Except_flag == Except_entered)               \
        {
#define EXCEPT(e)                                                          \
  EXCEPT_POP_FRAME_IF_ENTERED                                              \
  }                                                                        \
  else if (Except_frame.exception && Except_frame.exception->type == &(e)) \
  {                                                                        \
    Except_flag = Except_handled;


#define ELSE                  \
  EXCEPT_POP_FRAME_IF_ENTERED \
  }                           \
  else                        \
  {                           \
    Except_flag = Except_handled;


#define FINALLY                        \
  EXCEPT_POP_FRAME_IF_ENTERED          \
  }                                    \
  {                                    \
    if (Except_flag == Except_entered) \
      Except_flag = Except_finalized;


#define END_TRY                     \
  EXCEPT_POP_FRAME_IF_ENTERED       \
  }                                 \
  if (Except_flag == Except_raised) \
    RERAISE;                        \
  }                                 \
  while (0)

#undef T
#endif
