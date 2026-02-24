/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETTIMER_INCLUDED
#define SOCKETTIMER_INCLUDED

#include "core/Except.h"
#include <stdint.h>


#define T SocketTimer_T
typedef struct T *T;


struct SocketPoll_T;
typedef struct SocketPoll_T *SocketPoll_T;


typedef void (*SocketTimerCallback) (void *userdata);


extern const Except_T SocketTimer_Failed;


extern T SocketTimer_add (SocketPoll_T poll,
                          int64_t delay_ms,
                          SocketTimerCallback callback,
                          void *userdata);


extern T SocketTimer_add_repeating (SocketPoll_T poll,
                                    int64_t interval_ms,
                                    SocketTimerCallback callback,
                                    void *userdata);


extern int SocketTimer_cancel (SocketPoll_T poll, T timer);


extern int64_t SocketTimer_remaining (SocketPoll_T poll, T timer);


extern int
SocketTimer_reschedule (SocketPoll_T poll, T timer, int64_t new_delay_ms);


extern int SocketTimer_pause (SocketPoll_T poll, T timer);


extern int SocketTimer_resume (SocketPoll_T poll, T timer);

#undef T


#endif
