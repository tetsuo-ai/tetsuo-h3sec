/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETSIMPLE_TIMER_INCLUDED
#define SOCKETSIMPLE_TIMER_INCLUDED


#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif


  typedef struct SocketSimple_Poll *SocketSimple_Poll_T;


  typedef struct SocketSimple_Timer *SocketSimple_Timer_T;


  typedef void (*SocketSimple_TimerCallback) (void *userdata);


  extern SocketSimple_Timer_T
  Socket_simple_timer_add (SocketSimple_Poll_T poll,
                           int64_t delay_ms,
                           SocketSimple_TimerCallback callback,
                           void *userdata);


  extern SocketSimple_Timer_T
  Socket_simple_timer_add_repeating (SocketSimple_Poll_T poll,
                                     int64_t interval_ms,
                                     SocketSimple_TimerCallback callback,
                                     void *userdata);


  extern int Socket_simple_timer_cancel (SocketSimple_Poll_T poll,
                                         SocketSimple_Timer_T timer);


  extern int Socket_simple_timer_reschedule (SocketSimple_Poll_T poll,
                                             SocketSimple_Timer_T timer,
                                             int64_t new_delay_ms);


  extern int Socket_simple_timer_pause (SocketSimple_Poll_T poll,
                                        SocketSimple_Timer_T timer);


  extern int Socket_simple_timer_resume (SocketSimple_Poll_T poll,
                                         SocketSimple_Timer_T timer);


  extern int64_t Socket_simple_timer_remaining (SocketSimple_Poll_T poll,
                                                SocketSimple_Timer_T timer);


  extern int Socket_simple_timer_is_pending (SocketSimple_Poll_T poll,
                                             SocketSimple_Timer_T timer);


  extern int Socket_simple_timer_next_timeout (SocketSimple_Poll_T poll);


  extern int Socket_simple_timer_process (SocketSimple_Poll_T poll);


  extern int Socket_simple_timer_cancel_all (SocketSimple_Poll_T poll);


  extern int Socket_simple_timer_count (SocketSimple_Poll_T poll);

#ifdef __cplusplus
}
#endif

#endif
