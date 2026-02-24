/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "SocketSimple-internal.h"
#include "simple/SocketSimple-timer.h"
#include "simple/SocketSimple-poll.h"

#include "core/SocketTimer.h"
#include "poll/SocketPoll.h"

struct SocketSimple_Timer
{
  SocketTimer_T core_timer;
  SocketSimple_TimerCallback callback;
  void *userdata;
  int is_valid;
};


extern SocketPoll_T simple_poll_get_core (SocketSimple_Poll_T poll);

static void
timer_callback_wrapper (void *data)
{
  struct SocketSimple_Timer *timer = (struct SocketSimple_Timer *)data;
  if (timer && timer->is_valid && timer->callback)
    {
      timer->callback (timer->userdata);
    }
}


typedef SocketTimer_T (*TimerCreateFn) (SocketPoll_T,
                                        int64_t,
                                        SocketTimerCallback,
                                        void *);


static SocketSimple_Timer_T
timer_add_common (SocketSimple_Poll_T poll,
                  int64_t time_ms,
                  SocketSimple_TimerCallback callback,
                  void *userdata,
                  int allow_zero,
                  const char *time_error_msg,
                  TimerCreateFn create_fn,
                  const char *fail_msg)
{
  Socket_simple_clear_error ();

  if (!poll)
    {
      simple_set_error (SOCKET_SIMPLE_ERR_INVALID_ARG, "Invalid poll handle");
      return NULL;
    }

  if (!callback)
    {
      simple_set_error (SOCKET_SIMPLE_ERR_INVALID_ARG,
                        "Timer callback required");
      return NULL;
    }


  int time_invalid = allow_zero ? (time_ms < 0) : (time_ms <= 0);
  if (time_invalid)
    {
      simple_set_error (SOCKET_SIMPLE_ERR_INVALID_ARG, time_error_msg);
      return NULL;
    }

  struct SocketSimple_Timer *handle = calloc (1, sizeof (*handle));
  if (!handle)
    {
      simple_set_error (SOCKET_SIMPLE_ERR_MEMORY, "Memory allocation failed");
      return NULL;
    }

  handle->callback = callback;
  handle->userdata = userdata;
  handle->is_valid = 1;

  SocketPoll_T core_poll = simple_poll_get_core (poll);
  if (!core_poll)
    {
      simple_set_error (SOCKET_SIMPLE_ERR_INVALID_ARG, "Invalid poll handle");
      free (handle);
      return NULL;
    }

  TRY
  {
    handle->core_timer
        = create_fn (core_poll, time_ms, timer_callback_wrapper, handle);
  }
  EXCEPT (SocketTimer_Failed)
  {
    simple_set_error (SOCKET_SIMPLE_ERR_POLL, fail_msg);
    free (handle);
    return NULL;
  }
  END_TRY;

  return handle;
}

SocketSimple_Timer_T
Socket_simple_timer_add (SocketSimple_Poll_T poll,
                         int64_t delay_ms,
                         SocketSimple_TimerCallback callback,
                         void *userdata)
{
  return timer_add_common (poll,
                           delay_ms,
                           callback,
                           userdata,
                           1,
                           "Delay must be non-negative",
                           SocketTimer_add,
                           "Failed to add timer");
}

SocketSimple_Timer_T
Socket_simple_timer_add_repeating (SocketSimple_Poll_T poll,
                                   int64_t interval_ms,
                                   SocketSimple_TimerCallback callback,
                                   void *userdata)
{
  return timer_add_common (poll,
                           interval_ms,
                           callback,
                           userdata,
                           0,
                           "Interval must be positive",
                           SocketTimer_add_repeating,
                           "Failed to add repeating timer");
}


static SocketPoll_T
validate_timer_operation (SocketSimple_Poll_T poll, SocketSimple_Timer_T timer)
{
  Socket_simple_clear_error ();

  if (!poll || !timer)
    {
      simple_set_error (SOCKET_SIMPLE_ERR_INVALID_ARG, "Invalid argument");
      return NULL;
    }

  if (!timer->is_valid)
    {
      simple_set_error (SOCKET_SIMPLE_ERR_INVALID_ARG,
                        "Timer cancelled or fired");
      return NULL;
    }

  SocketPoll_T core_poll = simple_poll_get_core (poll);
  if (!core_poll)
    {
      simple_set_error (SOCKET_SIMPLE_ERR_INVALID_ARG, "Invalid poll handle");
      return NULL;
    }

  return core_poll;
}

int
Socket_simple_timer_cancel (SocketSimple_Poll_T poll,
                            SocketSimple_Timer_T timer)
{
  SocketPoll_T core_poll = validate_timer_operation (poll, timer);
  if (!core_poll)
    return -1;

  int result = SocketTimer_cancel (core_poll, timer->core_timer);
  if (result < 0)
    {
      simple_set_error (SOCKET_SIMPLE_ERR_POLL, "Failed to cancel timer");
      return -1;
    }

  timer->is_valid = 0;
  return 0;
}

int
Socket_simple_timer_reschedule (SocketSimple_Poll_T poll,
                                SocketSimple_Timer_T timer,
                                int64_t new_delay_ms)
{
  SocketPoll_T core_poll = validate_timer_operation (poll, timer);
  if (!core_poll)
    return -1;

  int result
      = SocketTimer_reschedule (core_poll, timer->core_timer, new_delay_ms);
  if (result < 0)
    {
      simple_set_error (SOCKET_SIMPLE_ERR_POLL, "Failed to reschedule timer");
      return -1;
    }

  return 0;
}

int
Socket_simple_timer_pause (SocketSimple_Poll_T poll, SocketSimple_Timer_T timer)
{
  SocketPoll_T core_poll = validate_timer_operation (poll, timer);
  if (!core_poll)
    return -1;

  int result = SocketTimer_pause (core_poll, timer->core_timer);
  if (result < 0)
    {
      simple_set_error (SOCKET_SIMPLE_ERR_POLL, "Failed to pause timer");
      return -1;
    }

  return 0;
}

int
Socket_simple_timer_resume (SocketSimple_Poll_T poll,
                            SocketSimple_Timer_T timer)
{
  SocketPoll_T core_poll = validate_timer_operation (poll, timer);
  if (!core_poll)
    return -1;

  int result = SocketTimer_resume (core_poll, timer->core_timer);
  if (result < 0)
    {
      simple_set_error (SOCKET_SIMPLE_ERR_POLL, "Failed to resume timer");
      return -1;
    }

  return 0;
}

int64_t
Socket_simple_timer_remaining (SocketSimple_Poll_T poll,
                               SocketSimple_Timer_T timer)
{
  if (!poll || !timer || !timer->is_valid)
    return -1;

  SocketPoll_T core_poll = simple_poll_get_core (poll);
  if (!core_poll)
    return -1;

  return SocketTimer_remaining (core_poll, timer->core_timer);
}

int
Socket_simple_timer_is_pending (SocketSimple_Poll_T poll,
                                SocketSimple_Timer_T timer)
{
  if (!poll || !timer)
    return 0;

  if (!timer->is_valid)
    return 0;

  SocketPoll_T core_poll = simple_poll_get_core (poll);
  if (!core_poll)
    return 0;

  int64_t remaining = SocketTimer_remaining (core_poll, timer->core_timer);
  return (remaining >= 0) ? 1 : 0;
}

int
Socket_simple_timer_next_timeout (SocketSimple_Poll_T poll
                                  __attribute__ ((unused)))
{
  return -1;
}

int
Socket_simple_timer_process (SocketSimple_Poll_T poll __attribute__ ((unused)))
{
  return 0;
}

int
Socket_simple_timer_cancel_all (SocketSimple_Poll_T poll
                                __attribute__ ((unused)))
{
  Socket_simple_clear_error ();


  simple_set_error (SOCKET_SIMPLE_ERR_UNSUPPORTED,
                    "Cancel all timers not supported");
  return -1;
}

int
Socket_simple_timer_count (SocketSimple_Poll_T poll __attribute__ ((unused)))
{
  Socket_simple_clear_error ();


  simple_set_error (SOCKET_SIMPLE_ERR_UNSUPPORTED, "Timer count not supported");
  return -1;
}
