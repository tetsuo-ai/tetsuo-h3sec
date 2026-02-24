/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef TIMEWINDOW_INCLUDED
#define TIMEWINDOW_INCLUDED


#include <stdint.h>


typedef struct TimeWindow_T
{
  int64_t window_start_ms;
  uint32_t current_count;
  uint32_t previous_count;
  int64_t duration_ms;
} TimeWindow_T;


extern void
TimeWindow_init (TimeWindow_T *tw, int64_t duration_ms, int64_t now_ms);


extern void TimeWindow_record (TimeWindow_T *tw, int64_t now_ms);


extern uint32_t
TimeWindow_effective_count (const TimeWindow_T *tw, int64_t now_ms);


extern void TimeWindow_reset (TimeWindow_T *tw, int64_t now_ms);


extern int TimeWindow_rotate_if_needed (TimeWindow_T *tw, int64_t now_ms);


extern float TimeWindow_progress (const TimeWindow_T *tw, int64_t now_ms);

#endif
