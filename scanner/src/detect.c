/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <unistd.h>

#include "h3sec.h"
#include "h3sec_internal.h"

#define H3SEC_CRASH_PROBE_RETRIES 3
#define H3SEC_CRASH_PROBE_RETRY_SLEEP_US (500 * 1000)

int
H3Sec_detect_crash (H3Sec_Target_T target)
{
  if (!target)
    return -1;

  usleep (H3SEC_CRASH_DETECT_SLEEP_US);

  for (int attempt = 0; attempt < H3SEC_CRASH_PROBE_RETRIES; attempt++)
    {
      if (H3Sec_Target_reset (target) == 0
          && H3Sec_Target_health_check (target) == 0)
        return 0;

      if (attempt + 1 < H3SEC_CRASH_PROBE_RETRIES)
        usleep (H3SEC_CRASH_PROBE_RETRY_SLEEP_US);
    }

  return 1;
}

int
H3Sec_detect_memory_growth (H3Sec_Target_T target,
                            const H3Sec_Scenario *scenario,
                            int iterations)
{
  if (!target || !scenario || iterations <= 0)
    return -1;

  double latencies[H3SEC_MEMORY_GROWTH_MAX_SAMPLES];
  int count = iterations > H3SEC_MEMORY_GROWTH_MAX_SAMPLES
                  ? H3SEC_MEMORY_GROWTH_MAX_SAMPLES
                  : iterations;
  int increasing_count = 0;

  for (int i = 0; i < count; i++)
    {
      double start = H3Sec_now_ms ();
      H3Sec_Finding f = H3Sec_run_scenario (target, scenario);
      latencies[i] = H3Sec_now_ms () - start;

      if (f.result == H3SEC_RESULT_CONN_RESET
          || f.result == H3SEC_RESULT_CONN_DROPPED)
        return 2;

      if (f.result != H3SEC_RESULT_PASS && f.result != H3SEC_RESULT_SKIP)
        return -1;

      if (i > 0 && latencies[i] > latencies[i - 1])
        increasing_count++;
    }

  if (count <= 1)
    return 0;


  double ratio = (double)increasing_count / (double)(count - 1);
  if (ratio > H3SEC_MEMORY_GROWTH_RATIO_THRESHOLD)
    return 1;

  return 0;
}
