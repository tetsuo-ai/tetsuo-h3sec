/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <stdio.h>
#include <string.h>

#include "h3sec.h"
#include "h3sec_internal.h"
#include "http/SocketHTTP3-constants.h"
#include "http/SocketHTTP3-frame.h"

#define S09_TABLE_CAPACITY_BYTES 420
#define S09_PINNED_ENTRIES 10
#define S09_MAX_ENTRIES 13
#define S03_STREAMS_PER_BATCH 20
#define S03_BATCHES 5
#define S04_DEFAULT_BLOCKED_STREAM_LIMIT 100
#define S04_OVERFLOW_MARGIN 10
#define S04_MAX_STREAMS_TO_OPEN 4096
#define S08_ITERATIONS 100
#define S03_REFERENCE_MAX_ENTRIES H3SEC_DEFAULT_MAX_ENTRIES
#define S10_POPULATE_ENTRIES 5
#define S04_BLOCKED_OPEN_BATCH 16
#define S07_OVERFLOW_INCREMENT 100
#define S08_MAX_ENTRIES 512
#define S05_SMALL_TABLE_CAPACITY 64
#define S07_INSERT_COUNT 5
#define S08_TABLE_CAPACITY 16384
#define S02_LARGE_INSERT_BUF 1024
#define S02_LARGE_VALUE_SIZE 256

static int
qpack_build_dynamic_reference_field_section (uint8_t *field_section,
                                             size_t cap,
                                             uint64_t required_insert_count,
                                             uint64_t base,
                                             uint64_t max_entries,
                                             uint8_t index,
                                             size_t *field_len_out)
{
  size_t pos = h3sec_build_field_section_prefix (
      field_section, cap, required_insert_count, base, max_entries);
  if (pos == 0 || pos >= cap)
    return -1;

  assert (index <= QPACK_DYNAMIC_INDEX_MAX
          && "QPACK dynamic index must fit in 6 bits");
  field_section[pos++] = QPACK_INDEXED_DYNAMIC | index;
  *field_len_out = pos;
  return 0;
}

static int
qpack_open_and_send_dynamic_reference (H3Sec_Target_T target,
                                       const H3Sec_Scenario *s,
                                       double start,
                                       uint64_t required_insert_count,
                                       uint64_t base,
                                       uint64_t max_entries,
                                       uint8_t index,
                                       int fin,
                                       const char *open_msg,
                                       const char *build_msg,
                                       const char *send_msg,
                                       uint64_t *stream_out,
                                       H3Sec_Finding *out)
{
  uint8_t field_section[H3SEC_FIELD_SECTION_BUF];
  size_t field_len = 0;
  if (qpack_build_dynamic_reference_field_section (field_section,
                                                   sizeof (field_section),
                                                   required_insert_count,
                                                   base,
                                                   max_entries,
                                                   index,
                                                   &field_len)
      < 0)
    {
      *out = h3sec_make_finding (
          s, H3SEC_RESULT_UNEXPECTED, ELAPSED_MS (start), build_msg);
      return -1;
    }

  return h3sec_open_and_send_headers (target,
                                      s,
                                      start,
                                      field_section,
                                      field_len,
                                      fin,
                                      open_msg,
                                      send_msg,
                                      stream_out,
                                      out);
}

static int
qpack_send_default_blocked_reference (H3Sec_Target_T target,
                                      const H3Sec_Scenario *s,
                                      double start,
                                      const char *open_msg,
                                      const char *send_msg,
                                      uint64_t *stream_out,
                                      H3Sec_Finding *out)
{
  return qpack_open_and_send_dynamic_reference (target,
                                                s,
                                                start,
                                                1,
                                                1,
                                                H3SEC_DEFAULT_MAX_ENTRIES,
                                                0,
                                                1,
                                                open_msg,
                                                "Failed to build field section "
                                                "prefix",
                                                send_msg,
                                                stream_out,
                                                out);
}

static int
qpack_insert_formatted_entry (H3Sec_Target_T target,
                              const H3Sec_Scenario *s,
                              double start,
                              const char *name_fmt,
                              const char *val_fmt,
                              int index,
                              const char *send_msg,
                              H3Sec_Finding *out)
{
  char name[32], value[32];
  snprintf (name, sizeof (name), name_fmt, index);
  snprintf (value, sizeof (value), val_fmt, index);
  return h3sec_send_insert_literal_checked (target,
                                            s,
                                            start,
                                            name,
                                            strlen (name),
                                            value,
                                            strlen (value),
                                            "Failed to build insert literal",
                                            send_msg,
                                            out);
}

static int
s03_insert_batch_entry (H3Sec_Target_T target,
                        const H3Sec_Scenario *s,
                        double start,
                        int batch,
                        H3Sec_Finding *out)
{
  if (qpack_insert_formatted_entry (target,
                                    s,
                                    start,
                                    "x-leak-%d",
                                    "batch-%d",
                                    batch,
                                    "Connection lost sending Insert",
                                    out)
      < 0)
    return -1;

  return h3sec_poll_or_disconnect (target,
                                   s,
                                   start,
                                   H3SEC_DRAIN_POLL_RETRIES,
                                   H3SEC_POLL_DRAIN_MS,
                                   "Connection lost after batch insert",
                                   out);
}

static int
s03_cancel_referencing_streams (H3Sec_Target_T target,
                                const H3Sec_Scenario *s,
                                double start,
                                int batch,
                                H3Sec_Finding *out)
{
  for (int i = 0; i < S03_STREAMS_PER_BATCH; i++)
    {
      uint64_t sid = UINT64_MAX;
      if (qpack_open_and_send_dynamic_reference (
              target,
              s,
              start,
              (uint64_t)(batch + 1),
              (uint64_t)(batch + 1),
              S03_REFERENCE_MAX_ENTRIES,
              0,
              0,
              "Failed to open bidi stream",
              "Failed to build field section prefix",
              "Connection lost sending blocked HEADERS",
              &sid,
              out)
          < 0)
        return -1;


      if (H3Sec_Target_send_stream (target, sid, NULL, 0, 1) < 0)
        {
          *out = h3sec_make_disconnect_finding (
              target,
              s,
              ELAPSED_MS (start),
              "Connection lost sending stream FIN during cancellation burst");
          return -1;
        }
    }

  return 0;
}

static int
s01_send_forward_reference (H3Sec_Target_T target,
                            const H3Sec_Scenario *s,
                            double start,
                            H3Sec_Finding *out)
{
  if (qpack_send_default_blocked_reference (
          target,
          s,
          start,
          "Failed to open bidi stream",
          "Connection reset sending forward-referencing HEADERS",
          NULL,
          out)
      < 0)
    return -1;


  if (h3sec_poll_or_disconnect (target,
                                s,
                                start,
                                1,
                                H3SEC_POLL_INSERT_MS,
                                "Connection lost after field section with "
                                "forward reference",
                                out)
      < 0)
    return -1;
  if (h3sec_poll_or_disconnect (target,
                                s,
                                start,
                                1,
                                H3SEC_POLL_SETTINGS_MS,
                                "Connection lost after field section with "
                                "forward reference",
                                out)
      < 0)
    return -1;

  return 0;
}

static int
s01_send_delayed_insert (H3Sec_Target_T target,
                         const H3Sec_Scenario *s,
                         double start,
                         H3Sec_Finding *out)
{
  if (h3sec_send_insert_literal_checked (target,
                                         s,
                                         start,
                                         "x-test",
                                         sizeof ("x-test") - 1,
                                         "value",
                                         sizeof ("value") - 1,
                                         "Failed to build insert literal",
                                         "Connection reset sending delayed "
                                         "encoder instruction",
                                         out)
      < 0)
    return -1;

  return h3sec_poll_or_disconnect (
      target,
      s,
      start,
      H3SEC_SHORT_POLL_ITERS,
      H3SEC_POLL_RESPONSE_MS,
      "Connection lost after receiving delayed encoder instruction",
      out);
}


H3Sec_Finding
h3sec_run_s01 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();
  H3Sec_Finding out;

  SETUP_QPACK_OR_FAIL (target, s, start, H3SEC_DEFAULT_TABLE_CAPACITY);

  if (s01_send_forward_reference (target, s, start, &out) < 0)
    return out;

  if (s01_send_delayed_insert (target, s, start, &out) < 0)
    return out;

  return h3sec_make_finding (s,
                             H3SEC_RESULT_PASS,
                             ELAPSED_MS (start),
                             "Server handled forward reference correctly");
}


static int
s02_send_large_insert (H3Sec_Target_T target,
                       const H3Sec_Scenario *s,
                       double start,
                       H3Sec_Finding *out)
{
  uint8_t buf[S02_LARGE_INSERT_BUF];
  char big_value[S02_LARGE_VALUE_SIZE];
  memset (big_value, 'A', sizeof (big_value));

  size_t len = h3sec_build_insert_literal (buf,
                                           sizeof (buf),
                                           "x-large",
                                           sizeof ("x-large") - 1,
                                           big_value,
                                           sizeof (big_value));
  if (len == 0)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_UNEXPECTED,
                                 ELAPSED_MS (start),
                                 "Failed to build large insert");
      return -1;
    }

  if (h3sec_send_encoder (target, buf, len) < 0)
    {
      *out = h3sec_make_disconnect_finding (
          target, s, ELAPSED_MS (start), "Connection lost sending Insert");
      return -1;
    }

  return 0;
}

static int
s02_trigger_capacity_race (H3Sec_Target_T target,
                           const H3Sec_Scenario *s,
                           double start,
                           H3Sec_Finding *out)
{
  if (qpack_send_default_blocked_reference (target,
                                            s,
                                            start,
                                            "Failed to open stream",
                                            "Connection reset sending HEADERS",
                                            NULL,
                                            out)
      < 0)
    return -1;

  if (h3sec_setup_encoder_capacity (target, 0) < 0)
    {
      *out = h3sec_make_disconnect_finding (
          target,
          s,
          ELAPSED_MS (start),
          "Connection reset after Set Capacity 0 (possible use-after-free)");
      return -1;
    }

  return 0;
}

H3Sec_Finding
h3sec_run_s02 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();
  H3Sec_Finding out;

  SETUP_QPACK_OR_FAIL (target, s, start, H3SEC_DEFAULT_TABLE_CAPACITY);

  if (s02_send_large_insert (target, s, start, &out) < 0)
    return out;

  if (s02_trigger_capacity_race (target, s, start, &out) < 0)
    return out;

  if (h3sec_poll_or_disconnect (target,
                                s,
                                start,
                                H3SEC_SHORT_POLL_ITERS,
                                H3SEC_POLL_RESPONSE_MS,
                                "Connection lost after capacity reduction race",
                                &out)
      < 0)
    return out;

  return h3sec_make_finding (
      s,
      H3SEC_RESULT_PASS,
      ELAPSED_MS (start),
      "Server handled capacity reduction race correctly");
}


H3Sec_Finding
h3sec_run_s03 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();
  H3Sec_Finding out;

  SETUP_QPACK_OR_FAIL (target, s, start, H3SEC_DEFAULT_TABLE_CAPACITY);

  for (int batch = 0; batch < S03_BATCHES; batch++)
    {
      if (s03_insert_batch_entry (target, s, start, batch, &out) < 0)
        return out;

      if (s03_cancel_referencing_streams (target, s, start, batch, &out) < 0)
        return out;

      CHECK_ALIVE (
          target, s, start, "Connection lost during ref leak amplification");

      {
        H3Sec_Finding poll_out;
        if (h3sec_poll_or_disconnect (
                target,
                s,
                start,
                1,
                H3SEC_POLL_INSERT_MS,
                "Connection lost while draining cancellation burst",
                &poll_out)
            < 0)
          return poll_out;
      }
    }

  return h3sec_make_finding (
      s,
      H3SEC_RESULT_PASS,
      ELAPSED_MS (start),
      "Server survived ref leak scenario (monitor memory "
      "externally for growth)");
}


static uint64_t
s04_effective_blocked_limit (H3Sec_Target_T target)
{
  uint64_t limit = H3Sec_Target_peer_blocked_streams (target);
  return limit == 0 ? S04_DEFAULT_BLOCKED_STREAM_LIMIT : limit;
}

static int
s04_open_blocked_stream_overflow (H3Sec_Target_T target,
                                  const H3Sec_Scenario *s,
                                  double start,
                                  uint64_t to_open,
                                  H3Sec_Finding *out)
{
  uint64_t streams[S04_BLOCKED_OPEN_BATCH];
  uint64_t opened = 0;
  while (opened < to_open)
    {
      uint64_t remaining = to_open - opened;
      size_t batch = remaining > S04_BLOCKED_OPEN_BATCH ? S04_BLOCKED_OPEN_BATCH
                                                        : (size_t)remaining;
      if (h3sec_open_blocked_stream_batch (
              target,
              s,
              start,
              streams,
              batch,
              H3_REQUEST_CANCELLED,
              "Connection lost when blocked stream limit exceeded",
              out)
          < 0)
        return -1;
      opened += batch;
    }
  return 0;
}

H3Sec_Finding
h3sec_run_s04 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();
  H3Sec_Finding out;


  SETUP_QPACK_OR_FAIL (target, s, start, H3SEC_DEFAULT_TABLE_CAPACITY);

  uint64_t limit = s04_effective_blocked_limit (target);
  uint64_t to_open = limit;
  if (to_open <= UINT64_MAX - S04_OVERFLOW_MARGIN)
    to_open += S04_OVERFLOW_MARGIN;
  if (to_open > S04_MAX_STREAMS_TO_OPEN)
    to_open = S04_MAX_STREAMS_TO_OPEN;

  char detail[H3SEC_STATUS_DETAIL_BUF];
  snprintf (detail,
            sizeof (detail),
            "Opening %lu blocked streams (limit: %lu)",
            (unsigned long)to_open,
            (unsigned long)limit);

  if (s04_open_blocked_stream_overflow (target, s, start, to_open, &out) < 0)
    return out;


  if (h3sec_poll_or_disconnect (target,
                                s,
                                start,
                                H3SEC_POLL_RESPONSE_ITERS,
                                H3SEC_POLL_RESPONSE_MS,
                                "Connection lost under blocked stream overflow",
                                &out)
      < 0)
    return out;

  return h3sec_make_finding (s, H3SEC_RESULT_PASS, ELAPSED_MS (start), detail);
}


static int
s05_insert_and_drain (H3Sec_Target_T target,
                      const H3Sec_Scenario *s,
                      double start,
                      const char *key,
                      size_t key_len,
                      const char *val,
                      size_t val_len,
                      const char *label,
                      H3Sec_Finding *out)
{
  char build_msg[128];
  char send_msg[128];
  char drain_msg[128];
  snprintf (build_msg,
            sizeof (build_msg),
            "Failed to build %s insert while preparing eviction",
            label);
  snprintf (send_msg,
            sizeof (send_msg),
            "Connection lost sending %s insert while preparing eviction",
            label);
  snprintf (drain_msg,
            sizeof (drain_msg),
            "Connection lost after %s insert while preparing eviction",
            label);

  if (h3sec_send_insert_literal_checked (target,
                                         s,
                                         start,
                                         key,
                                         key_len,
                                         val,
                                         val_len,
                                         build_msg,
                                         send_msg,
                                         out)
      < 0)
    return -1;

  return h3sec_poll_or_disconnect (
      target, s, start, 1, H3SEC_POLL_DRAIN_MS, drain_msg, out);
}

static H3Sec_Finding
s05_send_duplicate_of_evicted (H3Sec_Target_T target,
                               const H3Sec_Scenario *s,
                               double start)
{
  uint8_t buf[H3SEC_QPACK_INSTR_BUF];
  size_t len = h3sec_build_duplicate (buf, sizeof (buf), 1);
  if (len == 0)
    return h3sec_make_finding (s,
                               H3SEC_RESULT_UNEXPECTED,
                               ELAPSED_MS (start),
                               "Failed to build Duplicate instruction");

  if (h3sec_send_encoder (target, buf, len) < 0)
    return h3sec_make_disconnect_finding (
        target,
        s,
        ELAPSED_MS (start),
        "Connection reset sending Duplicate of evicted entry");

  H3Sec_Finding out;
  if (h3sec_poll_or_disconnect (target,
                                s,
                                start,
                                H3SEC_POLL_RESPONSE_ITERS,
                                H3SEC_POLL_RESPONSE_MS,
                                "Connection lost after Duplicate of evicted "
                                "entry",
                                &out)
      < 0)
    return out;

  return h3sec_make_finding (s,
                             H3SEC_RESULT_PASS,
                             ELAPSED_MS (start),
                             "Server rejected or handled Duplicate correctly");
}

H3Sec_Finding
h3sec_run_s05 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();


  SETUP_QPACK_OR_FAIL (target, s, start, S05_SMALL_TABLE_CAPACITY);

  H3Sec_Finding out;


  if (s05_insert_and_drain (target,
                            s,
                            start,
                            "key-a",
                            sizeof ("key-a") - 1,
                            "val-a",
                            sizeof ("val-a") - 1,
                            "first",
                            &out)
      < 0)
    return out;


  if (s05_insert_and_drain (target,
                            s,
                            start,
                            "key-b",
                            sizeof ("key-b") - 1,
                            "val-b",
                            sizeof ("val-b") - 1,
                            "second",
                            &out)
      < 0)
    return out;

  return s05_send_duplicate_of_evicted (target, s, start);
}


H3Sec_Finding
h3sec_run_s06 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();

  SETUP_QPACK_OR_FAIL (target, s, start, H3SEC_DEFAULT_TABLE_CAPACITY);


  uint8_t partial[] = { QPACK_INSERT_LITERAL };
  if (H3Sec_Target_send_stream (target,
                                H3Sec_Target_get_encoder_stream (target),
                                partial,
                                sizeof (partial),
                                1)
      < 0)
    return h3sec_make_disconnect_finding (
        target,
        s,
        ELAPSED_MS (start),
        "Connection reset sending partial instruction with FIN");

  H3Sec_Finding out;
  if (h3sec_poll_or_disconnect (
          target,
          s,
          start,
          H3SEC_POLL_RESPONSE_ITERS,
          H3SEC_POLL_RESPONSE_MS,
          "Connection lost sending partial encoder instruction",
          &out)
      < 0)
    return out;

  return h3sec_make_finding (s,
                             H3SEC_RESULT_PASS,
                             ELAPSED_MS (start),
                             "Server handled partial instruction gracefully");
}


static int
s07_send_overflow_increment (H3Sec_Target_T target,
                             const H3Sec_Scenario *s,
                             double start,
                             H3Sec_Finding *out)
{
  uint8_t buf[H3SEC_QPACK_INSTR_BUF];
  size_t len = h3sec_build_insert_count_inc (
      buf, sizeof (buf), S07_OVERFLOW_INCREMENT);
  if (len == 0)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_UNEXPECTED,
                                 ELAPSED_MS (start),
                                 "Failed to build Insert Count Increment");
      return -1;
    }
  if (h3sec_send_decoder (target, buf, len) < 0)
    {
      *out = h3sec_make_disconnect_finding (
          target,
          s,
          ELAPSED_MS (start),
          "Connection reset sending overflowed Insert Count Inc");
      return -1;
    }
  return 0;
}

static H3Sec_Finding
s07_finalize_overflow (H3Sec_Target_T target,
                       const H3Sec_Scenario *s,
                       double start)
{
  H3Sec_Finding out;

  if (h3sec_poll_or_disconnect (
          target,
          s,
          start,
          1,
          H3SEC_POLL_INSERT_MS,
          "Connection lost before Insert Count Increment overflow test",
          &out)
      < 0)
    return out;

  if (s07_send_overflow_increment (target, s, start, &out) < 0)
    return out;

  if (h3sec_poll_or_disconnect (
          target,
          s,
          start,
          H3SEC_POLL_RESPONSE_ITERS,
          H3SEC_POLL_RESPONSE_MS,
          "Connection lost after Insert Count Increment overflow",
          &out)
      < 0)
    return out;

  return h3sec_make_finding (
      s,
      H3SEC_RESULT_PASS,
      ELAPSED_MS (start),
      "Server rejected or handled overflowed increment correctly");
}

H3Sec_Finding
h3sec_run_s07 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();

  SETUP_QPACK_OR_FAIL (target, s, start, H3SEC_DEFAULT_TABLE_CAPACITY);

  H3Sec_Finding out;

  for (int i = 0; i < S07_INSERT_COUNT; i++)
    {
      if (qpack_insert_formatted_entry (target,
                                        s,
                                        start,
                                        "x-inc-%d",
                                        "val-%d",
                                        i,
                                        "Connection lost sending Insert",
                                        &out)
          < 0)
        return out;
    }

  return s07_finalize_overflow (target, s, start);
}


static int
s08_interleave_once (H3Sec_Target_T target,
                     const H3Sec_Scenario *s,
                     double start,
                     int iteration,
                     H3Sec_Finding *out)
{
  if (qpack_insert_formatted_entry (target,
                                    s,
                                    start,
                                    "x-race-%d",
                                    "v-%d",
                                    iteration,
                                    "Connection lost sending Insert",
                                    out)
      < 0)
    return -1;

  return qpack_open_and_send_dynamic_reference (
      target,
      s,
      start,
      (uint64_t)(iteration + 1),
      (uint64_t)(iteration + 1),
      S08_MAX_ENTRIES,
      0,
      1,
      "Failed to open bidi stream",
      "Failed to build field section prefix",
      "Connection lost sending rapid interleave HEADERS",
      NULL,
      out);
}

H3Sec_Finding
h3sec_run_s08 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();
  H3Sec_Finding out;

  SETUP_QPACK_OR_FAIL (target, s, start, S08_TABLE_CAPACITY);

  for (int i = 0; i < S08_ITERATIONS; i++)
    {
      if (s08_interleave_once (target, s, start, i, &out) < 0)
        return out;
    }

  if (h3sec_poll_or_disconnect (target,
                                s,
                                start,
                                H3SEC_SHORT_POLL_ITERS,
                                H3SEC_POLL_RESPONSE_MS,
                                "Connection lost during rapid interleave drain",
                                &out)
      < 0)
    return out;

  return h3sec_make_finding (
      s,
      H3SEC_RESULT_PASS,
      ELAPSED_MS (start),
      "Server survived rapid encoder/request interleave");
}

static int
s09_insert_range (H3Sec_Target_T target,
                  const H3Sec_Scenario *s,
                  double start,
                  int begin,
                  int end,
                  H3Sec_Finding *out)
{
  for (int i = begin; i < end; i++)
    {
      if (qpack_insert_formatted_entry (target,
                                        s,
                                        start,
                                        "x-churn-%d",
                                        "v%d",
                                        i,
                                        "Connection lost sending Insert",
                                        out)
          < 0)
        return -1;
    }

  return 0;
}

static int
s09_pin_inflight_references (H3Sec_Target_T target,
                             const H3Sec_Scenario *s,
                             double start,
                             H3Sec_Finding *out)
{
  for (int i = 0; i < S09_PINNED_ENTRIES; i++)
    {
      uint64_t sid = UINT64_MAX;
      if (h3sec_open_stream_or_fail (target,
                                     s,
                                     start,
                                     &sid,
                                     "Failed to open stream while pinning "
                                     "in-flight references",
                                     out)
          < 0)
        return -1;

      uint8_t fs[H3SEC_FIELD_SECTION_BUF];
      size_t fs_len = 0;
      if (qpack_build_dynamic_reference_field_section (
              fs,
              sizeof (fs),
              S09_PINNED_ENTRIES,
              S09_PINNED_ENTRIES,
              S09_MAX_ENTRIES,
              (uint8_t)(S09_PINNED_ENTRIES - 1 - i),
              &fs_len)
          < 0)
        {
          *out = h3sec_make_finding (
              s,
              H3SEC_RESULT_UNEXPECTED,
              ELAPSED_MS (start),
              "Failed to build pinned reference field section");
          return -1;
        }

      if (h3sec_send_headers_frame (target, sid, fs, fs_len, 1) < 0)
        {
          *out = h3sec_make_disconnect_finding (
              target,
              s,
              ELAPSED_MS (start),
              "Connection lost sending pinned reference HEADERS");
          return -1;
        }
    }

  return 0;
}


H3Sec_Finding
h3sec_run_s09 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();
  H3Sec_Finding out;


  SETUP_QPACK_OR_FAIL (target, s, start, S09_TABLE_CAPACITY_BYTES);

  if (s09_insert_range (target, s, start, 0, S09_PINNED_ENTRIES, &out) < 0)
    return out;

  if (h3sec_poll_or_disconnect (
          target,
          s,
          start,
          1,
          H3SEC_POLL_INSERT_MS,
          "Connection lost after initial inserts in churn scenario",
          &out)
      < 0)
    return out;

  if (s09_pin_inflight_references (target, s, start, &out) < 0)
    return out;


  if (s09_insert_range (
          target, s, start, S09_PINNED_ENTRIES, S09_PINNED_ENTRIES * 2, &out)
      < 0)
    return out;

  if (h3sec_poll_or_disconnect (
          target,
          s,
          start,
          H3SEC_SHORT_POLL_ITERS,
          H3SEC_POLL_RESPONSE_MS,
          "Connection lost after churn evicted referenced entries",
          &out)
      < 0)
    return out;

  return h3sec_make_finding (
      s,
      H3SEC_RESULT_PASS,
      ELAPSED_MS (start),
      "Server survived table churn with outstanding references");
}


static int
s10_populate_table (H3Sec_Target_T target,
                    const H3Sec_Scenario *s,
                    double start,
                    H3Sec_Finding *out)
{
  for (int i = 0; i < S10_POPULATE_ENTRIES; i++)
    {
      if (qpack_insert_formatted_entry (target,
                                        s,
                                        start,
                                        "x-zerortt-%d",
                                        "state-%d",
                                        i,
                                        "Connection lost sending Insert",
                                        out)
          < 0)
        return -1;
    }

  return h3sec_poll_or_disconnect (
      target,
      s,
      start,
      1,
      H3SEC_POLL_INSERT_MS,
      "Connection lost after populating table before 0-RTT",
      out);
}


static int
s10_export_and_reconnect (H3Sec_Target_T target,
                          const H3Sec_Scenario *s,
                          double start,
                          H3Sec_Finding *out)
{
  if (H3Sec_Target_health_check (target) < 0)
    {
      *out
          = h3sec_make_finding (s,
                                H3SEC_RESULT_UNEXPECTED,
                                ELAPSED_MS (start),
                                "Health check failed before resumption export");
      return -1;
    }

  if (H3Sec_Target_export_resumption (target) < 0)
    {
      *out = h3sec_make_finding (
          s,
          H3SEC_RESULT_SKIP,
          ELAPSED_MS (start),
          "Server did not provide resumption ticket (0-RTT not available)");
      return -1;
    }

  H3Sec_Target_disconnect (target);

  if (H3Sec_Target_connect_0rtt (target, H3SEC_DEFAULT_TIMEOUT_MS) < 0)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_UNEXPECTED,
                                 ELAPSED_MS (start),
                                 "Failed to initiate 0-RTT connection");
      return -1;
    }

  return 0;
}

static int
s10_send_0rtt_frame (H3Sec_Target_T target,
                     const H3Sec_Scenario *s,
                     double start,
                     uint64_t stream,
                     const uint8_t *field_section,
                     size_t field_len,
                     H3Sec_Finding *out)
{
  uint8_t frame_hdr[H3SEC_FRAME_HEADER_MAX];
  int hdr_len = SocketHTTP3_Frame_write_header (
      HTTP3_FRAME_HEADERS, field_len, frame_hdr, sizeof (frame_hdr));
  if (hdr_len < 0)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_UNEXPECTED,
                                 ELAPSED_MS (start),
                                 "Failed to write frame header");
      return -1;
    }

  if (H3Sec_Target_send_stream_0rtt (
          target, stream, frame_hdr, (size_t)hdr_len, 0)
      < 0)
    {
      *out = h3sec_make_disconnect_finding (
          target, s, ELAPSED_MS (start), "Failed to send 0-RTT frame header");
      return -1;
    }

  if (H3Sec_Target_send_stream_0rtt (
          target, stream, field_section, field_len, 1)
      < 0)
    {
      *out = h3sec_make_disconnect_finding (
          target,
          s,
          ELAPSED_MS (start),
          "Connection reset sending 0-RTT HEADERS with stale table refs");
      return -1;
    }

  return 0;
}

static int
s10_send_stale_0rtt_headers (H3Sec_Target_T target,
                             const H3Sec_Scenario *s,
                             double start,
                             H3Sec_Finding *out)
{
  uint64_t req_stream = UINT64_MAX;
  if (h3sec_open_stream_or_fail (target,
                                 s,
                                 start,
                                 &req_stream,
                                 "Failed to open bidi stream for 0-RTT request",
                                 out)
      < 0)
    return -1;

  uint8_t field_section[H3SEC_FIELD_SECTION_BUF];
  size_t pos = 0;
  if (qpack_build_dynamic_reference_field_section (field_section,
                                                   sizeof (field_section),
                                                   S10_POPULATE_ENTRIES,
                                                   S10_POPULATE_ENTRIES,
                                                   H3SEC_DEFAULT_MAX_ENTRIES,
                                                   0,
                                                   &pos)
      < 0)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_UNEXPECTED,
                                 ELAPSED_MS (start),
                                 "Failed to build field section prefix");
      return -1;
    }

  return s10_send_0rtt_frame (
      target, s, start, req_stream, field_section, pos, out);
}

H3Sec_Finding
h3sec_run_s10 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();
  H3Sec_Finding out;

  SETUP_QPACK_OR_FAIL (target, s, start, H3SEC_DEFAULT_TABLE_CAPACITY);

  if (s10_populate_table (target, s, start, &out) < 0)
    return out;

  if (s10_export_and_reconnect (target, s, start, &out) < 0)
    return out;


  if (s10_send_stale_0rtt_headers (target, s, start, &out) < 0)
    return out;

  if (h3sec_poll_or_disconnect (
          target,
          s,
          start,
          H3SEC_HEALTH_CHECK_POLL_ITERS,
          H3SEC_POLL_RESPONSE_MS,
          "Connection lost processing 0-RTT HEADERS with stale QPACK refs",
          &out)
      < 0)
    return out;

  return h3sec_make_finding (
      s,
      H3SEC_RESULT_PASS,
      ELAPSED_MS (start),
      "Server handled 0-RTT with stale QPACK references correctly "
      "(rejected 0-RTT or reset table)");
}
