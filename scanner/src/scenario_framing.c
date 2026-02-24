/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "h3sec.h"
#include "h3sec_internal.h"
#include "http/SocketHTTP3-constants.h"

#define S84_BOGUS_RIC 100

typedef enum
{
  FRAME_TARGET_CONTROL,
  FRAME_TARGET_REQUEST,
} frame_target;

typedef enum
{
  FRAME_CASE_DATA_ON_CONTROL,
  FRAME_CASE_HEADERS_ON_CONTROL,
  FRAME_CASE_SETTINGS_ON_REQUEST,
  FRAME_CASE_SETTINGS_ON_CONTROL,
  FRAME_CASE_H2_PRIORITY_ON_CONTROL,
  FRAME_CASE_PUSH_PROMISE_ON_REQUEST,
  FRAME_CASE_GOAWAY_ON_REQUEST,
} frame_case_kind;

typedef struct
{
  frame_case_kind kind;
  frame_target target;
  const char *send_msg;
  const char *poll_msg;
  const char *pass_msg;
} frame_case_spec;

#define H3SEC_RESERVED_GREASE_FRAME_TYPE 0x21ULL
#define H3SEC_MAX_CLIENT_BIDI_STREAM_ID UINT64_C (0x3FFFFFFFFFFFFFFC)
#define H3SEC_FIRST_GOAWAY_ID 100ULL
#define S80_SECOND_GOAWAY_STREAM_ID 4

static const uint8_t h3sec_reserved_control_payload[] = {
  0xDE,
  0xAD,
  0xBE,
  0xEF,
};

static const uint8_t h3sec_reserved_request_payload[] = {
  0xDE,
  0xAD,
};

static int s76_send_initial_headers (H3Sec_Target_T target,
                                     const H3Sec_Scenario *s,
                                     double start,
                                     uint64_t *req_stream_out,
                                     H3Sec_Finding *out);

static int s76_send_reserved_frame (H3Sec_Target_T target,
                                    const H3Sec_Scenario *s,
                                    double start,
                                    uint64_t req_stream,
                                    H3Sec_Finding *out);

static int send_plain_get_request (H3Sec_Target_T target,
                                   const H3Sec_Scenario *s,
                                   double start,
                                   H3Sec_Finding *out);

static H3Sec_Finding
test_frame_common (H3Sec_Target_T target,
                   const H3Sec_Scenario *s,
                   frame_target destination,
                   const uint8_t *frame,
                   size_t frame_len,
                   const char *send_msg,
                   const char *poll_msg,
                   const char *pass_msg)
{
  double start = H3Sec_now_ms ();

  if (frame_len == 0)
    return h3sec_make_finding (s,
                               H3SEC_RESULT_UNEXPECTED,
                               ELAPSED_MS (start),
                               "Failed to build frame");

  if (destination == FRAME_TARGET_CONTROL)
    {
      if (h3sec_send_control (target, frame, frame_len) < 0)
        return h3sec_make_disconnect_finding (
            target, s, ELAPSED_MS (start), send_msg);
    }
  else
    {
      H3Sec_Finding err;
      uint64_t req_stream = UINT64_MAX;
      if (h3sec_open_stream_or_fail (
              target, s, start, &req_stream, "Failed to open bidi stream", &err)
          < 0)
        return err;

      if (H3Sec_Target_send_stream (target, req_stream, frame, frame_len, 1)
          < 0)
        return h3sec_make_disconnect_finding (
            target, s, ELAPSED_MS (start), send_msg);
    }

  if (!h3sec_poll_alive (
          target, H3SEC_POLL_RESPONSE_ITERS, H3SEC_POLL_RESPONSE_MS))
    return h3sec_make_disconnect_finding (
        target, s, ELAPSED_MS (start), poll_msg);

  return h3sec_make_finding (
      s, H3SEC_RESULT_PASS, ELAPSED_MS (start), pass_msg);
}

static H3Sec_Finding
run_trailer_validation_case (H3Sec_Target_T target,
                             const H3Sec_Scenario *s,
                             const h3sec_header_pair *trailers,
                             size_t trailer_count,
                             const char *context)
{
  static const h3sec_header_pair base_headers[] = {
    H (":method", "POST"),         H (":scheme", "https"),    H (":path", "/"),
    H (":authority", "localhost"), H ("content-length", "5"),
  };

  return h3sec_send_request_with_trailers (target,
                                           s,
                                           base_headers,
                                           COUNTOF (base_headers),
                                           (const uint8_t *)"hello",
                                           sizeof ("hello") - 1,
                                           trailers,
                                           trailer_count,
                                           context);
}

static size_t
build_data_on_control_frame (uint8_t *frame, size_t frame_cap)
{
  static const uint8_t payload[] = "hello";
  return h3sec_build_frame (
      frame, frame_cap, HTTP3_FRAME_DATA, payload, sizeof (payload) - 1);
}

static size_t
build_headers_on_control_frame (uint8_t *frame, size_t frame_cap)
{
  static const uint8_t field_section[] = {
    0x00,
    0x00,
  };
  return h3sec_build_frame (frame,
                            frame_cap,
                            HTTP3_FRAME_HEADERS,
                            field_section,
                            sizeof (field_section));
}

static size_t
build_h2_priority_on_control_frame (uint8_t *frame, size_t frame_cap)
{
  static const uint8_t payload[] = {
    0x00, 0x00, 0x00, 0x01, 0x10,
  };
  return h3sec_build_frame (
      frame, frame_cap, HTTP3_H2_FRAME_PRIORITY, payload, sizeof (payload));
}

static size_t
build_frame_case (frame_case_kind kind, uint8_t *frame, size_t frame_cap)
{
  switch (kind)
    {
    case FRAME_CASE_DATA_ON_CONTROL:
      return build_data_on_control_frame (frame, frame_cap);
    case FRAME_CASE_HEADERS_ON_CONTROL:
      return build_headers_on_control_frame (frame, frame_cap);
    case FRAME_CASE_SETTINGS_ON_REQUEST:
    case FRAME_CASE_SETTINGS_ON_CONTROL:
      return h3sec_build_settings_frame (frame, frame_cap);
    case FRAME_CASE_H2_PRIORITY_ON_CONTROL:
      return build_h2_priority_on_control_frame (frame, frame_cap);
    case FRAME_CASE_PUSH_PROMISE_ON_REQUEST:
      return h3sec_build_push_promise_frame (frame, frame_cap, 0);
    case FRAME_CASE_GOAWAY_ON_REQUEST:
      return h3sec_build_goaway_frame (frame, frame_cap, 0);
    }
  return 0;
}

static H3Sec_Finding
run_frame_case (H3Sec_Target_T target,
                const H3Sec_Scenario *s,
                const frame_case_spec *spec)
{
  uint8_t frame[H3SEC_FRAME_BUF];
  size_t frame_len = build_frame_case (spec->kind, frame, sizeof (frame));
  return test_frame_common (target,
                            s,
                            spec->target,
                            frame,
                            frame_len,
                            spec->send_msg,
                            spec->poll_msg,
                            spec->pass_msg);
}

static int
build_and_send_static_get_headers (H3Sec_Target_T target,
                                   const H3Sec_Scenario *s,
                                   double start,
                                   int fin,
                                   const char *open_msg,
                                   const char *send_msg,
                                   uint64_t *stream_out,
                                   H3Sec_Finding *out)
{
  uint8_t headers_buf[H3SEC_FRAME_HEADERS_BUF];
  size_t headers_len = h3sec_build_static_get_headers (
      headers_buf, sizeof (headers_buf), "localhost", "/");
  if (headers_len == 0)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_UNEXPECTED,
                                 ELAPSED_MS (start),
                                 "Failed to build GET headers");
      return -1;
    }

  return h3sec_open_and_send_headers (target,
                                      s,
                                      start,
                                      headers_buf,
                                      headers_len,
                                      fin,
                                      open_msg,
                                      send_msg,
                                      stream_out,
                                      out);
}

#define DEFINE_FRAME_CASE_RUNNER(fn_name, spec_name)                     \
  H3Sec_Finding fn_name (H3Sec_Target_T target, const H3Sec_Scenario *s) \
  {                                                                      \
    return run_frame_case (target, s, &(spec_name));                     \
  }

static const frame_case_spec s11_frame_case = {
  FRAME_CASE_DATA_ON_CONTROL,
  FRAME_TARGET_CONTROL,
  "Connection reset sending DATA on control stream",
  "Server closed after DATA on control stream",
  "Server handled DATA on control stream gracefully",
};

static const frame_case_spec s12_frame_case = {
  FRAME_CASE_HEADERS_ON_CONTROL,
  FRAME_TARGET_CONTROL,
  "Connection reset sending HEADERS on control stream",
  "Server closed after HEADERS on control stream",
  "Server handled HEADERS on control stream gracefully",
};

static const frame_case_spec s13_frame_case = {
  FRAME_CASE_SETTINGS_ON_REQUEST,
  FRAME_TARGET_REQUEST,
  "Connection reset sending SETTINGS on request stream",
  "Server closed after SETTINGS on request stream",
  "Server handled SETTINGS on request stream gracefully",
};

static const frame_case_spec s14_frame_case = {
  FRAME_CASE_SETTINGS_ON_CONTROL,
  FRAME_TARGET_CONTROL,
  "Connection reset sending duplicate SETTINGS",
  "Server closed after duplicate SETTINGS",
  "Server handled duplicate SETTINGS gracefully",
};

static const frame_case_spec s15_frame_case = {
  FRAME_CASE_H2_PRIORITY_ON_CONTROL,
  FRAME_TARGET_CONTROL,
  "Connection reset sending H2 PRIORITY frame",
  "Server closed after reserved H2 frame type",
  "Server handled reserved H2 frame type gracefully",
};

static const frame_case_spec s17_frame_case = {
  FRAME_CASE_PUSH_PROMISE_ON_REQUEST,
  FRAME_TARGET_REQUEST,
  "Connection reset sending client PUSH_PROMISE",
  "Server closed after client PUSH_PROMISE",
  "Server handled client PUSH_PROMISE gracefully",
};

static const frame_case_spec s18_frame_case = {
  FRAME_CASE_GOAWAY_ON_REQUEST,
  FRAME_TARGET_REQUEST,
  "Connection reset sending GOAWAY on request stream",
  "Server closed after GOAWAY on request stream",
  "Server handled GOAWAY on request stream gracefully",
};

DEFINE_FRAME_CASE_RUNNER (h3sec_run_s11, s11_frame_case)
DEFINE_FRAME_CASE_RUNNER (h3sec_run_s12, s12_frame_case)
DEFINE_FRAME_CASE_RUNNER (h3sec_run_s13, s13_frame_case)


DEFINE_FRAME_CASE_RUNNER (h3sec_run_s14, s14_frame_case)


DEFINE_FRAME_CASE_RUNNER (h3sec_run_s15, s15_frame_case)


DEFINE_FRAME_CASE_RUNNER (h3sec_run_s17, s17_frame_case)


DEFINE_FRAME_CASE_RUNNER (h3sec_run_s18, s18_frame_case)


H3Sec_Finding
h3sec_run_s16 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();

  if (H3Sec_Target_send_stream (
          target, H3Sec_Target_get_control_stream (target), NULL, 0, 1)
      < 0)
    return h3sec_make_disconnect_finding (
        target,
        s,
        ELAPSED_MS (start),
        "Connection reset sending FIN on control stream");

  if (!h3sec_poll_alive (
          target, H3SEC_POLL_RESPONSE_ITERS, H3SEC_POLL_RESPONSE_MS))
    return h3sec_make_disconnect_finding (
        target,
        s,
        ELAPSED_MS (start),
        "Server closed after control stream FIN");

  return h3sec_make_finding (
      s,
      H3SEC_RESULT_PASS,
      ELAPSED_MS (start),
      "Server handled control stream closure gracefully");
}


H3Sec_Finding
h3sec_run_s73 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  uint8_t payload[] = "hello";
  uint8_t frame[H3SEC_FRAME_BUF];
  size_t frame_len = h3sec_build_frame (
      frame, sizeof (frame), HTTP3_FRAME_DATA, payload, sizeof (payload) - 1);
  return test_frame_common (target,
                            s,
                            FRAME_TARGET_REQUEST,
                            frame,
                            frame_len,
                            "Connection reset sending DATA before HEADERS",
                            "Server closed after DATA before HEADERS",
                            "Server handled DATA before HEADERS gracefully");
}

H3Sec_Finding
h3sec_run_s74 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  uint8_t frame[H3SEC_FRAME_BUF];
  size_t frame_len
      = h3sec_build_frame (frame, sizeof (frame), HTTP3_FRAME_HEADERS, NULL, 0);
  return test_frame_common (target,
                            s,
                            FRAME_TARGET_REQUEST,
                            frame,
                            frame_len,
                            "Connection reset sending zero-length HEADERS",
                            "Server closed after zero-length HEADERS",
                            "Server handled zero-length HEADERS gracefully");
}


H3Sec_Finding
h3sec_run_s75 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  uint8_t frame[H3SEC_FRAME_BUF];
  size_t frame_len
      = h3sec_build_frame (frame,
                           sizeof (frame),
                           H3SEC_RESERVED_GREASE_FRAME_TYPE,
                           h3sec_reserved_control_payload,
                           sizeof (h3sec_reserved_control_payload));
  return test_frame_common (
      target,
      s,
      FRAME_TARGET_CONTROL,
      frame,
      frame_len,
      "Connection reset sending reserved frame on control",
      "Server closed after reserved frame on control stream",
      "Server ignored reserved frame on control stream");
}

H3Sec_Finding
h3sec_run_s76 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();
  H3Sec_Finding out;
  uint64_t req_stream = UINT64_MAX;

  if (s76_send_initial_headers (target, s, start, &req_stream, &out) < 0)
    return out;
  if (s76_send_reserved_frame (target, s, start, req_stream, &out) < 0)
    return out;

  if (h3sec_poll_or_disconnect (
          target,
          s,
          start,
          H3SEC_POLL_RESPONSE_ITERS,
          H3SEC_POLL_RESPONSE_MS,
          "Server closed after reserved frame on request stream",
          &out)
      < 0)
    return out;

  return h3sec_make_finding (s,
                             H3SEC_RESULT_PASS,
                             ELAPSED_MS (start),
                             "Server ignored reserved frame on request stream");
}


H3Sec_Finding
h3sec_run_s77 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  uint8_t frame[H3SEC_FRAME_BUF];
  size_t frame_len = h3sec_build_cancel_push_frame (frame, sizeof (frame), 0);
  return test_frame_common (
      target,
      s,
      FRAME_TARGET_REQUEST,
      frame,
      frame_len,
      "Connection reset sending CANCEL_PUSH on request stream",
      "Server closed after CANCEL_PUSH on request stream",
      "Server handled CANCEL_PUSH on request stream");
}


H3Sec_Finding
h3sec_run_s78 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  uint8_t frame[H3SEC_FRAME_BUF];
  size_t frame_len = h3sec_build_max_push_id_frame (frame, sizeof (frame), 0);
  return test_frame_common (
      target,
      s,
      FRAME_TARGET_REQUEST,
      frame,
      frame_len,
      "Connection reset sending MAX_PUSH_ID on request stream",
      "Server closed after MAX_PUSH_ID on request stream",
      "Server handled MAX_PUSH_ID on request stream");
}


H3Sec_Finding
h3sec_run_s79 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  uint8_t frame[H3SEC_FRAME_BUF];
  size_t frame_len = h3sec_build_goaway_frame (
      frame, sizeof (frame), H3SEC_MAX_CLIENT_BIDI_STREAM_ID);
  return test_frame_common (target,
                            s,
                            FRAME_TARGET_CONTROL,
                            frame,
                            frame_len,
                            "Connection reset sending GOAWAY with max ID",
                            "Server closed after GOAWAY with max ID",
                            "Server handled GOAWAY with max ID gracefully");
}


H3Sec_Finding
h3sec_run_s80 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();

  uint8_t frame[H3SEC_FRAME_BUF];
  size_t frame_len
      = h3sec_build_goaway_frame (frame, sizeof (frame), H3SEC_FIRST_GOAWAY_ID);
  if (frame_len == 0)
    return h3sec_make_finding (s,
                               H3SEC_RESULT_UNEXPECTED,
                               ELAPSED_MS (start),
                               "Failed to build first GOAWAY frame");

  if (h3sec_send_control (target, frame, frame_len) < 0)
    return h3sec_make_disconnect_finding (
        target, s, ELAPSED_MS (start), "Connection reset sending first GOAWAY");

  if (!h3sec_poll_alive (target, 1, H3SEC_POLL_INSERT_MS))
    return h3sec_make_disconnect_finding (
        target, s, ELAPSED_MS (start), "Connection lost after first GOAWAY");

  frame_len = h3sec_build_goaway_frame (
      frame, sizeof (frame), S80_SECOND_GOAWAY_STREAM_ID);
  if (frame_len == 0)
    return h3sec_make_finding (s,
                               H3SEC_RESULT_UNEXPECTED,
                               ELAPSED_MS (start),
                               "Failed to build second GOAWAY frame");

  if (h3sec_send_control (target, frame, frame_len) < 0)
    return h3sec_make_disconnect_finding (
        target,
        s,
        ELAPSED_MS (start),
        "Connection reset sending second GOAWAY");

  if (!h3sec_poll_alive (
          target, H3SEC_POLL_RESPONSE_ITERS, H3SEC_POLL_RESPONSE_MS))
    return h3sec_make_disconnect_finding (
        target, s, ELAPSED_MS (start), "Server closed after multiple GOAWAYs");

  return h3sec_make_finding (s,
                             H3SEC_RESULT_PASS,
                             ELAPSED_MS (start),
                             "Server handled multiple GOAWAYs gracefully");
}


H3Sec_Finding
h3sec_run_s81 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  h3sec_header_pair trailers[] = {
    H (":method", "GET"),
  };
  return run_trailer_validation_case (target,
                                      s,
                                      trailers,
                                      COUNTOF (trailers),
                                      "Pseudo-header :method in trailer");
}


H3Sec_Finding
h3sec_run_s82 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  h3sec_header_pair trailers[] = {
    H ("transfer-encoding", "chunked"),
  };
  return run_trailer_validation_case (
      target, s, trailers, COUNTOF (trailers), "Transfer-Encoding in trailer");
}

static int
prepare_single_dynamic_entry (H3Sec_Target_T target,
                              const H3Sec_Scenario *s,
                              double start,
                              H3Sec_Finding *out)
{
  uint8_t buf[H3SEC_QPACK_INSTR_BUF];
  size_t len = h3sec_build_set_capacity (
      buf, sizeof (buf), H3SEC_DEFAULT_TABLE_CAPACITY);
  if (len == 0)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_UNEXPECTED,
                                 ELAPSED_MS (start),
                                 "Failed to build Set Capacity");
      return -1;
    }

  if (h3sec_send_encoder (target, buf, len) < 0)
    {
      *out = h3sec_make_disconnect_finding (
          target,
          s,
          ELAPSED_MS (start),
          "Connection lost sending Set Capacity");
      return -1;
    }

  if (h3sec_send_insert_literal_checked (target,
                                         s,
                                         start,
                                         "x-test",
                                         sizeof ("x-test") - 1,
                                         "value",
                                         sizeof ("value") - 1,
                                         "Failed to build initial insert",
                                         "Connection lost sending Insert",
                                         out)
      < 0)
    return -1;

  if (h3sec_poll_or_disconnect (target,
                                s,
                                start,
                                1,
                                H3SEC_POLL_INSERT_MS,
                                "Connection lost after initial insert",
                                out)
      < 0)
    return -1;

  return 0;
}

typedef int (*ric_field_builder_fn) (uint8_t *fs, size_t cap, size_t *len_out);

static int
build_s83_ric_too_small (uint8_t *fs, size_t cap, size_t *len_out)
{
  if (cap < 3)
    return -1;

  fs[0] = 0x00;
  fs[1] = 0x00;
  fs[2] = QPACK_INDEXED_DYNAMIC;
  *len_out = 3;
  return 0;
}

static int
build_s84_ric_too_large (uint8_t *fs, size_t cap, size_t *len_out)
{
  size_t pos = h3sec_build_field_section_prefix (
      fs, cap, S84_BOGUS_RIC, S84_BOGUS_RIC, H3SEC_DEFAULT_MAX_ENTRIES);
  if (pos == 0 || pos >= cap)
    return -1;

  fs[pos++] = QPACK_INDEXED_DYNAMIC;
  *len_out = pos;
  return 0;
}

static H3Sec_Finding
run_ric_mismatch_case (H3Sec_Target_T target,
                       const H3Sec_Scenario *s,
                       ric_field_builder_fn builder,
                       const char *build_msg,
                       const char *send_msg,
                       const char *poll_msg,
                       const char *pass_msg)
{
  double start = H3Sec_now_ms ();
  H3Sec_Finding out;

  if (prepare_single_dynamic_entry (target, s, start, &out) < 0)
    return out;

  uint64_t req_stream = UINT64_MAX;
  if (h3sec_open_stream_or_fail (
          target, s, start, &req_stream, "Failed to open bidi stream", &out)
      < 0)
    return out;

  uint8_t fs[H3SEC_FIELD_SECTION_BUF];
  size_t fs_len = 0;
  if (builder (fs, sizeof (fs), &fs_len) < 0)
    return h3sec_make_finding (
        s, H3SEC_RESULT_UNEXPECTED, ELAPSED_MS (start), build_msg);

  if (h3sec_send_headers_frame (target, req_stream, fs, fs_len, 1) < 0)
    return h3sec_make_disconnect_finding (
        target, s, ELAPSED_MS (start), send_msg);

  if (h3sec_poll_or_disconnect (target,
                                s,
                                start,
                                H3SEC_POLL_RESPONSE_ITERS,
                                H3SEC_POLL_RESPONSE_MS,
                                poll_msg,
                                &out)
      < 0)
    return out;

  return h3sec_make_finding (
      s, H3SEC_RESULT_PASS, ELAPSED_MS (start), pass_msg);
}


H3Sec_Finding
h3sec_run_s83 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  return run_ric_mismatch_case (
      target,
      s,
      build_s83_ric_too_small,
      "Failed to build field section for RIC too small",
      "Connection reset sending HEADERS with RIC too small",
      "Connection lost after RIC too small",
      "Server handled RIC mismatch (too small) correctly");
}


H3Sec_Finding
h3sec_run_s84 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  return run_ric_mismatch_case (
      target,
      s,
      build_s84_ric_too_large,
      "Failed to build field section for RIC too large",
      "Connection reset sending HEADERS with RIC too large",
      "Connection lost after RIC too large",
      "Server handled RIC mismatch (too large) correctly");
}


H3Sec_Finding
h3sec_run_s85 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();
  H3Sec_Finding out;
  uint8_t buf[H3SEC_FRAME_BUF];

  size_t len = h3sec_build_insert_count_inc (buf, sizeof (buf), 0);
  if (h3sec_send_decoder (target, buf, len) < 0)
    return h3sec_make_disconnect_finding (
        target,
        s,
        ELAPSED_MS (start),
        "Connection reset sending Insert Count Increment(0)");

  if (h3sec_poll_or_disconnect (
          target,
          s,
          start,
          H3SEC_POLL_RESPONSE_ITERS,
          H3SEC_POLL_RESPONSE_MS,
          "Connection lost after Insert Count Increment(0)",
          &out)
      < 0)
    return out;

  return h3sec_make_finding (
      s,
      H3SEC_RESULT_PASS,
      ELAPSED_MS (start),
      "Server handled Insert Count Increment(0) correctly");
}


static int
setup_blocked_state (H3Sec_Target_T target,
                     const H3Sec_Scenario *s,
                     double start,
                     uint64_t *blocked_out,
                     H3Sec_Finding *out)
{
  uint64_t blocked_streams[1];
  if (h3sec_setup_qpack_capacity_and_drain (
          target,
          s,
          start,
          H3SEC_DEFAULT_TABLE_CAPACITY,
          H3SEC_DRAIN_POLL_RETRIES,
          H3SEC_POLL_DRAIN_MS,
          "Connection lost sending Set Capacity",
          "Connection lost after Set Capacity",
          out)
      < 0)
    return -1;

  if (h3sec_open_blocked_stream_batch (target,
                                       s,
                                       start,
                                       blocked_streams,
                                       COUNTOF (blocked_streams),
                                       H3_REQUEST_CANCELLED,
                                       "Connection lost opening blocked stream",
                                       out)
      < 0)
    return -1;
  *blocked_out = blocked_streams[0];

  if (h3sec_poll_or_disconnect (target,
                                s,
                                start,
                                1,
                                H3SEC_POLL_INSERT_MS,
                                "Connection lost after blocked HEADERS",
                                out)
      < 0)
    return -1;

  return 0;
}

static int
reset_blocked_stream_only (H3Sec_Target_T target,
                           const H3Sec_Scenario *s,
                           double start,
                           uint64_t blocked,
                           const char *context,
                           H3Sec_Finding *out)
{
  if (H3Sec_Target_reset_stream (target, blocked, H3_REQUEST_CANCELLED) < 0)
    {
      *out = h3sec_make_disconnect_finding (
          target, s, ELAPSED_MS (start), context);
      return -1;
    }
  return 0;
}

static int
send_resolve_insert (H3Sec_Target_T target,
                     const H3Sec_Scenario *s,
                     double start,
                     const char *context,
                     H3Sec_Finding *out)
{
  return h3sec_send_insert_literal_checked (target,
                                            s,
                                            start,
                                            "x-test",
                                            sizeof ("x-test") - 1,
                                            "value",
                                            sizeof ("value") - 1,
                                            "Failed to build encoder insert",
                                            context,
                                            out);
}

static int
open_blocked_streams (H3Sec_Target_T target,
                      const H3Sec_Scenario *s,
                      double start,
                      uint64_t *streams,
                      size_t count,
                      H3Sec_Finding *out)
{
  return h3sec_open_blocked_stream_batch (target,
                                          s,
                                          start,
                                          streams,
                                          count,
                                          H3_REQUEST_CANCELLED,
                                          "Connection lost opening blocked "
                                          "stream",
                                          out);
}

static int
setup_and_reset_blocked_stream (H3Sec_Target_T target,
                                const H3Sec_Scenario *s,
                                double start,
                                uint64_t *blocked_out,
                                const char *reset_context,
                                H3Sec_Finding *out)
{
  if (setup_blocked_state (target, s, start, blocked_out, out) < 0)
    return -1;

  return reset_blocked_stream_only (
      target, s, start, *blocked_out, reset_context, out);
}

typedef struct
{
  int drain_after_reset;
  const char *drain_context;
  int send_insert;
  const char *insert_context;
  int send_get;
} blocked_reset_actions;

static int
apply_blocked_reset_actions (H3Sec_Target_T target,
                             const H3Sec_Scenario *s,
                             double start,
                             const blocked_reset_actions *actions,
                             H3Sec_Finding *out)
{
  if (actions == NULL)
    return 0;

  if (actions->drain_after_reset)
    {
      const char *drain_context = actions->drain_context != NULL
                                      ? actions->drain_context
                                      : "Connection lost after RESET_STREAM";
      if (h3sec_poll_or_disconnect (
              target, s, start, 1, H3SEC_POLL_DRAIN_MS, drain_context, out)
          < 0)
        return -1;
    }

  if (actions->send_insert)
    {
      const char *insert_context
          = actions->insert_context != NULL
                ? actions->insert_context
                : "Connection lost sending encoder insert";
      if (send_resolve_insert (target, s, start, insert_context, out) < 0)
        return -1;
    }

  if (actions->send_get && send_plain_get_request (target, s, start, out) < 0)
    return -1;

  return 0;
}

static H3Sec_Finding
run_blocked_reset_case (H3Sec_Target_T target,
                        const H3Sec_Scenario *s,
                        const char *reset_context,
                        const blocked_reset_actions *actions,
                        int poll_iters,
                        int poll_timeout_ms,
                        const char *disconnect_context,
                        const char *pass_context)
{
  double start = H3Sec_now_ms ();
  H3Sec_Finding out;
  uint64_t blocked = UINT64_MAX;

  if (setup_and_reset_blocked_stream (
          target, s, start, &blocked, reset_context, &out)
      < 0)
    return out;
  (void)blocked;

  if (apply_blocked_reset_actions (target, s, start, actions, &out) < 0)
    return out;

  return h3sec_poll_finalize_request (target,
                                      s,
                                      start,
                                      poll_iters,
                                      poll_timeout_ms,
                                      disconnect_context,
                                      pass_context);
}

static int
prepare_s88_blocked_stream_batch (H3Sec_Target_T target,
                                  const H3Sec_Scenario *s,
                                  double start,
                                  uint64_t *streams,
                                  size_t stream_count,
                                  H3Sec_Finding *out)
{
  if (H3Sec_Target_peer_blocked_streams (target) < stream_count)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_SKIP,
                                 ELAPSED_MS (start),
                                 "Skipped: peer QPACK_BLOCKED_STREAMS < 5");
      return 1;
    }

  if (h3sec_setup_qpack_capacity_and_drain (target,
                                            s,
                                            start,
                                            H3SEC_DEFAULT_TABLE_CAPACITY,
                                            H3SEC_DRAIN_POLL_RETRIES,
                                            H3SEC_POLL_DRAIN_MS,
                                            H3SEC_MSG_SET_CAP_SEND,
                                            H3SEC_MSG_SET_CAP_DRAIN,
                                            out)
      < 0)
    return -1;

  if (open_blocked_streams (target, s, start, streams, stream_count, out) < 0)
    return -1;

  if (h3sec_poll_or_disconnect (target,
                                s,
                                start,
                                1,
                                H3SEC_POLL_INSERT_MS,
                                "Connection lost after 5 blocked streams",
                                out)
      < 0)
    return -1;

  return 0;
}

static int
send_plain_get_request (H3Sec_Target_T target,
                        const H3Sec_Scenario *s,
                        double start,
                        H3Sec_Finding *out)
{
  return build_and_send_static_get_headers (
      target,
      s,
      start,
      1,
      "Failed to open new bidi stream",
      "Connection lost sending GET request",
      NULL,
      out);
}

static int
s76_send_initial_headers (H3Sec_Target_T target,
                          const H3Sec_Scenario *s,
                          double start,
                          uint64_t *req_stream_out,
                          H3Sec_Finding *out)
{
  return build_and_send_static_get_headers (target,
                                            s,
                                            start,
                                            0,
                                            "Failed to open bidi stream",
                                            "Failed to send initial HEADERS",
                                            req_stream_out,
                                            out);
}

static int
s76_send_reserved_frame (H3Sec_Target_T target,
                         const H3Sec_Scenario *s,
                         double start,
                         uint64_t req_stream,
                         H3Sec_Finding *out)
{
  uint8_t reserved_frame[H3SEC_FRAME_BUF];
  size_t rf_len = h3sec_build_frame (reserved_frame,
                                     sizeof (reserved_frame),
                                     H3SEC_RESERVED_GREASE_FRAME_TYPE,
                                     h3sec_reserved_request_payload,
                                     sizeof (h3sec_reserved_request_payload));
  if (rf_len == 0)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_UNEXPECTED,
                                 ELAPSED_MS (start),
                                 "Failed to build reserved frame");
      return -1;
    }

  if (H3Sec_Target_send_stream (target, req_stream, reserved_frame, rf_len, 1)
      < 0)
    {
      *out = h3sec_make_disconnect_finding (
          target,
          s,
          ELAPSED_MS (start),
          "Connection reset sending reserved frame on request stream");
      return -1;
    }

  return 0;
}


H3Sec_Finding
h3sec_run_s86 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  return run_blocked_reset_case (
      target,
      s,
      "Connection lost sending RESET_STREAM",
      NULL,
      H3SEC_POLL_RESPONSE_ITERS,
      H3SEC_POLL_RESPONSE_MS,
      "Connection lost after RESET_STREAM on blocked stream",
      "Server handled RESET_STREAM on blocked stream");
}


H3Sec_Finding
h3sec_run_s87 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  static const blocked_reset_actions actions = {
    .drain_after_reset = 1,
    .drain_context = "Connection lost after RESET_STREAM",
    .send_insert = 1,
    .insert_context = "Connection lost sending encoder insert after reset",
    .send_get = 0,
  };

  return run_blocked_reset_case (
      target,
      s,
      "Connection lost sending RESET_STREAM",
      &actions,
      H3SEC_POLL_RESPONSE_ITERS,
      H3SEC_POLL_RESPONSE_MS,
      "Connection lost after encoder insert resolved freed stream",
      "Server handled resolve after RESET_STREAM correctly");
}


H3Sec_Finding
h3sec_run_s88 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();
  H3Sec_Finding out;
  uint64_t streams[5];

  int prep = prepare_s88_blocked_stream_batch (
      target, s, start, streams, COUNTOF (streams), &out);
  if (prep != 0)
    return out;

  if (reset_blocked_stream_only (target,
                                 s,
                                 start,
                                 streams[2],
                                 "Connection lost resetting stream #3",
                                 &out)
      < 0)
    return out;

  if (h3sec_poll_or_disconnect (
          target,
          s,
          start,
          1,
          H3SEC_POLL_DRAIN_MS,
          "Connection lost after RESET_STREAM on stream #3",
          &out)
      < 0)
    return out;

  if (send_resolve_insert (
          target, s, start, "Connection lost sending encoder insert", &out)
      < 0)
    return out;

  return h3sec_poll_finalize_request (
      target,
      s,
      start,
      H3SEC_POLL_RESPONSE_ITERS,
      H3SEC_POLL_RESPONSE_MS,
      "Connection lost after insert with partial blocked list",
      "Server handled selective reset in blocked list correctly");
}


H3Sec_Finding
h3sec_run_s89 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  static const blocked_reset_actions actions = {
    .drain_after_reset = 1,
    .drain_context = "Connection lost after RESET_STREAM",
    .send_insert = 0,
    .insert_context = NULL,
    .send_get = 1,
  };

  return run_blocked_reset_case (
      target,
      s,
      "Connection lost sending RESET_STREAM",
      &actions,
      H3SEC_SHORT_POLL_ITERS,
      H3SEC_POLL_RESPONSE_MS,
      "Connection lost after GET (possible state leak from blocked stream)",
      "Server handled new request after blocked stream reset");
}


H3Sec_Finding
h3sec_run_s90 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  static const blocked_reset_actions actions = {
    .drain_after_reset = 0,
    .drain_context = NULL,
    .send_insert = 1,
    .insert_context = "Connection lost sending encoder insert",
    .send_get = 0,
  };

  return run_blocked_reset_case (
      target,
      s,
      "Connection lost sending RESET_STREAM",
      &actions,
      H3SEC_POLL_RESPONSE_ITERS,
      H3SEC_POLL_RESPONSE_MS,
      "Connection lost during RESET_STREAM vs resolve race",
      "Server handled RESET_STREAM + resolve race correctly");
}
