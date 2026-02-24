/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef H3SEC_INTERNAL_INCLUDED
#define H3SEC_INTERNAL_INCLUDED

#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "h3sec.h"

#define COUNTOF(a) (sizeof (a) / sizeof ((a)[0]))

#define H3SEC_POLL_DRAIN_MS 50
#define H3SEC_POLL_INSERT_MS 100
#define H3SEC_POLL_RESPONSE_MS 200
#define H3SEC_POLL_SETTINGS_MS 500
#define H3SEC_POLL_RESPONSE_ITERS 5
#define H3SEC_SHORT_POLL_ITERS 10

#define H3SEC_DEFAULT_TABLE_CAPACITY 4096
#define H3SEC_DEFAULT_MAX_ENTRIES (H3SEC_DEFAULT_TABLE_CAPACITY / 32)
#define H3SEC_DEFAULT_TIMEOUT_MS 5000
#define H3SEC_DEFAULT_RETRIES 3


#define H3SEC_CONTROL_STREAM_ID 2
#define H3SEC_ENCODER_STREAM_ID 6
#define H3SEC_DECODER_STREAM_ID 10

#define H3SEC_MAX_HOST_LEN 256
#define H3SEC_MAX_REPORT_PATH_LEN 1024

#define H3SEC_CRASH_DETECT_SLEEP_US (1000 * 1000)
#define H3SEC_MEMORY_GROWTH_MAX_SAMPLES 100
#define H3SEC_MEMORY_GROWTH_RATIO_THRESHOLD 0.7
#define H3SEC_DATA_FRAME_BUF_SIZE 4096
#define H3SEC_MAX_RETRIES 10
#define H3SEC_MAX_SCENARIO_ID 90


#define QUIC_VARINT_MAX_SIZE 8

#define H3SEC_FRAME_HEADER_MAX 16
#define H3SEC_FRAME_BUF 64
#define H3SEC_HEALTH_HEADERS_BUF 512
#define H3SEC_FRAME_HEADERS_BUF 256
#define H3SEC_FRAME_HEADER_BUF 8
#define H3SEC_QPACK_INSTR_BUF 256
#define H3SEC_FIELD_SECTION_BUF 64
#define H3SEC_LITERAL_SECTION_BUF 2048

#define H3SEC_SETTINGS_POLL_RETRIES 10
#define H3SEC_HEALTH_CHECK_POLL_ITERS 20
#define H3SEC_DRAIN_POLL_RETRIES 3

#define ELAPSED_MS(start) (H3Sec_now_ms () - (start))


#define QPACK_INDEXED_DYNAMIC 0x80
#define QPACK_INDEXED_STATIC 0xC0
#define QPACK_INSERT_LITERAL 0x40
#define QPACK_SET_CAPACITY 0x20
#define QPACK_LITERAL_NAMEREF_STATIC 0x50


#define QPACK_STATIC_METHOD_GET 17
#define QPACK_STATIC_SCHEME_HTTPS 23
#define QPACK_STATIC_PATH_SLASH 1
#define QPACK_STATIC_AUTHORITY 0

#define H3SEC_MAX_ALPN_LEN 32

#define H3SEC_MSG_SET_CAP_SEND "Connection lost sending Set Capacity"
#define H3SEC_MSG_SET_CAP_DRAIN "Connection lost after Set Capacity"

#define H3SEC_SMUGGLE_BACKEND_HOST "127.0.0.1:8888"
#define H3SEC_DEFAULT_PORT 443
#define H3SEC_MAX_FIELD_SECTION_ALLOC (256 * 1024)
#define QUIC_STREAM_CLIENT_BIDI_MASK 0x3


#define QPACK_DYNAMIC_INDEX_MAX 63

#define H3SEC_STATUS_DETAIL_BUF 256


#define H(name, value)                                     \
  {                                                        \
    (name), sizeof (name) - 1, (value), sizeof (value) - 1 \
  }


#define CHECK_ALIVE(target, s, start, msg)       \
  do                                             \
    {                                            \
      if (!h3sec_is_alive (target))              \
        return h3sec_make_disconnect_finding (   \
            target, s, ELAPSED_MS (start), msg); \
    }                                            \
  while (0)


#define SETUP_QPACK_OR_FAIL(target, s, start, cap)                       \
  do                                                                     \
    {                                                                    \
      H3Sec_Finding _h3sec_setup_out;                                    \
      if (h3sec_setup_qpack_capacity_and_drain ((target),                \
                                                (s),                     \
                                                (start),                 \
                                                (cap),                   \
                                                1,                       \
                                                H3SEC_POLL_DRAIN_MS,     \
                                                H3SEC_MSG_SET_CAP_SEND,  \
                                                H3SEC_MSG_SET_CAP_DRAIN, \
                                                &_h3sec_setup_out)       \
          < 0)                                                           \
        return _h3sec_setup_out;                                         \
    }                                                                    \
  while (0)


static inline size_t
encode_prefix_int (
    uint8_t *buf, size_t cap, uint64_t value, int prefix_bits, uint8_t mask)
{
  if (cap == 0)
    return 0;

  uint64_t max_prefix = (1ULL << prefix_bits) - 1;

  if (value < max_prefix)
    {
      buf[0] = mask | (uint8_t)value;
      return 1;
    }

  buf[0] = mask | (uint8_t)max_prefix;
  size_t pos = 1;
  value -= max_prefix;

  while (value >= 128 && pos < cap)
    {
      buf[pos++] = 0x80 | (uint8_t)(value & 0x7F);
      value >>= 7;
    }

  if (pos < cap && value < 128)
    {
      buf[pos++] = (uint8_t)value;
      assert (pos <= cap);
      return pos;
    }

  return 0;
}

static inline size_t
encode_string_literal (uint8_t *buf, size_t cap, const char *str, size_t len)
{
  if (len > 0 && str == NULL)
    return 0;

  size_t pos = encode_prefix_int (buf, cap, len, 7, 0x00);
  if (pos == 0 || pos + len > cap)
    return 0;

  memcpy (buf + pos, str, len);
  return pos + len;
}

typedef H3Sec_Finding (*H3Sec_ScenarioRunner) (H3Sec_Target_T target,
                                               const H3Sec_Scenario *s);

H3Sec_Finding h3sec_make_finding (const H3Sec_Scenario *s,
                                  H3Sec_Result result,
                                  double elapsed,
                                  const char *detail);

H3Sec_Finding h3sec_make_disconnect_finding (H3Sec_Target_T target,
                                             const H3Sec_Scenario *s,
                                             double elapsed,
                                             const char *context);

int h3sec_send_encoder (H3Sec_Target_T target, const uint8_t *data, size_t len);
int h3sec_send_decoder (H3Sec_Target_T target, const uint8_t *data, size_t len);
int h3sec_send_control (H3Sec_Target_T target, const uint8_t *data, size_t len);

int h3sec_send_headers_frame (H3Sec_Target_T target,
                              uint64_t stream_id,
                              const uint8_t *field_section,
                              size_t field_len,
                              int fin);

int h3sec_send_data_frame_checked (H3Sec_Target_T target,
                                   const H3Sec_Scenario *s,
                                   double start,
                                   uint64_t req_stream,
                                   const uint8_t *payload,
                                   size_t payload_len,
                                   int fin,
                                   const char *context,
                                   H3Sec_Finding *out);

int h3sec_open_and_send_headers (H3Sec_Target_T target,
                                 const H3Sec_Scenario *s,
                                 double start,
                                 const uint8_t *field_section,
                                 size_t field_len,
                                 int fin,
                                 const char *open_msg,
                                 const char *send_msg,
                                 uint64_t *stream_out,
                                 H3Sec_Finding *out);

int h3sec_is_alive (H3Sec_Target_T target);


int h3sec_poll_alive (H3Sec_Target_T target, int iters, int timeout_ms);


int h3sec_setup_encoder_capacity (H3Sec_Target_T target, uint64_t capacity);

int h3sec_setup_qpack_capacity_and_drain (H3Sec_Target_T target,
                                          const H3Sec_Scenario *s,
                                          double start,
                                          uint64_t capacity,
                                          int poll_iters,
                                          int poll_timeout_ms,
                                          const char *send_context,
                                          const char *drain_context,
                                          H3Sec_Finding *out);


uint64_t h3sec_open_blocked_stream (H3Sec_Target_T target);

int h3sec_open_blocked_stream_batch (H3Sec_Target_T target,
                                     const H3Sec_Scenario *s,
                                     double start,
                                     uint64_t *streams,
                                     size_t count,
                                     uint64_t reset_error,
                                     const char *open_context,
                                     H3Sec_Finding *out);

int h3sec_send_insert_literal_checked (H3Sec_Target_T target,
                                       const H3Sec_Scenario *s,
                                       double start,
                                       const char *name,
                                       size_t name_len,
                                       const char *value,
                                       size_t value_len,
                                       const char *build_context,
                                       const char *send_context,
                                       H3Sec_Finding *out);

int h3sec_open_stream_or_fail (H3Sec_Target_T target,
                               const H3Sec_Scenario *s,
                               double start,
                               uint64_t *stream_out,
                               const char *fail_msg,
                               H3Sec_Finding *out);

int h3sec_poll_or_disconnect (H3Sec_Target_T target,
                              const H3Sec_Scenario *s,
                              double start,
                              int iters,
                              int timeout_ms,
                              const char *context,
                              H3Sec_Finding *out);

H3Sec_Finding h3sec_send_smuggling_request (H3Sec_Target_T target,
                                            const H3Sec_Scenario *s,
                                            const h3sec_header_pair *headers,
                                            size_t header_count,
                                            const char *context);

H3Sec_Finding
h3sec_send_smuggling_request_with_body (H3Sec_Target_T target,
                                        const H3Sec_Scenario *s,
                                        const h3sec_header_pair *headers,
                                        size_t header_count,
                                        const uint8_t *body,
                                        size_t body_len,
                                        const char *context);

H3Sec_Finding
h3sec_send_request_with_trailers (H3Sec_Target_T target,
                                  const H3Sec_Scenario *s,
                                  const h3sec_header_pair *headers,
                                  size_t header_count,
                                  const uint8_t *body,
                                  size_t body_len,
                                  const h3sec_header_pair *trailers,
                                  size_t trailer_count,
                                  const char *context);

H3Sec_Finding h3sec_poll_finalize_request (H3Sec_Target_T target,
                                           const H3Sec_Scenario *s,
                                           double start,
                                           int poll_iters,
                                           int poll_timeout_ms,
                                           const char *disconnect_context,
                                           const char *pass_context);

#endif
