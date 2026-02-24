/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "h3sec.h"
#include "h3sec_internal.h"

#define S38_HEADER_VALUE_SIZE 65536
#define S38_FIELD_SECTION_BUF 131072
#define S59_HEADER_NAME_SIZE 8192
#define S59_FIELD_SECTION_BUF 16384
#define S60_EXTRA_HEADERS 100
#define S60_FIELD_SECTION_BUF 8192
#define S60_NAME_BUF_SIZE 16

#define H3SEC_SMUGGLE_MAX_HEADERS 8
#define H3SEC_SMUGGLE_MAX_EXTRA_HEADERS 2

static const h3sec_header_pair smuggle_get_base_pseudo_headers[] = {
  H (":method", "GET"),
  H (":scheme", "https"),
  H (":path", "/"),
  H (":authority", "localhost"),
};

static const h3sec_header_pair smuggle_post_base_pseudo_headers[] = {
  H (":method", "POST"),
  H (":scheme", "https"),
  H (":path", "/"),
  H (":authority", "localhost"),
};

static int
smuggle_copy_base_headers (h3sec_header_pair *out,
                           size_t out_cap,
                           const h3sec_header_pair *base,
                           size_t base_count)
{
  if (out_cap < base_count)
    return -1;

  memcpy (out, base, base_count * sizeof (*out));
  return (int)base_count;
}

static int
smuggle_prepare_headers_with_extras (h3sec_header_pair *out,
                                     size_t out_cap,
                                     const h3sec_header_pair *base,
                                     size_t base_count,
                                     const h3sec_header_pair *extras,
                                     size_t extra_count,
                                     size_t *header_count_out)
{
  int copied = smuggle_copy_base_headers (out, out_cap, base, base_count);
  if (copied < 0)
    return -1;

  if ((size_t)copied + extra_count > out_cap)
    return -1;

  if (extras && extra_count > 0)
    memcpy (out + copied, extras, extra_count * sizeof (*out));

  if (header_count_out)
    *header_count_out = (size_t)copied + extra_count;

  return copied;
}

static int
smuggle_prepare_get_headers (h3sec_header_pair *out,
                             size_t out_cap,
                             const h3sec_header_pair *extras,
                             size_t extra_count,
                             size_t *header_count_out)
{
  return smuggle_prepare_headers_with_extras (
      out,
      out_cap,
      smuggle_get_base_pseudo_headers,
      COUNTOF (smuggle_get_base_pseudo_headers),
      extras,
      extra_count,
      header_count_out);
}

static int
smuggle_prepare_post_headers (h3sec_header_pair *out,
                              size_t out_cap,
                              const h3sec_header_pair *extras,
                              size_t extra_count,
                              size_t *header_count_out)
{
  return smuggle_prepare_headers_with_extras (
      out,
      out_cap,
      smuggle_post_base_pseudo_headers,
      COUNTOF (smuggle_post_base_pseudo_headers),
      extras,
      extra_count,
      header_count_out);
}

static H3Sec_Finding
run_smuggle_one_header_with_base (H3Sec_Target_T target,
                                  const H3Sec_Scenario *s,
                                  const h3sec_header_pair *base_headers,
                                  size_t base_count,
                                  const h3sec_header_pair *header,
                                  const uint8_t *body,
                                  size_t body_len,
                                  const char *context,
                                  const char *copy_error)
{
  h3sec_header_pair headers[H3SEC_SMUGGLE_MAX_HEADERS];
  int copied = smuggle_copy_base_headers (
      headers, COUNTOF (headers), base_headers, base_count);
  if (copied < 0 || (size_t)copied >= COUNTOF (headers))
    return h3sec_make_finding (s, H3SEC_RESULT_UNEXPECTED, 0, copy_error);

  headers[copied] = *header;
  if (body == NULL)
    return h3sec_send_smuggling_request (
        target, s, headers, (size_t)copied + 1, context);

  return h3sec_send_smuggling_request_with_body (
      target, s, headers, (size_t)copied + 1, body, body_len, context);
}

typedef H3Sec_Finding (*smuggle_spec_run_fn) (H3Sec_Target_T target,
                                              const H3Sec_Scenario *s,
                                              const void *spec);

static H3Sec_Finding
dispatch_smuggling_specs (H3Sec_Target_T target,
                          const H3Sec_Scenario *s,
                          const void *primary_specs,
                          size_t primary_count,
                          size_t primary_size,
                          const char *const *primary_ids,
                          smuggle_spec_run_fn primary_run,
                          const void *secondary_specs,
                          size_t secondary_count,
                          size_t secondary_size,
                          const char *const *secondary_ids,
                          smuggle_spec_run_fn secondary_run,
                          const char *missing_msg)
{
  const uint8_t *cursor = primary_specs;
  for (size_t i = 0; i < primary_count; i++, cursor += primary_size)
    {
      if (strcmp (primary_ids[i], s->id) == 0)
        return primary_run (target, s, cursor);
    }

  cursor = secondary_specs;
  for (size_t i = 0; i < secondary_count; i++, cursor += secondary_size)
    {
      if (strcmp (secondary_ids[i], s->id) == 0)
        return secondary_run (target, s, cursor);
    }

  return h3sec_make_finding (s, H3SEC_RESULT_UNEXPECTED, 0, missing_msg);
}

typedef struct
{
  h3sec_header_pair headers[H3SEC_SMUGGLE_MAX_HEADERS];
  size_t header_count;
  const char *context;
} smuggle_get_spec;

static const smuggle_get_spec get_specs[] = {
  { { H (":method", "GET"),
      H (":method", "POST"),
      H (":scheme", "https"),
      H (":path", "/"),
      H (":authority", "localhost") },
    5,
    "Duplicate :method pseudo-header" },

  { { H (":scheme", "https"), H (":authority", "localhost") },
    2,
    "Missing :method and :path pseudo-headers" },

  { { H (":method", "GET"),
      H (":scheme", "https"),
      H (":path", "/"),
      H ("x-foo", "bar"),
      H (":authority", "localhost") },
    5,
    "Pseudo-header after regular header" },

  { { H (":method", "GET"),
      H (":scheme", "https"),
      H (":path",
         "/legit HTTP/1.1\r\nHost: evil.com\r\nX-Injected: yes\r\n\r\nGET "
         "/admin"),
      H (":authority", "localhost") },
    4,
    "CRLF injection in :path pseudo-header" },

  { { H (":method", "GET /admin HTTP/1.1\r\nHost: evil.com\r\n\r\nPOST"),
      H (":scheme", "https"),
      H (":path", "/"),
      H (":authority", "localhost") },
    4,
    ":method line injection" },

  { { H (":method", "GET"),
      H (":scheme", "https"),
      H (":path", "/"),
      H (":authority", "trusted.internal"),
      H ("host", "evil.attacker.com") },
    5,
    ":authority/Host mismatch" },

  { { H (":method", "GET"),
      H (":scheme", "https"),
      H (":path", "http://169.254.169.254/latest/meta-data/"),
      H (":authority", "localhost") },
    4,
    "Absolute-form :path (SSRF attempt)" },

  { { H (":method", "GET"),
      H (":scheme", "https"),
      H (":path", "/"),
      H (":authority", "localhost"),
      H (":x-custom", "test") },
    5,
    "Unknown pseudo-header :x-custom" },

  { { H (":method", "GET"),
      H (":scheme", "https"),
      H (":path", ""),
      H (":authority", "localhost") },
    4,
    "Empty :path pseudo-header" },

  { { H (":method", "GET"), H (":path", "/"), H (":authority", "localhost") },
    3,
    "Missing :scheme pseudo-header" },

  { { H (":method", "GET"),
      H (":scheme", "ftp"),
      H (":path", "/"),
      H (":authority", "localhost") },
    4,
    "Invalid :scheme ftp" },

  { { H (":method", "CONNECT"),
      H (":authority", "localhost:443"),
      H (":path", "/") },
    3,
    "CONNECT with :path present" },

  { { H (":method", "CONNECT"),
      H (":authority", "localhost:443"),
      H (":scheme", "https") },
    3,
    "CONNECT with :scheme present" },

  { { H (":method", "GET"),
      H (":scheme", "https"),
      H (":path", "/"),
      H (":path", "/admin"),
      H (":authority", "localhost") },
    5,
    "Duplicate :path pseudo-header" },

  { { H (":method", "GET"),
      H (":scheme", "https"),
      H (":scheme", "http"),
      H (":path", "/"),
      H (":authority", "localhost") },
    5,
    "Duplicate :scheme pseudo-header" },

  { { H (":method", "GET"),
      H (":scheme", "https"),
      H (":path", "/"),
      H (":authority", "localhost"),
      H ("", "value") },
    5,
    "Empty header name" },

  { { H (":method", "GET"),
      H (":scheme", "https"),
      H (":path", "/"),
      H (":authority", "localhost"),
      H ("host", "trusted.internal"),
      H ("host", "evil.attacker.com") },
    6,
    "Duplicate Host header with different values" },
};

static const char *const get_spec_ids[] = {
  "S19", "S20", "S21", "S28", "S29", "S31", "S34", "S46", "S47",
  "S48", "S49", "S50", "S51", "S52", "S53", "S61", "S62",
};
_Static_assert (COUNTOF (get_specs) == COUNTOF (get_spec_ids),
                "get_specs and get_spec_ids must have the same count");

typedef struct
{
  h3sec_header_pair header;
  const char *context;
} smuggle_get_one_header_spec;

static const smuggle_get_one_header_spec get_one_header_specs[] = {
  { H ("connection", "keep-alive"), "Forbidden Connection header in HTTP/3" },
  { H ("transfer-encoding", "chunked"),
    "Forbidden Transfer-Encoding header in HTTP/3" },
  { H ("x-inject", "before\x00after"), "Null byte in header value" },
  { H ("x-inject", "line1\r\nX-Evil: injected"),
    "CRLF injection in header value" },
  { H ("X-Test", "value"), "Uppercase header name" },
  { H (":x-smuggled", "injected-pseudo"),
    "Colon-prefixed header name (pseudo forgery)" },
  { H ("x bad header", "value"), "Space in header name" },
  { H ("transfer-encoding", "gzip"),
    "Transfer-Encoding: gzip (non-chunked TE)" },
  { H ("keep-alive", "timeout=5, max=100"),
    "Forbidden Keep-Alive header in HTTP/3" },
  { H ("upgrade", "websocket"), "Forbidden Upgrade header in HTTP/3" },
  { H ("proxy-connection", "keep-alive"),
    "Forbidden Proxy-Connection header in HTTP/3" },
  { H (":status", "200"), ":status pseudo-header in request" },
  { H (":protocol", "websocket"), ":protocol without CONNECT method" },
  { H ("x-tab\there", "value"), "Tab character in header name" },
  { H ("x-del",
       "before\x7F"
       "after"),
    "DEL character in header value" },
  { H ("x-ctrl",
       "before\x01"
       "after"),
    "SOH control character in header value" },
  { H ("x-spaces", "   "), "Whitespace-only header value" },
  { H ("transfer-encoding", "deflate"), "Transfer-Encoding: deflate" },
  { H ("transfer-encoding", "  chunked "), "Transfer-Encoding with spaces" },
  { H ("transfer-encoding", "x-custom"), "Transfer-Encoding: x-custom" },
};

static const char *const get_one_header_spec_ids[] = {
  "S22", "S23", "S24", "S25", "S26", "S37", "S39", "S41", "S42", "S43",
  "S44", "S54", "S55", "S56", "S57", "S58", "S63", "S70", "S71", "S72",
};
_Static_assert (COUNTOF (get_one_header_specs)
                    == COUNTOF (get_one_header_spec_ids),
                "get_one_header_specs and get_one_header_spec_ids must have "
                "the same count");

static H3Sec_Finding
run_smuggle_get_spec_case (H3Sec_Target_T target,
                           const H3Sec_Scenario *s,
                           const void *spec)
{
  const smuggle_get_spec *typed = spec;
  return h3sec_send_smuggling_request (
      target, s, typed->headers, typed->header_count, typed->context);
}

static H3Sec_Finding
run_smuggle_get_one_header_case (H3Sec_Target_T target,
                                 const H3Sec_Scenario *s,
                                 const void *spec)
{
  const smuggle_get_one_header_spec *typed = spec;
  return run_smuggle_one_header_with_base (
      target,
      s,
      smuggle_get_base_pseudo_headers,
      COUNTOF (smuggle_get_base_pseudo_headers),
      &typed->header,
      NULL,
      0,
      typed->context,
      "Failed to copy GET base pseudo-headers");
}

H3Sec_Finding
h3sec_run_smuggle_get (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  return dispatch_smuggling_specs (target,
                                   s,
                                   get_specs,
                                   COUNTOF (get_specs),
                                   sizeof (get_specs[0]),
                                   get_spec_ids,
                                   run_smuggle_get_spec_case,
                                   get_one_header_specs,
                                   COUNTOF (get_one_header_specs),
                                   sizeof (get_one_header_specs[0]),
                                   get_one_header_spec_ids,
                                   run_smuggle_get_one_header_case,
                                   "No GET spec for scenario");
}

typedef struct
{
  h3sec_header_pair headers[H3SEC_SMUGGLE_MAX_HEADERS];
  size_t header_count;
  const char *body;
  size_t body_len;
  const char *context;
} smuggle_post_spec;

static const smuggle_post_spec post_specs[] = {
  { { H (":method", "POST"),
      H (":scheme", "https"),
      H (":path", "/"),
      H (":authority", "localhost") },
    4,
    "BODY_DATA_HERE",
    sizeof ("BODY_DATA_HERE") - 1,
    "POST without CL or TE headers" },

  { { H (":method", "POST"),
      H (":scheme", "https"),
      H (":path", "/"),
      H (":authority", "localhost"),
      H ("content-length", "5"),
      H ("content-length", "5") },
    6,
    "XXXXX",
    sizeof ("XXXXX") - 1,
    "Multiple Content-Length with same value" },
};

static const char *const post_spec_ids[] = {
  "S36",
  "S69",
};
_Static_assert (COUNTOF (post_specs) == COUNTOF (post_spec_ids),
                "post_specs and post_spec_ids must have the same count");

typedef struct
{
  h3sec_header_pair header;
  const char *body;
  size_t body_len;
  const char *context;
} smuggle_post_one_header_spec;

static const smuggle_post_one_header_spec post_one_header_specs[] = {
  { H ("transfer-encoding", "chunked"),
    "5\r\nhello\r\n0\r\n\r\n"
    "GET /smuggled-via-chunked HTTP/1.1\r\n"
    "Host: " H3SEC_SMUGGLE_BACKEND_HOST "\r\n"
    "\r\n",
    sizeof ("5\r\nhello\r\n0\r\n\r\n"
            "GET /smuggled-via-chunked HTTP/1.1\r\n"
            "Host: " H3SEC_SMUGGLE_BACKEND_HOST "\r\n"
            "\r\n")
        - 1,
    "TE chunked with actual chunked body" },
  { H ("content-length", "5"),
    "XXXXX"
    "GET /smuggled-underflow HTTP/1.1\r\n"
    "Host: " H3SEC_SMUGGLE_BACKEND_HOST "\r\n"
    "Content-Length: 0\r\n"
    "\r\n",
    sizeof ("XXXXX"
            "GET /smuggled-underflow HTTP/1.1\r\n"
            "Host: " H3SEC_SMUGGLE_BACKEND_HOST "\r\n"
            "Content-Length: 0\r\n"
            "\r\n")
        - 1,
    "CL body underflow" },
  { H ("content-length", "0"),
    "GET /cl0-smuggled HTTP/1.1\r\n"
    "Host: " H3SEC_SMUGGLE_BACKEND_HOST "\r\n"
    "Content-Length: 0\r\n"
    "\r\n",
    sizeof ("GET /cl0-smuggled HTTP/1.1\r\n"
            "Host: " H3SEC_SMUGGLE_BACKEND_HOST "\r\n"
            "Content-Length: 0\r\n"
            "\r\n")
        - 1,
    "CL:0 with body data (CL.0 smuggling)" },
  { H ("transfer-encoding", "chunked, identity"),
    "5\r\nhello\r\n0\r\n\r\n"
    "GET /smuggled-multi-te HTTP/1.1\r\n"
    "Host: " H3SEC_SMUGGLE_BACKEND_HOST "\r\n"
    "\r\n",
    sizeof ("5\r\nhello\r\n0\r\n\r\n"
            "GET /smuggled-multi-te HTTP/1.1\r\n"
            "Host: " H3SEC_SMUGGLE_BACKEND_HOST "\r\n"
            "\r\n")
        - 1,
    "TE: chunked, identity (multi-value)" },
  { H ("content-length", "007"),
    "XXXXXXX",
    sizeof ("XXXXXXX") - 1,
    "Content-Length with leading zeros" },
  { H ("content-length", "+5"),
    "XXXXX",
    sizeof ("XXXXX") - 1,
    "Content-Length with plus sign" },
  { H ("content-length", "-1"),
    "X",
    sizeof ("X") - 1,
    "Negative Content-Length" },
  { H ("content-length", "0xA"),
    "XXXXXXXXXX",
    sizeof ("XXXXXXXXXX") - 1,
    "Hexadecimal Content-Length" },
  { H ("content-length", "99999999999999999999"),
    "X",
    sizeof ("X") - 1,
    "Content-Length integer overflow" },
};

static const char *const post_one_header_spec_ids[] = {
  "S32", "S33", "S35", "S45", "S64", "S65", "S66", "S67", "S68",
};
_Static_assert (
    COUNTOF (post_one_header_specs) == COUNTOF (post_one_header_spec_ids),
    "post_one_header_specs and post_one_header_spec_ids must have the same "
    "count");

static H3Sec_Finding
run_smuggle_post_spec_case (H3Sec_Target_T target,
                            const H3Sec_Scenario *s,
                            const void *spec)
{
  const smuggle_post_spec *typed = spec;
  return h3sec_send_smuggling_request_with_body (target,
                                                 s,
                                                 typed->headers,
                                                 typed->header_count,
                                                 (const uint8_t *)typed->body,
                                                 typed->body_len,
                                                 typed->context);
}

static H3Sec_Finding
run_smuggle_post_one_header_case (H3Sec_Target_T target,
                                  const H3Sec_Scenario *s,
                                  const void *spec)
{
  const smuggle_post_one_header_spec *typed = spec;
  return run_smuggle_one_header_with_base (
      target,
      s,
      smuggle_post_base_pseudo_headers,
      COUNTOF (smuggle_post_base_pseudo_headers),
      &typed->header,
      (const uint8_t *)typed->body,
      typed->body_len,
      typed->context,
      "Failed to copy POST base pseudo-headers");
}

H3Sec_Finding
h3sec_run_smuggle_post (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  return dispatch_smuggling_specs (target,
                                   s,
                                   post_specs,
                                   COUNTOF (post_specs),
                                   sizeof (post_specs[0]),
                                   post_spec_ids,
                                   run_smuggle_post_spec_case,
                                   post_one_header_specs,
                                   COUNTOF (post_one_header_specs),
                                   sizeof (post_one_header_specs[0]),
                                   post_one_header_spec_ids,
                                   run_smuggle_post_one_header_case,
                                   "No POST spec for scenario");
}

static H3Sec_Finding
run_runtime_cl_smuggling_case (H3Sec_Target_T target,
                               const H3Sec_Scenario *s,
                               h3sec_header_pair *headers,
                               size_t header_count,
                               size_t runtime_cl_index,
                               const char *body,
                               const char *context)
{
  if (runtime_cl_index >= header_count)
    return h3sec_make_finding (
        s, H3SEC_RESULT_UNEXPECTED, 0, "Invalid runtime CL header index");

  size_t body_len = strlen (body);
  char runtime_cl[32];
  snprintf (runtime_cl, sizeof (runtime_cl), "%zu", body_len);

  headers[runtime_cl_index].value = runtime_cl;
  headers[runtime_cl_index].value_len = strlen (runtime_cl);

  return h3sec_send_smuggling_request_with_body (target,
                                                 s,
                                                 headers,
                                                 header_count,
                                                 (const uint8_t *)body,
                                                 body_len,
                                                 context);
}

static H3Sec_Finding
run_runtime_cl_smuggling_with_post_extras (
    H3Sec_Target_T target,
    const H3Sec_Scenario *s,
    const h3sec_header_pair *extra_headers,
    size_t extra_count,
    size_t runtime_cl_offset,
    const char *body,
    const char *context)
{
  if (extra_count > H3SEC_SMUGGLE_MAX_EXTRA_HEADERS)
    return h3sec_make_finding (
        s, H3SEC_RESULT_UNEXPECTED, 0, "Invalid runtime CL extra header count");

  h3sec_header_pair headers[COUNTOF (smuggle_post_base_pseudo_headers)
                            + H3SEC_SMUGGLE_MAX_EXTRA_HEADERS];
  size_t header_count = 0;
  int base_count = smuggle_prepare_post_headers (
      headers, COUNTOF (headers), extra_headers, extra_count, &header_count);
  if (base_count < 0)
    return h3sec_make_finding (s,
                               H3SEC_RESULT_UNEXPECTED,
                               0,
                               "Failed to copy POST base pseudo-headers");

  return run_runtime_cl_smuggling_case (target,
                                        s,
                                        headers,
                                        header_count,
                                        (size_t)base_count + runtime_cl_offset,
                                        body,
                                        context);
}


H3Sec_Finding
h3sec_run_s27 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  const char *body = "1\r\n"
                     "X\r\n"
                     "0\r\n"
                     "\r\n"
                     "GET /smuggled HTTP/1.1\r\n"
                     "Host: " H3SEC_SMUGGLE_BACKEND_HOST "\r\n"
                     "Content-Length: 0\r\n"
                     "\r\n";
  static const h3sec_header_pair extra_headers[] = {
    H ("content-length", "0"),
    H ("transfer-encoding", "chunked"),
  };
  return run_runtime_cl_smuggling_with_post_extras (
      target,
      s,
      extra_headers,
      COUNTOF (extra_headers),
      0,
      body,
      "CL/TE desync via H3 proxy");
}


H3Sec_Finding
h3sec_run_s30 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  const char *body = "XXXXXXXXXX"
                     "GET /smuggled HTTP/1.1\r\n"
                     "Host: " H3SEC_SMUGGLE_BACKEND_HOST "\r\n"
                     "\r\n";
  static const h3sec_header_pair extra_headers[] = {
    H ("content-length", "10"),
    H ("content-length", "0"),
  };
  return run_runtime_cl_smuggling_with_post_extras (target,
                                                    s,
                                                    extra_headers,
                                                    COUNTOF (extra_headers),
                                                    1,
                                                    body,
                                                    "Double Content-Length");
}

static H3Sec_Finding send_literal_header_case (H3Sec_Target_T target,
                                               const H3Sec_Scenario *s,
                                               const h3sec_header_pair *headers,
                                               size_t header_count,
                                               size_t field_section_cap,
                                               const char *send_context,
                                               const char *poll_context,
                                               const char *pass_message);

H3Sec_Finding
h3sec_run_s38 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  static char big_value[S38_HEADER_VALUE_SIZE];
  memset (big_value, 'A', sizeof (big_value));

  const h3sec_header_pair extra
      = { "x-large", sizeof ("x-large") - 1, big_value, sizeof (big_value) };

  h3sec_header_pair headers[COUNTOF (smuggle_get_base_pseudo_headers) + 1];
  size_t header_count = 0;
  int base_count = smuggle_prepare_get_headers (
      headers, COUNTOF (headers), &extra, 1, &header_count);
  if (base_count < 0)
    return h3sec_make_finding (s,
                               H3SEC_RESULT_UNEXPECTED,
                               0,
                               "Failed to copy GET base pseudo-headers");

  return send_literal_header_case (
      target,
      s,
      headers,
      header_count,
      S38_FIELD_SECTION_BUF,
      "Connection lost sending oversized header value (64KB)",
      "Connection lost sending oversized header value (64KB)",
      "Server handled oversized header value gracefully");
}

static int
s40_send_initial_headers (H3Sec_Target_T target,
                          const H3Sec_Scenario *s,
                          double start,
                          uint64_t req_stream,
                          H3Sec_Finding *out)
{
  h3sec_header_pair headers[COUNTOF (smuggle_post_base_pseudo_headers) + 1];
  static const h3sec_header_pair extra_headers[] = {
    H ("content-length", "5"),
  };
  size_t header_count = 0;
  int base_count = smuggle_prepare_post_headers (headers,
                                                 COUNTOF (headers),
                                                 extra_headers,
                                                 COUNTOF (extra_headers),
                                                 &header_count);
  if (base_count < 0)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_UNEXPECTED,
                                 ELAPSED_MS (start),
                                 "Failed to copy POST base pseudo-headers");
      return -1;
    }

  uint8_t field_section[H3SEC_LITERAL_SECTION_BUF];
  size_t fs_len = h3sec_build_literal_headers (
      field_section, sizeof (field_section), headers, header_count);
  if (fs_len == 0)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_UNEXPECTED,
                                 ELAPSED_MS (start),
                                 "Failed to build headers");
      return -1;
    }

  if (h3sec_send_headers_frame (target, req_stream, field_section, fs_len, 0)
      < 0)
    {
      *out = h3sec_make_disconnect_finding (
          target, s, ELAPSED_MS (start), "Failed to send HEADERS");
      return -1;
    }

  return 0;
}

static int
s40_send_data_sequence (H3Sec_Target_T target,
                        const H3Sec_Scenario *s,
                        double start,
                        uint64_t req_stream,
                        H3Sec_Finding *out)
{
  const uint8_t body1[] = "HELLO";
  if (h3sec_send_data_frame_checked (target,
                                     s,
                                     start,
                                     req_stream,
                                     body1,
                                     sizeof (body1) - 1,
                                     0,
                                     "Failed to send first DATA",
                                     out)
      < 0)
    return -1;

  const char *smuggled = "GET /multi-data-smuggled HTTP/1.1\r\n"
                         "Host: " H3SEC_SMUGGLE_BACKEND_HOST "\r\n"
                         "\r\n";
  return h3sec_send_data_frame_checked (target,
                                        s,
                                        start,
                                        req_stream,
                                        (const uint8_t *)smuggled,
                                        strlen (smuggled),
                                        1,
                                        "Failed to send second DATA",
                                        out);
}

static H3Sec_Finding
s40_poll_after_data_sequence (H3Sec_Target_T target,
                              const H3Sec_Scenario *s,
                              double start)
{
  if (!h3sec_poll_alive (
          target, H3SEC_POLL_RESPONSE_ITERS, H3SEC_POLL_RESPONSE_MS))
    return h3sec_make_disconnect_finding (
        target,
        s,
        ELAPSED_MS (start),
        "Connection lost after multi-DATA CL mismatch");

  if (H3Sec_Target_health_check (target) < 0)
    return h3sec_make_disconnect_finding (
        target,
        s,
        ELAPSED_MS (start),
        "Health check failed after multi-DATA CL mismatch");

  return h3sec_make_finding (
      s,
      H3SEC_RESULT_PASS,
      ELAPSED_MS (start),
      "Server handled multi-DATA CL mismatch gracefully");
}


static uint8_t *
build_heap_literal_headers (const h3sec_header_pair *headers,
                            size_t header_count,
                            size_t cap,
                            size_t *out_len)
{
  if (cap == 0 || cap > H3SEC_MAX_FIELD_SECTION_ALLOC)
    return NULL;

  uint8_t *buf = malloc (cap);
  if (!buf)
    return NULL;

  *out_len = h3sec_build_literal_headers (buf, cap, headers, header_count);
  if (*out_len == 0)
    {
      free (buf);
      return NULL;
    }

  return buf;
}

static H3Sec_Finding
send_literal_header_case (H3Sec_Target_T target,
                          const H3Sec_Scenario *s,
                          const h3sec_header_pair *headers,
                          size_t header_count,
                          size_t field_section_cap,
                          const char *send_context,
                          const char *poll_context,
                          const char *pass_message)
{
  double start = H3Sec_now_ms ();

  size_t fs_len;
  uint8_t *field_section = build_heap_literal_headers (
      headers, header_count, field_section_cap, &fs_len);
  if (!field_section)
    return h3sec_make_finding (s,
                               H3SEC_RESULT_UNEXPECTED,
                               ELAPSED_MS (start),
                               "Failed to allocate/build literal headers");

  H3Sec_Finding out;
  if (h3sec_open_and_send_headers (target,
                                   s,
                                   start,
                                   field_section,
                                   fs_len,
                                   1,
                                   "Failed to open bidi stream",
                                   send_context,
                                   NULL,
                                   &out)
      < 0)
    {
      free (field_section);
      return out;
    }

  free (field_section);

  return h3sec_poll_finalize_request (target,
                                      s,
                                      start,
                                      H3SEC_POLL_RESPONSE_ITERS,
                                      H3SEC_POLL_RESPONSE_MS,
                                      poll_context,
                                      pass_message);
}


H3Sec_Finding
h3sec_run_s40 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  double start = H3Sec_now_ms ();
  H3Sec_Finding out;
  uint64_t req_stream = UINT64_MAX;

  if (h3sec_open_stream_or_fail (
          target, s, start, &req_stream, "Failed to open bidi stream", &out)
      < 0)
    return out;

  if (s40_send_initial_headers (target, s, start, req_stream, &out) < 0)
    return out;

  if (s40_send_data_sequence (target, s, start, req_stream, &out) < 0)
    return out;

  return s40_poll_after_data_sequence (target, s, start);
}


H3Sec_Finding
h3sec_run_s59 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  static char big_name[S59_HEADER_NAME_SIZE];
  memset (big_name, 'x', sizeof (big_name));

  const h3sec_header_pair extra
      = { big_name, sizeof (big_name), "val", sizeof ("val") - 1 };

  h3sec_header_pair headers[COUNTOF (smuggle_get_base_pseudo_headers) + 1];
  size_t header_count = 0;
  int base_count = smuggle_prepare_get_headers (
      headers, COUNTOF (headers), &extra, 1, &header_count);
  if (base_count < 0)
    return h3sec_make_finding (s,
                               H3SEC_RESULT_UNEXPECTED,
                               0,
                               "Failed to copy GET base pseudo-headers");

  return send_literal_header_case (
      target,
      s,
      headers,
      header_count,
      S59_FIELD_SECTION_BUF,
      "Connection lost sending oversized header name (8KB)",
      "Connection lost sending oversized header name (8KB)",
      "Server handled oversized header name gracefully");
}


H3Sec_Finding
h3sec_run_s60 (H3Sec_Target_T target, const H3Sec_Scenario *s)
{
  static char names[S60_EXTRA_HEADERS][S60_NAME_BUF_SIZE];
  h3sec_header_pair extras[S60_EXTRA_HEADERS];

  for (unsigned i = 0; i < S60_EXTRA_HEADERS; i++)
    {
      snprintf (names[i], sizeof (names[i]), "x-pad-%02u", i);
      extras[i] = (h3sec_header_pair){
        names[i], strlen (names[i]), "val", sizeof ("val") - 1
      };
    }

  h3sec_header_pair
      headers[COUNTOF (smuggle_get_base_pseudo_headers) + S60_EXTRA_HEADERS];
  size_t header_count = 0;
  int base_count = smuggle_prepare_get_headers (
      headers, COUNTOF (headers), extras, S60_EXTRA_HEADERS, &header_count);
  if (base_count < 0)
    return h3sec_make_finding (s,
                               H3SEC_RESULT_UNEXPECTED,
                               0,
                               "Failed to copy GET base pseudo-headers");

  return send_literal_header_case (target,
                                   s,
                                   headers,
                                   header_count,
                                   S60_FIELD_SECTION_BUF,
                                   "Connection lost sending 100 small headers",
                                   "Connection lost sending 100 small headers",
                                   "Server handled 100 headers gracefully");
}
