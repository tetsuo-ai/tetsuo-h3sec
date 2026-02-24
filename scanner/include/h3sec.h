/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef H3SEC_INCLUDED
#define H3SEC_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "core/Arena.h"

typedef enum
{
  H3SEC_RESULT_PASS,
  H3SEC_RESULT_H3_ERROR,
  H3SEC_RESULT_QUIC_ERROR,
  H3SEC_RESULT_CONN_RESET,

  H3SEC_RESULT_CONN_DROPPED,

  H3SEC_RESULT_REJECTED,

  H3SEC_RESULT_TIMEOUT,
  H3SEC_RESULT_UNEXPECTED,
  H3SEC_RESULT_SKIP,
} H3Sec_Result;

typedef enum
{
  H3SEC_SEVERITY_INFO = 1,
  H3SEC_SEVERITY_LOW = 2,
  H3SEC_SEVERITY_MEDIUM = 3,
  H3SEC_SEVERITY_HIGH = 4,
  H3SEC_SEVERITY_CRITICAL = 5,
} H3Sec_Severity;

typedef struct
{
  const char *id;
  const char *name;
  const char *description;
  const char *cve_class;
  H3Sec_Severity severity;
} H3Sec_Scenario;

typedef struct
{
  const char *scenario_id;
  const char *scenario_name;
  H3Sec_Result result;
  H3Sec_Severity severity;
  const char *cve_class;
  uint64_t server_error;
  double elapsed_ms;
  int reproducible;
#define H3SEC_FINDING_DETAIL_LEN 1024
  char detail[H3SEC_FINDING_DETAIL_LEN];
} H3Sec_Finding;

typedef struct H3Sec_Target *H3Sec_Target_T;

H3Sec_Target_T
H3Sec_Target_new (Arena_T arena, const char *host, uint16_t port);
int H3Sec_Target_set_tls_options (H3Sec_Target_T target,
                                  const char *ca_file,
                                  int insecure);
int H3Sec_Target_connect (H3Sec_Target_T target, int timeout_ms);
int H3Sec_Target_h3_init (H3Sec_Target_T target);
int H3Sec_Target_health_check (H3Sec_Target_T target);
void H3Sec_Target_disconnect (H3Sec_Target_T target);
int H3Sec_Target_reset (H3Sec_Target_T target);
void H3Sec_Target_close (H3Sec_Target_T target);
int H3Sec_Target_is_connected (H3Sec_Target_T target);
int H3Sec_Target_peer_close_received (H3Sec_Target_T target);
uint64_t H3Sec_Target_peer_close_error (H3Sec_Target_T target);
int H3Sec_Target_peer_close_is_app (H3Sec_Target_T target);
int H3Sec_Target_has_h3_error (H3Sec_Target_T target);
int H3Sec_Target_last_h3_error (H3Sec_Target_T target);

uint64_t H3Sec_Target_get_encoder_stream (H3Sec_Target_T target);
uint64_t H3Sec_Target_get_decoder_stream (H3Sec_Target_T target);
uint64_t H3Sec_Target_get_control_stream (H3Sec_Target_T target);
int H3Sec_Target_send_stream (H3Sec_Target_T target,
                              uint64_t stream_id,
                              const uint8_t *data,
                              size_t len,
                              int fin);
uint64_t H3Sec_Target_open_bidi_stream (H3Sec_Target_T target);
int H3Sec_Target_reset_stream (H3Sec_Target_T target,
                               uint64_t stream_id,
                               uint64_t error_code);
int H3Sec_Target_poll (H3Sec_Target_T target, int timeout_ms);

uint64_t H3Sec_Target_peer_qpack_max_table (H3Sec_Target_T target);
uint64_t H3Sec_Target_peer_blocked_streams (H3Sec_Target_T target);

int H3Sec_Target_export_resumption (H3Sec_Target_T target);
int H3Sec_Target_connect_0rtt (H3Sec_Target_T target, int timeout_ms);
int H3Sec_Target_send_stream_0rtt (H3Sec_Target_T target,
                                   uint64_t stream_id,
                                   const uint8_t *data,
                                   size_t len,
                                   int fin);

H3Sec_Finding
H3Sec_run_scenario (H3Sec_Target_T target, const H3Sec_Scenario *scenario);

const H3Sec_Scenario *H3Sec_get_scenario (const char *id);
const H3Sec_Scenario **H3Sec_get_all_scenarios (size_t *count);

size_t h3sec_build_set_capacity (uint8_t *buf, size_t cap, uint64_t capacity);
size_t h3sec_build_insert_literal (uint8_t *buf,
                                   size_t cap,
                                   const char *name,
                                   size_t name_len,
                                   const char *value,
                                   size_t value_len);
size_t h3sec_build_duplicate (uint8_t *buf, size_t cap, uint64_t index);

size_t
h3sec_build_insert_count_inc (uint8_t *buf, size_t cap, uint64_t increment);

size_t h3sec_build_field_section_prefix (uint8_t *buf,
                                         size_t cap,
                                         uint64_t required_insert_count,
                                         uint64_t base,
                                         uint64_t max_entries);

size_t h3sec_build_static_get_headers (uint8_t *buf,
                                       size_t cap,
                                       const char *authority,
                                       const char *path);

size_t h3sec_build_frame (uint8_t *buf,
                          size_t cap,
                          uint64_t type,
                          const uint8_t *payload,
                          size_t payload_len);

size_t h3sec_build_settings_frame (uint8_t *buf, size_t cap);
size_t h3sec_build_goaway_frame (uint8_t *buf, size_t cap, uint64_t id);
size_t
h3sec_build_push_promise_frame (uint8_t *buf, size_t cap, uint64_t push_id);
size_t
h3sec_build_cancel_push_frame (uint8_t *buf, size_t cap, uint64_t push_id);
size_t
h3sec_build_max_push_id_frame (uint8_t *buf, size_t cap, uint64_t push_id);

typedef struct
{
  const char *name;
  size_t name_len;
  const char *value;
  size_t value_len;
} h3sec_header_pair;

size_t h3sec_build_literal_headers (uint8_t *buf,
                                    size_t cap,
                                    const h3sec_header_pair *headers,
                                    size_t header_count);

int H3Sec_detect_crash (H3Sec_Target_T target);
int H3Sec_detect_memory_growth (H3Sec_Target_T target,
                                const H3Sec_Scenario *scenario,
                                int iterations);

void H3Sec_report_console_finding (const H3Sec_Finding *finding);
void H3Sec_report_console_summary (const H3Sec_Finding *findings, size_t count);
int H3Sec_report_json (const char *path,
                       const char *target_host,
                       const H3Sec_Finding *findings,
                       size_t count);

const char *H3Sec_result_string (H3Sec_Result result);
const char *H3Sec_severity_string (H3Sec_Severity severity);
double H3Sec_now_ms (void);

typedef struct
{
  const char *host;
  uint16_t port;
  const char *scenario;
  int timeout_ms;
  int verbose;
  int retries;
  const char *output_dir;
  const char *ca_file;
  int insecure;
} H3Sec_Config;

void H3Sec_Config_defaults (H3Sec_Config *config);

#endif
