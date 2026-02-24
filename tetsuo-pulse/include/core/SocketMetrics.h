/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETMETRICS_INCLUDED
#define SOCKETMETRICS_INCLUDED


#include <stddef.h>
#include <stdint.h>


#ifndef SOCKET_METRICS_HISTOGRAM_BUCKETS
#define SOCKET_METRICS_HISTOGRAM_BUCKETS 1024
#endif


#ifndef SOCKET_METRICS_EXPORT_BUFFER_SIZE
#define SOCKET_METRICS_EXPORT_BUFFER_SIZE 65536
#endif


#ifndef SOCKET_METRICS_MAX_LABEL_LEN
#define SOCKET_METRICS_MAX_LABEL_LEN 64
#endif


#ifndef SOCKET_METRICS_MAX_HELP_LEN
#define SOCKET_METRICS_MAX_HELP_LEN 256
#endif


typedef enum SocketMetricType
{
  SOCKET_METRIC_TYPE_COUNTER = 0,
  SOCKET_METRIC_TYPE_GAUGE,
  SOCKET_METRIC_TYPE_HISTOGRAM
} SocketMetricType;


typedef enum SocketMetricCategory
{
  SOCKET_METRIC_CAT_POOL = 0,
  SOCKET_METRIC_CAT_HTTP_CLIENT,
  SOCKET_METRIC_CAT_HTTP_SERVER,
  SOCKET_METRIC_CAT_TLS,
  SOCKET_METRIC_CAT_DNS,
  SOCKET_METRIC_CAT_SOCKET,
  SOCKET_METRIC_CAT_POLL,
  SOCKET_METRIC_CAT_GRPC,
  SOCKET_METRIC_CAT_COUNT
} SocketMetricCategory;


typedef enum SocketCounterMetric
{
  SOCKET_CTR_POOL_CONNECTIONS_CREATED = 0,
  SOCKET_CTR_POOL_CONNECTIONS_DESTROYED,
  SOCKET_CTR_POOL_CONNECTIONS_FAILED,
  SOCKET_CTR_POOL_CONNECTIONS_REUSED,
  SOCKET_CTR_POOL_CONNECTIONS_EVICTED,
  SOCKET_CTR_POOL_DRAIN_STARTED,
  SOCKET_CTR_POOL_DRAIN_COMPLETED,

  SOCKET_CTR_HTTP_CLIENT_REQUESTS_TOTAL,
  SOCKET_CTR_HTTP_CLIENT_REQUESTS_FAILED,
  SOCKET_CTR_HTTP_CLIENT_REQUESTS_TIMEOUT,
  SOCKET_CTR_HTTP_CLIENT_BYTES_SENT,
  SOCKET_CTR_HTTP_CLIENT_BYTES_RECEIVED,
  SOCKET_CTR_HTTP_CLIENT_RETRIES,

  SOCKET_CTR_HTTP_SERVER_REQUESTS_TOTAL,
  SOCKET_CTR_HTTP_SERVER_REQUESTS_FAILED,
  SOCKET_CTR_HTTP_SERVER_REQUESTS_TIMEOUT,
  SOCKET_CTR_HTTP_SERVER_RATE_LIMITED,
  SOCKET_CTR_HTTP_SERVER_BYTES_SENT,
  SOCKET_CTR_HTTP_SERVER_BYTES_RECEIVED,
  SOCKET_CTR_HTTP_SERVER_CONNECTIONS_TOTAL,

  SOCKET_CTR_HTTP_RESPONSES_1XX,
  SOCKET_CTR_HTTP_RESPONSES_2XX,
  SOCKET_CTR_HTTP_RESPONSES_3XX,
  SOCKET_CTR_HTTP_RESPONSES_4XX,
  SOCKET_CTR_HTTP_RESPONSES_5XX,

  SOCKET_CTR_TLS_HANDSHAKES_TOTAL,
  SOCKET_CTR_TLS_HANDSHAKES_FAILED,
  SOCKET_CTR_TLS_SESSION_REUSE_COUNT,
  SOCKET_CTR_TLS_CERT_VERIFY_FAILURES,
  SOCKET_CTR_TLS_RENEGOTIATIONS,
  SOCKET_CTR_TLS_PINNING_FAILURES,
  SOCKET_CTR_TLS_CT_VERIFICATION_FAILURES,
  SOCKET_CTR_TLS_CRL_CHECK_FAILURES,
  SOCKET_CTR_TLS_EARLY_DATA_SENT,
  SOCKET_CTR_TLS_EARLY_DATA_RECV,
  SOCKET_CTR_TLS_EARLY_DATA_REPLAY_REJECTED,
  SOCKET_CTR_TLS_KEY_UPDATES,

  SOCKET_CTR_DTLS_HANDSHAKES_TOTAL,
  SOCKET_CTR_DTLS_HANDSHAKES_COMPLETE,
  SOCKET_CTR_DTLS_HANDSHAKES_FAILED,
  SOCKET_CTR_DTLS_COOKIES_GENERATED,
  SOCKET_CTR_DTLS_COOKIES_VERIFIED,
  SOCKET_CTR_DTLS_COOKIE_VERIFICATION_FAILURES,
  SOCKET_CTR_DTLS_REPLAY_PACKETS_DETECTED,
  SOCKET_CTR_DTLS_FRAGMENT_FAILURES,

  SOCKET_CTR_DNS_QUERIES_TOTAL,
  SOCKET_CTR_DNS_QUERIES_COMPLETED,
  SOCKET_CTR_DNS_QUERIES_FAILED,
  SOCKET_CTR_DNS_QUERIES_TIMEOUT,
  SOCKET_CTR_DNS_QUERIES_CANCELLED,
  SOCKET_CTR_DNS_CACHE_HITS,
  SOCKET_CTR_DNS_CACHE_MISSES,

  SOCKET_CTR_SOCKET_CREATED,
  SOCKET_CTR_SOCKET_CLOSED,
  SOCKET_CTR_SOCKET_CONNECT_SUCCESS,
  SOCKET_CTR_SOCKET_CONNECT_FAILED,
  SOCKET_CTR_SOCKET_ACCEPT_TOTAL,

  SOCKET_CTR_POLL_WAKEUPS,
  SOCKET_CTR_POLL_EVENTS_DISPATCHED,
  SOCKET_CTR_POLL_TIMEOUT_EXPIRATIONS,

  SOCKET_CTR_LIMIT_HEADER_SIZE_EXCEEDED,
  SOCKET_CTR_LIMIT_BODY_SIZE_EXCEEDED,
  SOCKET_CTR_LIMIT_RESPONSE_SIZE_EXCEEDED,
  SOCKET_CTR_LIMIT_MEMORY_EXCEEDED,
  SOCKET_CTR_LIMIT_CONNECTIONS_EXCEEDED,
  SOCKET_CTR_LIMIT_STREAMS_EXCEEDED,
  SOCKET_CTR_LIMIT_HEADER_LIST_EXCEEDED,

  SOCKET_CTR_SYNPROTECT_ATTEMPTS_TOTAL,
  SOCKET_CTR_SYNPROTECT_ALLOWED,
  SOCKET_CTR_SYNPROTECT_THROTTLED,
  SOCKET_CTR_SYNPROTECT_CHALLENGED,
  SOCKET_CTR_SYNPROTECT_BLOCKED,
  SOCKET_CTR_SYNPROTECT_WHITELISTED,
  SOCKET_CTR_SYNPROTECT_BLACKLISTED,
  SOCKET_CTR_SYNPROTECT_LRU_EVICTIONS,

  SOCKET_CTR_GRPC_CLIENT_CALLS_STARTED,
  SOCKET_CTR_GRPC_CLIENT_CALLS_COMPLETED,
  SOCKET_CTR_GRPC_CLIENT_RETRIES,
  SOCKET_CTR_GRPC_CLIENT_BYTES_SENT,
  SOCKET_CTR_GRPC_CLIENT_BYTES_RECEIVED,
  SOCKET_CTR_GRPC_CLIENT_STATUS_OK,
  SOCKET_CTR_GRPC_CLIENT_STATUS_CANCELLED,
  SOCKET_CTR_GRPC_CLIENT_STATUS_UNKNOWN,
  SOCKET_CTR_GRPC_CLIENT_STATUS_INVALID_ARGUMENT,
  SOCKET_CTR_GRPC_CLIENT_STATUS_DEADLINE_EXCEEDED,
  SOCKET_CTR_GRPC_CLIENT_STATUS_NOT_FOUND,
  SOCKET_CTR_GRPC_CLIENT_STATUS_ALREADY_EXISTS,
  SOCKET_CTR_GRPC_CLIENT_STATUS_PERMISSION_DENIED,
  SOCKET_CTR_GRPC_CLIENT_STATUS_RESOURCE_EXHAUSTED,
  SOCKET_CTR_GRPC_CLIENT_STATUS_FAILED_PRECONDITION,
  SOCKET_CTR_GRPC_CLIENT_STATUS_ABORTED,
  SOCKET_CTR_GRPC_CLIENT_STATUS_OUT_OF_RANGE,
  SOCKET_CTR_GRPC_CLIENT_STATUS_UNIMPLEMENTED,
  SOCKET_CTR_GRPC_CLIENT_STATUS_INTERNAL,
  SOCKET_CTR_GRPC_CLIENT_STATUS_UNAVAILABLE,
  SOCKET_CTR_GRPC_CLIENT_STATUS_DATA_LOSS,
  SOCKET_CTR_GRPC_CLIENT_STATUS_UNAUTHENTICATED,

  SOCKET_CTR_GRPC_SERVER_CALLS_STARTED,
  SOCKET_CTR_GRPC_SERVER_CALLS_COMPLETED,
  SOCKET_CTR_GRPC_SERVER_BYTES_SENT,
  SOCKET_CTR_GRPC_SERVER_BYTES_RECEIVED,
  SOCKET_CTR_GRPC_SERVER_STATUS_OK,
  SOCKET_CTR_GRPC_SERVER_STATUS_CANCELLED,
  SOCKET_CTR_GRPC_SERVER_STATUS_UNKNOWN,
  SOCKET_CTR_GRPC_SERVER_STATUS_INVALID_ARGUMENT,
  SOCKET_CTR_GRPC_SERVER_STATUS_DEADLINE_EXCEEDED,
  SOCKET_CTR_GRPC_SERVER_STATUS_NOT_FOUND,
  SOCKET_CTR_GRPC_SERVER_STATUS_ALREADY_EXISTS,
  SOCKET_CTR_GRPC_SERVER_STATUS_PERMISSION_DENIED,
  SOCKET_CTR_GRPC_SERVER_STATUS_RESOURCE_EXHAUSTED,
  SOCKET_CTR_GRPC_SERVER_STATUS_FAILED_PRECONDITION,
  SOCKET_CTR_GRPC_SERVER_STATUS_ABORTED,
  SOCKET_CTR_GRPC_SERVER_STATUS_OUT_OF_RANGE,
  SOCKET_CTR_GRPC_SERVER_STATUS_UNIMPLEMENTED,
  SOCKET_CTR_GRPC_SERVER_STATUS_INTERNAL,
  SOCKET_CTR_GRPC_SERVER_STATUS_UNAVAILABLE,
  SOCKET_CTR_GRPC_SERVER_STATUS_DATA_LOSS,
  SOCKET_CTR_GRPC_SERVER_STATUS_UNAUTHENTICATED,

  SOCKET_COUNTER_METRIC_COUNT,
  SOCKET_COUNTER_UNMAPPED = -1
} SocketCounterMetric;


typedef enum SocketGaugeMetric
{
  SOCKET_GAU_POOL_ACTIVE_CONNECTIONS = 0,
  SOCKET_GAU_POOL_IDLE_CONNECTIONS,
  SOCKET_GAU_POOL_PENDING_CONNECTIONS,
  SOCKET_GAU_POOL_SIZE,

  SOCKET_GAU_HTTP_CLIENT_ACTIVE_REQUESTS,
  SOCKET_GAU_HTTP_CLIENT_OPEN_CONNECTIONS,

  SOCKET_GAU_HTTP_SERVER_ACTIVE_CONNECTIONS,
  SOCKET_GAU_HTTP_SERVER_ACTIVE_REQUESTS,
  SOCKET_GAU_HTTP_SERVER_QUEUED_REQUESTS,

  SOCKET_GAU_TLS_ACTIVE_SESSIONS,
  SOCKET_GAU_TLS_CACHED_SESSIONS,
  SOCKET_GAU_DTLS_ACTIVE_SESSIONS,

  SOCKET_GAU_DNS_PENDING_QUERIES,
  SOCKET_GAU_DNS_WORKER_THREADS,
  SOCKET_GAU_DNS_CACHE_SIZE,

  SOCKET_GAU_SOCKET_OPEN_FDS,

  SOCKET_GAU_POLL_REGISTERED_FDS,
  SOCKET_GAU_POLL_ACTIVE_TIMERS,

  SOCKET_GAU_SYNPROTECT_TRACKED_IPS,
  SOCKET_GAU_SYNPROTECT_BLOCKED_IPS,

  SOCKET_GAU_GRPC_CLIENT_ACTIVE_STREAMS,
  SOCKET_GAU_GRPC_SERVER_ACTIVE_CALLS,

  SOCKET_GAUGE_METRIC_COUNT
} SocketGaugeMetric;


typedef enum SocketHistogramMetric
{
  SOCKET_HIST_POOL_ACQUIRE_TIME_MS = 0,
  SOCKET_HIST_POOL_CONNECTION_AGE_MS,
  SOCKET_HIST_POOL_IDLE_TIME_MS,

  SOCKET_HIST_HTTP_CLIENT_REQUEST_LATENCY_MS,
  SOCKET_HIST_HTTP_CLIENT_CONNECT_TIME_MS,
  SOCKET_HIST_HTTP_CLIENT_TTFB_MS,
  SOCKET_HIST_HTTP_CLIENT_RESPONSE_SIZE,

  SOCKET_HIST_HTTP_SERVER_REQUEST_LATENCY_MS,
  SOCKET_HIST_HTTP_SERVER_RESPONSE_SIZE,
  SOCKET_HIST_HTTP_SERVER_REQUEST_SIZE,

  SOCKET_HIST_TLS_HANDSHAKE_TIME_MS,
  SOCKET_HIST_DTLS_HANDSHAKE_TIME_MS,

  SOCKET_HIST_DNS_QUERY_TIME_MS,

  SOCKET_HIST_SOCKET_CONNECT_TIME_MS,

  SOCKET_HIST_GRPC_CLIENT_CALL_LATENCY_MS,
  SOCKET_HIST_GRPC_SERVER_CALL_LATENCY_MS,
  SOCKET_HIST_GRPC_CLIENT_STREAM_OPEN_DURATION_MS,

  SOCKET_HISTOGRAM_METRIC_COUNT
} SocketHistogramMetric;


typedef struct SocketMetrics_HistogramSnapshot
{
  uint64_t count;
  double sum;
  double min;
  double max;
  double mean;
  double p50;
  double p75;
  double p90;
  double p95;
  double p99;
  double p999;
} SocketMetrics_HistogramSnapshot;


typedef struct SocketMetrics_Snapshot
{
  uint64_t timestamp_ms;
  uint64_t counters[SOCKET_COUNTER_METRIC_COUNT];
  int64_t gauges[SOCKET_GAUGE_METRIC_COUNT];
  SocketMetrics_HistogramSnapshot histograms[SOCKET_HISTOGRAM_METRIC_COUNT];
} SocketMetrics_Snapshot;


extern int SocketMetrics_init (void);


extern void SocketMetrics_shutdown (void);


extern void SocketMetrics_counter_inc (SocketCounterMetric metric);


extern void
SocketMetrics_counter_add (SocketCounterMetric metric, uint64_t value);


extern uint64_t SocketMetrics_counter_get (SocketCounterMetric metric);


extern void SocketMetrics_gauge_set (SocketGaugeMetric metric, int64_t value);


extern void SocketMetrics_gauge_inc (SocketGaugeMetric metric);


extern void SocketMetrics_gauge_dec (SocketGaugeMetric metric);


extern void SocketMetrics_gauge_add (SocketGaugeMetric metric, int64_t value);


extern int64_t SocketMetrics_gauge_get (SocketGaugeMetric metric);


extern void
SocketMetrics_histogram_observe (SocketHistogramMetric metric, double value);


extern double SocketMetrics_histogram_percentile (SocketHistogramMetric metric,
                                                  double percentile);


extern uint64_t SocketMetrics_histogram_count (SocketHistogramMetric metric);


extern double SocketMetrics_histogram_sum (SocketHistogramMetric metric);


extern void
SocketMetrics_histogram_snapshot (SocketHistogramMetric metric,
                                  SocketMetrics_HistogramSnapshot *snapshot);


extern void SocketMetrics_get (SocketMetrics_Snapshot *snapshot);


extern void SocketMetrics_reset (void);


extern void SocketMetrics_reset_counters (void);


extern void SocketMetrics_reset_histograms (void);


extern size_t
SocketMetrics_export_prometheus (char *buffer, size_t buffer_size);


extern size_t SocketMetrics_export_statsd (char *buffer,
                                           size_t buffer_size,
                                           const char *prefix);


extern size_t SocketMetrics_export_json (char *buffer, size_t buffer_size);


extern const char *SocketMetrics_counter_name (SocketCounterMetric metric);


extern const char *SocketMetrics_gauge_name (SocketGaugeMetric metric);


extern const char *SocketMetrics_histogram_name (SocketHistogramMetric metric);


extern const char *SocketMetrics_counter_help (SocketCounterMetric metric);


extern const char *SocketMetrics_gauge_help (SocketGaugeMetric metric);


extern const char *SocketMetrics_histogram_help (SocketHistogramMetric metric);


extern const char *SocketMetrics_category_name (SocketMetricCategory category);


extern int SocketMetrics_get_socket_count (void);


extern int SocketMetrics_get_peak_connections (void);


extern void SocketMetrics_reset_peaks (void);


extern void SocketMetrics_update_peak_if_needed (int current_count);


#define SOCKET_METRICS_TIME_START() \
  int64_t _socket_metrics_start_time = Socket_get_monotonic_ms ()


#define SOCKET_METRICS_TIME_OBSERVE(metric)                          \
  do                                                                 \
    {                                                                \
      int64_t _elapsed                                               \
          = Socket_get_monotonic_ms () - _socket_metrics_start_time; \
      SocketMetrics_histogram_observe ((metric), (double)_elapsed);  \
    }                                                                \
  while (0)


#define SOCKET_METRICS_HTTP_RESPONSE_CLASS(status)                   \
  do                                                                 \
    {                                                                \
      int _class = (status) / 100;                                   \
      switch (_class)                                                \
        {                                                            \
        case 1:                                                      \
          SocketMetrics_counter_inc (SOCKET_CTR_HTTP_RESPONSES_1XX); \
          break;                                                     \
        case 2:                                                      \
          SocketMetrics_counter_inc (SOCKET_CTR_HTTP_RESPONSES_2XX); \
          break;                                                     \
        case 3:                                                      \
          SocketMetrics_counter_inc (SOCKET_CTR_HTTP_RESPONSES_3XX); \
          break;                                                     \
        case 4:                                                      \
          SocketMetrics_counter_inc (SOCKET_CTR_HTTP_RESPONSES_4XX); \
          break;                                                     \
        case 5:                                                      \
          SocketMetrics_counter_inc (SOCKET_CTR_HTTP_RESPONSES_5XX); \
          break;                                                     \
        }                                                            \
    }                                                                \
  while (0)


#endif
