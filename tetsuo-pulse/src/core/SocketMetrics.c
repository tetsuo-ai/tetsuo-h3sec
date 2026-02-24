/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "core/SocketMetrics.h"

#include <string.h>

static uint64_t counters[SOCKET_COUNTER_METRIC_COUNT];
static int64_t gauges[SOCKET_GAUGE_METRIC_COUNT];

int
SocketMetrics_init (void)
{
  memset (counters, 0, sizeof (counters));
  memset (gauges, 0, sizeof (gauges));
  return 0;
}

void
SocketMetrics_shutdown (void)
{
}

void
SocketMetrics_counter_inc (SocketCounterMetric metric)
{
  if (metric >= 0 && metric < SOCKET_COUNTER_METRIC_COUNT)
    counters[metric]++;
}

void
SocketMetrics_counter_add (SocketCounterMetric metric, uint64_t value)
{
  if (metric >= 0 && metric < SOCKET_COUNTER_METRIC_COUNT)
    counters[metric] += value;
}

uint64_t
SocketMetrics_counter_get (SocketCounterMetric metric)
{
  if (metric >= 0 && metric < SOCKET_COUNTER_METRIC_COUNT)
    return counters[metric];
  return 0;
}

void
SocketMetrics_gauge_set (SocketGaugeMetric metric, int64_t value)
{
  if (metric < SOCKET_GAUGE_METRIC_COUNT)
    gauges[metric] = value;
}

void
SocketMetrics_gauge_inc (SocketGaugeMetric metric)
{
  if (metric < SOCKET_GAUGE_METRIC_COUNT)
    gauges[metric]++;
}

void
SocketMetrics_gauge_dec (SocketGaugeMetric metric)
{
  if (metric < SOCKET_GAUGE_METRIC_COUNT)
    gauges[metric]--;
}

void
SocketMetrics_gauge_add (SocketGaugeMetric metric, int64_t value)
{
  if (metric < SOCKET_GAUGE_METRIC_COUNT)
    gauges[metric] += value;
}

int64_t
SocketMetrics_gauge_get (SocketGaugeMetric metric)
{
  if (metric < SOCKET_GAUGE_METRIC_COUNT)
    return gauges[metric];
  return 0;
}

void
SocketMetrics_histogram_observe (SocketHistogramMetric metric, double value)
{
  (void)metric;
  (void)value;
}

double
SocketMetrics_histogram_percentile (SocketHistogramMetric metric,
                                    double percentile)
{
  (void)metric;
  (void)percentile;
  return 0.0;
}

uint64_t
SocketMetrics_histogram_count (SocketHistogramMetric metric)
{
  (void)metric;
  return 0;
}

double
SocketMetrics_histogram_sum (SocketHistogramMetric metric)
{
  (void)metric;
  return 0.0;
}

void
SocketMetrics_histogram_snapshot (SocketHistogramMetric metric,
                                  SocketMetrics_HistogramSnapshot *snapshot)
{
  (void)metric;
  if (snapshot)
    memset (snapshot, 0, sizeof (*snapshot));
}

void
SocketMetrics_get (SocketMetrics_Snapshot *snapshot)
{
  if (!snapshot)
    return;
  snapshot->timestamp_ms = 0;
  memcpy (snapshot->counters, counters, sizeof (counters));
  memcpy (snapshot->gauges, gauges, sizeof (gauges));
  memset (snapshot->histograms, 0, sizeof (snapshot->histograms));
}

void
SocketMetrics_reset (void)
{
  memset (counters, 0, sizeof (counters));
  memset (gauges, 0, sizeof (gauges));
}

void
SocketMetrics_reset_counters (void)
{
  memset (counters, 0, sizeof (counters));
}

void
SocketMetrics_reset_histograms (void)
{
}

size_t
SocketMetrics_export_prometheus (char *buffer, size_t buffer_size)
{
  (void)buffer;
  (void)buffer_size;
  return 0;
}

size_t
SocketMetrics_export_statsd (char *buffer, size_t buffer_size,
                              const char *prefix)
{
  (void)buffer;
  (void)buffer_size;
  (void)prefix;
  return 0;
}

size_t
SocketMetrics_export_json (char *buffer, size_t buffer_size)
{
  (void)buffer;
  (void)buffer_size;
  return 0;
}

const char *
SocketMetrics_counter_name (SocketCounterMetric metric)
{
  (void)metric;
  return "";
}

const char *
SocketMetrics_gauge_name (SocketGaugeMetric metric)
{
  (void)metric;
  return "";
}

const char *
SocketMetrics_histogram_name (SocketHistogramMetric metric)
{
  (void)metric;
  return "";
}

const char *
SocketMetrics_counter_help (SocketCounterMetric metric)
{
  (void)metric;
  return "";
}

const char *
SocketMetrics_gauge_help (SocketGaugeMetric metric)
{
  (void)metric;
  return "";
}

const char *
SocketMetrics_histogram_help (SocketHistogramMetric metric)
{
  (void)metric;
  return "";
}

const char *
SocketMetrics_category_name (SocketMetricCategory category)
{
  (void)category;
  return "";
}

static int socket_count = 0;
static int peak_connections = 0;

int
SocketMetrics_get_socket_count (void)
{
  return socket_count;
}

int
SocketMetrics_get_peak_connections (void)
{
  return peak_connections;
}

void
SocketMetrics_reset_peaks (void)
{
  peak_connections = 0;
}

void
SocketMetrics_update_peak_if_needed (int current_count)
{
  socket_count = current_count;
  if (current_count > peak_connections)
    peak_connections = current_count;
}
