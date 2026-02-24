/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "h3sec.h"
#include "h3sec_internal.h"


#define MS_PER_SEC 1000.0
#define NS_PER_MS 1000000.0


#define ANSI_BOLD_RED "\033[1;31m"
#define ANSI_YELLOW "\033[0;33m"
#define ANSI_CYAN "\033[0;36m"
#define ANSI_BOLD_YELLOW "\033[1;33m"
#define ANSI_GREEN "\033[0;32m"
#define ANSI_GRAY "\033[0;90m"
#define ANSI_MAGENTA "\033[0;35m"
#define ANSI_RESET "\033[0m"


#define REPORT_DIR_MODE 0755

const char *
H3Sec_result_string (H3Sec_Result result)
{
  switch (result)
    {
    case H3SEC_RESULT_PASS:
      return "PASS";
    case H3SEC_RESULT_H3_ERROR:
      return "H3_ERROR";
    case H3SEC_RESULT_QUIC_ERROR:
      return "QUIC_ERROR";
    case H3SEC_RESULT_CONN_RESET:
      return "CONN_RESET";
    case H3SEC_RESULT_CONN_DROPPED:
      return "CONN_DROP";
    case H3SEC_RESULT_REJECTED:
      return "REJECTED";
    case H3SEC_RESULT_TIMEOUT:
      return "TIMEOUT";
    case H3SEC_RESULT_UNEXPECTED:
      return "UNEXPECTED";
    case H3SEC_RESULT_SKIP:
      return "SKIP";
    }
  return "UNKNOWN";
}

const char *
H3Sec_severity_string (H3Sec_Severity severity)
{
  switch (severity)
    {
    case H3SEC_SEVERITY_INFO:
      return "INFO";
    case H3SEC_SEVERITY_LOW:
      return "LOW";
    case H3SEC_SEVERITY_MEDIUM:
      return "MEDIUM";
    case H3SEC_SEVERITY_HIGH:
      return "HIGH";
    case H3SEC_SEVERITY_CRITICAL:
      return "CRITICAL";
    }
  return "UNKNOWN";
}

double
H3Sec_now_ms (void)
{
  struct timespec ts;
  if (clock_gettime (CLOCK_MONOTONIC, &ts) < 0)
    return 0.0;
  return (double)ts.tv_sec * MS_PER_SEC + (double)ts.tv_nsec / NS_PER_MS;
}

void
H3Sec_Config_defaults (H3Sec_Config *config)
{
  if (!config)
    return;
  memset (config, 0, sizeof (*config));
  config->timeout_ms = H3SEC_DEFAULT_TIMEOUT_MS;
  config->retries = H3SEC_DEFAULT_RETRIES;
  config->scenario = "all";
}

static void
append_console_finding_markers (const H3Sec_Finding *f)
{
  if (f->result == H3SEC_RESULT_CONN_RESET && f->reproducible)
    fprintf (stdout, " [REPRODUCIBLE_RESET]");
  if (f->result == H3SEC_RESULT_CONN_DROPPED && f->reproducible)
    fprintf (stdout, " [REPRODUCIBLE_DROP]");
  if (f->result == H3SEC_RESULT_REJECTED && f->server_error)
    fprintf (stdout, " [error=0x%lx]", (unsigned long)f->server_error);
}

static const char *
console_result_color (H3Sec_Result result)
{
  switch (result)
    {
    case H3SEC_RESULT_CONN_RESET:
      return ANSI_BOLD_RED;
    case H3SEC_RESULT_CONN_DROPPED:
      return ANSI_YELLOW;
    case H3SEC_RESULT_REJECTED:
      return ANSI_CYAN;
    case H3SEC_RESULT_TIMEOUT:
      return ANSI_BOLD_YELLOW;
    case H3SEC_RESULT_H3_ERROR:
    case H3SEC_RESULT_QUIC_ERROR:
      return ANSI_YELLOW;
    case H3SEC_RESULT_PASS:
      return ANSI_GREEN;
    case H3SEC_RESULT_SKIP:
      return ANSI_GRAY;
    case H3SEC_RESULT_UNEXPECTED:
      return ANSI_MAGENTA;
    }
  return "";
}

void
H3Sec_report_console_finding (const H3Sec_Finding *f)
{
  if (!f)
    return;

  const char *result_str = H3Sec_result_string (f->result);
  const char *reset = ANSI_RESET;
  const char *color = console_result_color (f->result);

  fprintf (
      stdout, "%s%-10s%s (%.0fms)", color, result_str, reset, f->elapsed_ms);
  append_console_finding_markers (f);

  fprintf (stdout, "\n");

  if (f->detail[0] && f->result != H3SEC_RESULT_PASS
      && f->result != H3SEC_RESULT_SKIP)
    fprintf (stdout, "           %s\n", f->detail);
}

typedef struct
{
  int crashes;
  int dropped;
  int rejected;
  int errors;
  int passes;
  int skips;
  int timeouts;
} report_totals;

static void
report_totals_add (report_totals *totals, H3Sec_Result result)
{
  switch (result)
    {
    case H3SEC_RESULT_CONN_RESET:
      totals->crashes++;
      return;
    case H3SEC_RESULT_CONN_DROPPED:
      totals->dropped++;
      return;
    case H3SEC_RESULT_REJECTED:
      totals->rejected++;
      return;
    case H3SEC_RESULT_TIMEOUT:
      totals->timeouts++;
      return;
    case H3SEC_RESULT_H3_ERROR:
    case H3SEC_RESULT_QUIC_ERROR:
    case H3SEC_RESULT_UNEXPECTED:
      totals->errors++;
      return;
    case H3SEC_RESULT_PASS:
      totals->passes++;
      return;
    case H3SEC_RESULT_SKIP:
      totals->skips++;
      return;
    }
}

static void
print_summary_entry (int value, const char *colorized_format)
{
  if (value <= 0)
    return;
  fprintf (stdout, colorized_format, value);
}

void
H3Sec_report_console_summary (const H3Sec_Finding *findings, size_t count)
{
  report_totals totals = { 0 };

  for (size_t i = 0; i < count; i++)
    report_totals_add (&totals, findings[i].result);

  fprintf (stdout, "Summary: ");
  print_summary_entry (totals.crashes,
                       ANSI_BOLD_RED "%d CONN_RESET" ANSI_RESET "  ");
  print_summary_entry (totals.dropped,
                       ANSI_YELLOW "%d CONN_DROP" ANSI_RESET "  ");
  print_summary_entry (totals.rejected,
                       ANSI_CYAN "%d REJECTED" ANSI_RESET "  ");
  print_summary_entry (totals.timeouts,
                       ANSI_BOLD_YELLOW "%d TIMEOUT" ANSI_RESET "  ");
  print_summary_entry (totals.errors, ANSI_YELLOW "%d ERROR" ANSI_RESET "  ");
  print_summary_entry (totals.passes, ANSI_GREEN "%d PASS" ANSI_RESET "  ");
  print_summary_entry (totals.skips, ANSI_GRAY "%d SKIP" ANSI_RESET "  ");
  fprintf (stdout, "\n");
}

static void
json_write_escaped_char (FILE *fp, unsigned char ch)
{
  switch (ch)
    {
    case '"':
      fputs ("\\\"", fp);
      break;
    case '\\':
      fputs ("\\\\", fp);
      break;
    case '\n':
      fputs ("\\n", fp);
      break;
    case '\r':
      fputs ("\\r", fp);
      break;
    case '\t':
      fputs ("\\t", fp);
      break;
    default:
      if (ch < 0x20)
        fprintf (fp, "\\u%04x", ch);
      else
        fputc ((int)ch, fp);
      break;
    }
}

static void
json_write_string (FILE *fp, const char *str)
{
  fputc ('"', fp);
  if (str)
    {
      for (const char *p = str; *p; p++)
        json_write_escaped_char (fp, (unsigned char)*p);
    }
  fputc ('"', fp);
}

static int
mkdir_checked (const char *dir)
{
  if (mkdir (dir, REPORT_DIR_MODE) == 0 || errno == EEXIST)
    return 0;

  fprintf (stderr,
           "[h3sec] failed to create directory %s: %s\n",
           dir,
           strerror (errno));
  return -1;
}

static int
ensure_parent_dir (const char *path)
{
  char dir[H3SEC_MAX_REPORT_PATH_LEN];
  int copied = snprintf (dir, sizeof (dir), "%s", path);
  if (copied < 0 || (size_t)copied >= sizeof (dir))
    {
      fprintf (stderr, "[h3sec] report path too long: %s\n", path);
      return -1;
    }

  char *last_slash = strrchr (dir, '/');
  if (!last_slash)
    return 0;
  *last_slash = '\0';

  if (dir[0] == '\0')
    return 0;

  for (char *p = dir + 1; *p; p++)
    {
      if (*p != '/')
        continue;
      *p = '\0';
      if (mkdir_checked (dir) < 0)
        return -1;
      *p = '/';
    }

  return mkdir_checked (dir);
}

static int
format_scan_time (char *timebuf, size_t cap)
{
  time_t now = time (NULL);
  struct tm tm_buf;
  const struct tm *tm = gmtime_r (&now, &tm_buf);
  if (!tm)
    return -1;

  if (strftime (timebuf, cap, "%Y-%m-%dT%H:%M:%SZ", tm) == 0)
    return -1;

  return 0;
}

static int
write_json_finding (FILE *fp, const H3Sec_Finding *f, int has_next)
{
  fprintf (fp, "    {\n");
  fprintf (fp, "      \"scenario\": ");
  json_write_string (fp, f->scenario_id);
  fprintf (fp, ",\n");
  fprintf (fp, "      \"name\": ");
  json_write_string (fp, f->scenario_name);
  fprintf (fp, ",\n");
  fprintf (fp, "      \"result\": ");
  json_write_string (fp, H3Sec_result_string (f->result));
  fprintf (fp, ",\n");
  fprintf (fp, "      \"severity\": ");
  json_write_string (fp, H3Sec_severity_string (f->severity));
  fprintf (fp, ",\n");
  fprintf (fp, "      \"cve_class\": ");
  json_write_string (fp, f->cve_class);
  fprintf (fp, ",\n");
  fprintf (fp, "      \"elapsed_ms\": %.1f,\n", f->elapsed_ms);
  fprintf (
      fp, "      \"reproducible\": %s,\n", f->reproducible ? "true" : "false");
  fprintf (
      fp, "      \"server_error\": %lu,\n", (unsigned long)f->server_error);
  fprintf (fp, "      \"detail\": ");
  json_write_string (fp, f->detail);
  fprintf (fp, "\n");
  fprintf (fp, "    }%s\n", has_next ? "," : "");

  return ferror (fp) ? -1 : 0;
}

static int
report_write_metadata (FILE *fp, const char *target_host, const char *timebuf)
{
  fprintf (fp, "{\n");
  fprintf (fp, "  \"target\": ");
  json_write_string (fp, target_host);
  fprintf (fp, ",\n");
  fprintf (fp, "  \"scan_time\": \"%s\",\n", timebuf);
  fprintf (fp, "  \"findings\": [\n");

  return ferror (fp) ? -1 : 0;
}

static int
report_write_findings (FILE *fp, const H3Sec_Finding *findings, size_t count)
{
  for (size_t i = 0; i < count; i++)
    {
      if (write_json_finding (fp, &findings[i], i + 1 < count) < 0)
        return -1;
    }

  return 0;
}

static int
report_write_document (FILE *fp,
                       const char *target_host,
                       const char *timebuf,
                       const H3Sec_Finding *findings,
                       size_t count)
{
  if (report_write_metadata (fp, target_host, timebuf) < 0)
    return -1;

  if (report_write_findings (fp, findings, count) < 0)
    return -1;

  fprintf (fp, "  ]\n");
  fprintf (fp, "}\n");
  return ferror (fp) ? -1 : 0;
}

int
H3Sec_report_json (const char *path,
                   const char *target_host,
                   const H3Sec_Finding *findings,
                   size_t count)
{
  if (!path || !findings)
    return -1;

  if (ensure_parent_dir (path) < 0)
    return -1;

  FILE *fp = fopen (path, "w");
  if (!fp)
    {
      fprintf (
          stderr, "[h3sec] failed to open %s: %s\n", path, strerror (errno));
      return -1;
    }

  char timebuf[64];
  if (format_scan_time (timebuf, sizeof (timebuf)) < 0)
    {
      fprintf (stderr, "[h3sec] failed to format UTC scan timestamp\n");
      snprintf (timebuf, sizeof (timebuf), "%s", "unknown");
    }

  int rc = report_write_document (fp, target_host, timebuf, findings, count);
  if (rc < 0)
    {
      fprintf (stderr, "[h3sec] failed to write JSON report %s\n", path);
    }

  if (fclose (fp) != 0)
    {
      fprintf (
          stderr, "[h3sec] failed to close %s: %s\n", path, strerror (errno));
      rc = -1;
    }

  return rc;
}
