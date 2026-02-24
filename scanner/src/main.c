/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 Tetsuo AI
 */

#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/Arena.h"
#include "h3sec.h"
#include "h3sec_internal.h"

#define H3SEC_PARSE_RC_HELP 2
#define H3SEC_MEMORY_GROWTH_PROBE_ITERS 3

static void
print_usage (const char *prog)
{
  fprintf (
      stderr,
      "\n"
      " \xe2\x96\x88\xe2\x96\x88\xe2\x95\x97  \xe2\x96\x88\xe2\x96\x88\xe2\x95\x97\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x95\x97 \xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x95\x97\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x95\x97 \xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x95\x97\n"
      " \xe2\x96\x88\xe2\x96\x88\xe2\x95\x91  \xe2\x96\x88\xe2\x96\x88\xe2\x95\x91\xe2\x95\x9a\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x96\x88\xe2\x96\x88\xe2\x95\x97\xe2\x96\x88\xe2\x96\x88\xe2\x95\x94\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x9d\xe2\x96\x88\xe2\x96\x88\xe2\x95\x94\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x9d\xe2\x96\x88\xe2\x96\x88\xe2\x95\x94\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x9d\n"
      " \xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x95\x91 \xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x95\x94\xe2\x95\x9d\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x95\x97\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x95\x97  \xe2\x96\x88\xe2\x96\x88\xe2\x95\x91\n"
      " \xe2\x96\x88\xe2\x96\x88\xe2\x95\x94\xe2\x95\x90\xe2\x95\x90\xe2\x96\x88\xe2\x96\x88\xe2\x95\x91 \xe2\x95\x9a\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x96\x88\xe2\x96\x88\xe2\x95\x97\xe2\x95\x9a\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x96\x88\xe2\x96\x88\xe2\x95\x91\xe2\x96\x88\xe2\x96\x88\xe2\x95\x94\xe2\x95\x90\xe2\x95\x90\xe2\x95\x9d  \xe2\x96\x88\xe2\x96\x88\xe2\x95\x91\n"
      " \xe2\x96\x88\xe2\x96\x88\xe2\x95\x91  \xe2\x96\x88\xe2\x96\x88\xe2\x95\x91\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x95\x94\xe2\x95\x9d\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x95\x91\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x95\x97\xe2\x95\x9a\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x95\x97\n"
      " \xe2\x95\x9a\xe2\x95\x90\xe2\x95\x9d  \xe2\x95\x9a\xe2\x95\x90\xe2\x95\x9d\xe2\x95\x9a\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x9d \xe2\x95\x9a\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x9d\xe2\x95\x9a\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x9d \xe2\x95\x9a\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x9d\n"
      "\n"
      "  -={ HTTP/3 security scanner }=-\n"
      "  QPACK desync // request smuggling\n"
      "  [ PRIVATE-7375U0 ]\n"
      "\n"
      "usage: %s --target <host:port> [options]\n"
      "\n"
      "options:\n"
      "  -t, --target <host:port>   target HTTP/3 server (required)\n"
      "  -s, --scenario <id|all>    scenario to run (default: all)\n"
      "  -T, --timeout <ms>         per-scenario timeout (default: %d)\n"
      "  -r, --retries <n>          crash confirmation retries (default: %d)\n"
      "  -o, --output <dir>         output directory for reports\n"
      "  -c, --ca <file>            custom CA certificate file\n"
      "  -k, --insecure             skip TLS certificate verification\n"
      "  -v, --verbose              verbose output\n"
      "  -l, --list                 list available scenarios\n"
      "  -h, --help                 show this help\n"
      "\n"
      "examples:\n"
      "  %s --target quic.nginx.org:443\n"
      "  %s --target 192.168.1.1:4433 --scenario S01\n"
      "  %s --target [::1]:4433 --scenario S04\n"
      "  %s --target example.com:443 --output results/ --verbose\n",
      prog,
      H3SEC_DEFAULT_TIMEOUT_MS,
      H3SEC_DEFAULT_RETRIES,
      prog,
      prog,
      prog,
      prog);
}

static void
list_scenarios (void)
{
  size_t count = 0;
  const H3Sec_Scenario **scenarios = H3Sec_get_all_scenarios (&count);

  fprintf (stdout, "Available scenarios (%zu):\n\n", count);
  fprintf (stdout, "  %-6s %-35s %-8s %s\n", "ID", "Name", "Severity", "Class");
  fprintf (stdout,
           "  %-6s %-35s %-8s %s\n",
           "------",
           "-----------------------------------",
           "--------",
           "--------------------");

  for (size_t i = 0; i < count; i++)
    {
      const H3Sec_Scenario *s = scenarios[i];
      fprintf (stdout,
               "  %-6s %-35s %-8s %s\n",
               s->id,
               s->name,
               H3Sec_severity_string (s->severity),
               s->cve_class);
    }
}

static int
parse_strict_int (const char *value, int *out)
{
  if (!value || !out)
    return -1;

  errno = 0;
  char *endptr = NULL;
  long parsed = strtol (value, &endptr, 10);
  if (errno != 0 || endptr == value || *endptr != '\0')
    return -1;

  if (parsed < INT_MIN || parsed > INT_MAX)
    return -1;

  *out = (int)parsed;
  return 0;
}

static int
parse_bracketed_host (const char *target_str,
                      const char **host_start,
                      const char **host_end,
                      const char **port_str)
{
  const char *closing = strchr (target_str, ']');
  if (!closing || closing == target_str + 1 || closing[1] != ':')
    return -1;

  *host_start = target_str + 1;
  *host_end = closing;
  *port_str = closing + 2;
  return 0;
}

static int
parse_plain_host (const char *target_str,
                  const char **host_start,
                  const char **host_end,
                  const char **port_str)
{
  const char *colon = strrchr (target_str, ':');
  if (!colon || colon == target_str)
    return -1;

  const char *first_colon = strchr (target_str, ':');
  if (first_colon != colon)
    return -1; /* Unbracketed IPv6-style target is ambiguous. */

  *host_start = target_str;
  *host_end = colon;
  *port_str = colon + 1;
  return 0;
}

static int
parse_target (const char *target_str,
              char *host,
              size_t host_len,
              uint16_t *port)
{
  const char *host_start = NULL;
  const char *host_end = NULL;
  const char *port_str = NULL;

  if (!target_str || !host || host_len == 0 || !port)
    return -1;

  int rc
      = (target_str[0] == '[')
            ? parse_bracketed_host (
                  target_str, &host_start, &host_end, &port_str)
            : parse_plain_host (target_str, &host_start, &host_end, &port_str);
  if (rc < 0)
    return -1;

  size_t hlen = (size_t)(host_end - host_start);
  if (hlen >= host_len)
    return -1;

  memcpy (host, host_start, hlen);
  host[hlen] = '\0';

  if (*port_str == '\0' || host[0] == '\0')
    return -1;

  int parsed_port = 0;
  if (parse_strict_int (port_str, &parsed_port) < 0 || parsed_port <= 0
      || parsed_port > UINT16_MAX)
    return -1;

  *port = (uint16_t)parsed_port;
  return 0;
}

static void
confirm_crash (H3Sec_Target_T target,
               const H3Sec_Config *config,
               const H3Sec_Scenario *s,
               H3Sec_Finding *f)
{
  int attempts = 0;
  int confirmed = 0;
  for (int r = 0; r < config->retries; r++)
    {
      H3Sec_Finding retry = H3Sec_run_scenario (target, s);
      if (retry.result == H3SEC_RESULT_UNEXPECTED)
        break;
      attempts++;
      if (retry.result == H3SEC_RESULT_CONN_RESET)
        confirmed++;
    }
  f->reproducible
      = (attempts == config->retries && confirmed == config->retries);
}

static int
setup_target (H3Sec_Target_T target, const H3Sec_Config *config)
{
  H3Sec_Target_set_tls_options (target, config->ca_file, config->insecure);

  fprintf (stdout, "[h3sec] connecting...\n");
  if (H3Sec_Target_connect (target, config->timeout_ms) < 0)
    {
      fprintf (stderr, "[h3sec] QUIC handshake failed\n");
      return -1;
    }
  fprintf (stdout, "[h3sec] quic handshake: OK\n");

  if (H3Sec_Target_h3_init (target) < 0)
    {
      fprintf (stderr, "[h3sec] HTTP/3 setup failed\n");
      return -1;
    }

  fprintf (stdout,
           "[h3sec] http/3 settings: OK (qpack_max_table: %lu, "
           "blocked_streams: %lu)\n",
           (unsigned long)H3Sec_Target_peer_qpack_max_table (target),
           (unsigned long)H3Sec_Target_peer_blocked_streams (target));

  if (H3Sec_Target_health_check (target) < 0)
    {
      fprintf (stderr, "[h3sec] health check failed\n");
      return -1;
    }
  fprintf (stdout, "[h3sec] health check: OK\n\n");

  return 0;
}

static int
resolve_scenarios (const H3Sec_Config *config,
                   const H3Sec_Scenario ***scenarios,
                   const H3Sec_Scenario **single,
                   size_t *scenario_count)
{
  if (config->scenario && strcmp (config->scenario, "all") != 0)
    {
      *single = H3Sec_get_scenario (config->scenario);
      if (!*single)
        {
          fprintf (stderr, "[h3sec] unknown scenario: %s\n", config->scenario);
          return -1;
        }
      *scenarios = single;
      *scenario_count = 1;
      return 0;
    }

  *scenarios = H3Sec_get_all_scenarios (scenario_count);
  return 0;
}

static H3Sec_Finding *
alloc_findings (Arena_T arena, size_t scenario_count)
{
  size_t bytes = scenario_count * sizeof (H3Sec_Finding);
  if (scenario_count != 0 && bytes / sizeof (H3Sec_Finding) != scenario_count)
    return NULL;

  if (bytes == 0)
    bytes = sizeof (H3Sec_Finding);

  H3Sec_Finding *findings = Arena_alloc (arena, bytes, __FILE__, __LINE__);
  if (!findings)
    fprintf (stderr, "[h3sec] out of memory allocating findings\n");

  return findings;
}

static void append_finding_note (H3Sec_Finding *finding, const char *note);

static void
postprocess_conn_reset_finding (H3Sec_Target_T target,
                                const H3Sec_Config *config,
                                const H3Sec_Scenario *s,
                                H3Sec_Finding *f)
{
  if (f->result != H3SEC_RESULT_CONN_RESET)
    return;

  if (config->retries > 0)
    confirm_crash (target, config, s, f);

  int crash_probe = H3Sec_detect_crash (target);
  if (crash_probe > 0)
    {
      f->reproducible = 1;
      append_finding_note (f, "Crash probe: target unavailable after reset");
      return;
    }

  if (crash_probe < 0)
    {
      append_finding_note (f, "Crash probe failed");
      return;
    }

  f->result = H3SEC_RESULT_CONN_DROPPED;
  append_finding_note (f, "Crash probe: target recovered after reset");
}

static int
run_scenarios (H3Sec_Target_T target,
               const H3Sec_Config *config,
               const H3Sec_Scenario **scenarios,
               size_t scenario_count,
               H3Sec_Finding *findings,
               size_t *finding_count_out)
{
  size_t finding_count = 0;
  int aborted = 0;

  for (size_t i = 0; i < scenario_count; i++)
    {
      const H3Sec_Scenario *s = scenarios[i];
      fprintf (stdout, "[%-4s] %-40s ", s->id, s->name);
      fflush (stdout);

      H3Sec_Finding f = H3Sec_run_scenario (target, s);
      postprocess_conn_reset_finding (target, config, s, &f);

      H3Sec_report_console_finding (&f);
      findings[finding_count++] = f;

      if (f.result != H3SEC_RESULT_UNEXPECTED)
        continue;

      aborted = 1;
      fprintf (
          stderr, "[h3sec] aborting: scenario %s failed unexpectedly\n", s->id);
      break;
    }

  *finding_count_out = finding_count;
  return aborted;
}

static void
append_finding_note (H3Sec_Finding *finding, const char *note)
{
  if (!finding || !note || note[0] == '\0')
    return;

  if (finding->detail[0] == '\0')
    {
      snprintf (finding->detail, sizeof (finding->detail), "%s", note);
      return;
    }

  size_t len = strlen (finding->detail);
  if (len >= sizeof (finding->detail) - 1)
    return;

  snprintf (
      finding->detail + len, sizeof (finding->detail) - len, " | %s", note);
}

static void
probe_scenario_memory_growth (H3Sec_Target_T target,
                              const H3Sec_Config *config,
                              const H3Sec_Scenario **scenarios,
                              size_t scenario_count,
                              H3Sec_Finding *findings,
                              size_t finding_count)
{
  if (!target || !config || !scenarios || !findings)
    return;

  if (!config->verbose || scenario_count != 1 || finding_count != 1)
    return;

  if (!scenarios[0] || findings[0].result != H3SEC_RESULT_PASS)
    return;

  int probe = H3Sec_detect_memory_growth (
      target, scenarios[0], H3SEC_MEMORY_GROWTH_PROBE_ITERS);
  if (probe == 1)
    append_finding_note (&findings[0],
                         "Latency-growth probe: increasing trend observed");
  else if (probe == 2)
    append_finding_note (&findings[0],
                         "Latency-growth probe: connection reset observed");
  else if (probe < 0)
    append_finding_note (&findings[0], "Latency-growth probe failed");
}

static void
build_report_path (const char *output_dir,
                   char *report_path,
                   size_t report_path_len)
{
  if (!output_dir || !report_path || report_path_len == 0)
    return;

  int written
      = snprintf (report_path, report_path_len, "%s/report.json", output_dir);
  if (written < 0 || (size_t)written >= report_path_len)
    report_path[0] = '\0';
}

static void
maybe_write_report (const H3Sec_Config *config,
                    const H3Sec_Finding *findings,
                    size_t finding_count)
{
  if (!config->output_dir)
    return;

  char report_path[H3SEC_MAX_REPORT_PATH_LEN] = { 0 };
  build_report_path (config->output_dir, report_path, sizeof (report_path));
  if (report_path[0] == '\0')
    {
      fprintf (stderr, "[h3sec] report path is invalid or too long\n");
      return;
    }

  if (H3Sec_report_json (report_path, config->host, findings, finding_count)
      < 0)
    fprintf (stderr, "[h3sec] failed to write report to %s\n", report_path);
  else
    fprintf (stdout, "[h3sec] report written to %s\n", report_path);
}

static int
run_scan (Arena_T arena, const H3Sec_Config *config)
{
  H3Sec_Target_T target = H3Sec_Target_new (arena, config->host, config->port);
  if (!target)
    {
      fprintf (stderr, "[h3sec] failed to create target\n");
      return 1;
    }

  if (setup_target (target, config) < 0)
    {
      H3Sec_Target_close (target);
      return 1;
    }

  const H3Sec_Scenario **scenarios = NULL;
  const H3Sec_Scenario *single = NULL;
  size_t scenario_count = 0;
  if (resolve_scenarios (config, &scenarios, &single, &scenario_count) < 0)
    {
      H3Sec_Target_close (target);
      return 1;
    }

  H3Sec_Finding *findings = alloc_findings (arena, scenario_count);
  if (!findings)
    {
      H3Sec_Target_close (target);
      return 1;
    }

  size_t finding_count = 0;
  int aborted = run_scenarios (
      target, config, scenarios, scenario_count, findings, &finding_count);
  probe_scenario_memory_growth (
      target, config, scenarios, scenario_count, findings, finding_count);

  fputc ('\n', stdout);
  H3Sec_report_console_summary (findings, finding_count);
  maybe_write_report (config, findings, finding_count);

  H3Sec_Target_close (target);
  return aborted ? 1 : 0;
}

static int
parse_target_option (const char *value,
                     H3Sec_Config *config,
                     char *host,
                     size_t host_len,
                     uint16_t *port)
{
  if (parse_target (value, host, host_len, port) < 0)
    {
      fprintf (stderr, "Invalid target: %s (expected host:port)\n", value);
      return 1;
    }

  config->host = host;
  config->port = *port;
  return 0;
}

static int
parse_timeout_option (const char *value, H3Sec_Config *config)
{
  int timeout_ms = 0;
  if (parse_strict_int (value, &timeout_ms) < 0 || timeout_ms <= 0)
    {
      fprintf (stderr, "Invalid timeout: %s\n", value);
      return 1;
    }

  config->timeout_ms = timeout_ms;
  return 0;
}

static int
parse_retries_option (const char *value, H3Sec_Config *config)
{
  int retries = 0;
  if (parse_strict_int (value, &retries) < 0)
    {
      fprintf (stderr, "Invalid retries: %s\n", value);
      return 1;
    }

  if (retries < 0)
    retries = 0;

  if (retries > H3SEC_MAX_RETRIES)
    {
      fprintf (stderr, "Retries capped at %d\n", H3SEC_MAX_RETRIES);
      retries = H3SEC_MAX_RETRIES;
    }

  config->retries = retries;
  return 0;
}

static int
handle_option (int opt,
               const char *optarg,
               const char *prog,
               H3Sec_Config *config,
               int *list_mode,
               char *host,
               size_t host_len,
               uint16_t *port)
{
  switch (opt)
    {
    case 't':
      return parse_target_option (optarg, config, host, host_len, port);
    case 's':
      config->scenario = optarg;
      return 0;
    case 'T':
      return parse_timeout_option (optarg, config);
    case 'r':
      return parse_retries_option (optarg, config);
    case 'o':
      config->output_dir = optarg;
      return 0;
    case 'c':
      config->ca_file = optarg;
      return 0;
    case 'k':
      config->insecure = 1;
      return 0;
    case 'v':
      config->verbose = 1;
      return 0;
    case 'l':
      *list_mode = 1;
      return 0;
    case 'h':
      print_usage (prog);
      return H3SEC_PARSE_RC_HELP;
    default:
      print_usage (prog);
      return 1;
    }
}

static int
parse_args (int argc,
            char **argv,
            H3Sec_Config *config,
            int *list_mode,
            char *host,
            size_t host_len,
            uint16_t *port)
{
  static struct option long_opts[] = {
    { "target", required_argument, NULL, 't' },
    { "scenario", required_argument, NULL, 's' },
    { "timeout", required_argument, NULL, 'T' },
    { "retries", required_argument, NULL, 'r' },
    { "output", required_argument, NULL, 'o' },
    { "ca", required_argument, NULL, 'c' },
    { "insecure", no_argument, NULL, 'k' },
    { "verbose", no_argument, NULL, 'v' },
    { "list", no_argument, NULL, 'l' },
    { "help", no_argument, NULL, 'h' },
    { NULL, 0, NULL, 0 },
  };

  int opt = 0;
  while ((opt = getopt_long (argc, argv, "t:s:T:r:o:c:kvlh", long_opts, NULL))
         != -1)
    {
      int option_rc = handle_option (
          opt, optarg, argv[0], config, list_mode, host, host_len, port);
      if (option_rc != 0)
        return option_rc;
    }

  return 0;
}

int
main (int argc, char **argv)
{
  H3Sec_Config config;
  H3Sec_Config_defaults (&config);

  int list_mode = 0;
  char host[H3SEC_MAX_HOST_LEN] = { 0 };
  uint16_t port = H3SEC_DEFAULT_PORT;
  int parse_rc = parse_args (
      argc, argv, &config, &list_mode, host, sizeof (host), &port);
  if (parse_rc == H3SEC_PARSE_RC_HELP)
    return 0;
  if (parse_rc != 0)
    return parse_rc;

  if (list_mode)
    {
      list_scenarios ();
      return 0;
    }

  if (!config.host)
    {
      fprintf (stderr, "Error: --target is required\n\n");
      print_usage (argv[0]);
      return 1;
    }

  fprintf (stdout, "[h3sec] target: %s:%u\n", config.host, config.port);

  Arena_T arena = Arena_new ();
  int rc = run_scan (arena, &config);
  Arena_dispose (&arena);
  return rc;
}
