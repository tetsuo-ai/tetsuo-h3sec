/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "dns/SocketDNSConfig.h"
#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>


#define MAX_CONFIG_SIZE (1024 * 1024)


static const char *
skip_whitespace (const char *s)
{
  while (*s && (*s == ' ' || *s == '\t'))
    s++;
  return s;
}


static char *
next_token (char **line)
{
  char *start;
  char *p;

  p = (char *)skip_whitespace (*line);
  if (*p == '\0' || *p == '#' || *p == ';')
    return NULL;

  start = p;

  while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '#' && *p != ';')
    p++;

  if (*p)
    {
      *p = '\0';
      p++;
    }

  *line = p;
  return start;
}


static int
detect_address_family (const char *address)
{
  struct in_addr addr4;
  struct in6_addr addr6;

  if (inet_pton (AF_INET, address, &addr4) == 1)
    return AF_INET;
  if (inet_pton (AF_INET6, address, &addr6) == 1)
    return AF_INET6;
  return 0;
}


static int
parse_int_option (const char *value_str,
                  int min_val,
                  int max_val,
                  int *out_value)
{
  char *endptr;
  long value;

  errno = 0;
  value = strtol (value_str, &endptr, 10);


  if (errno != 0 || endptr == value_str || *endptr != '\0' || value < INT_MIN
      || value > INT_MAX)
    {
      return 0;
    }


  if (value < min_val)
    value = min_val;
  if (value > max_val)
    value = max_val;

  *out_value = (int)value;
  return 1;
}


static void
parse_options (SocketDNSConfig_T *config, char *line)
{
  char *token;
  char *colon;

  while ((token = next_token (&line)) != NULL)
    {
      colon = strchr (token, ':');

      if (colon)
        {
          *colon = '\0';

          if (strcmp (token, "timeout") == 0)
            parse_int_option (
                colon + 1, 1, DNS_CONFIG_MAX_TIMEOUT, &config->timeout_secs);
          else if (strcmp (token, "attempts") == 0)
            parse_int_option (
                colon + 1, 1, DNS_CONFIG_MAX_ATTEMPTS, &config->attempts);
          else if (strcmp (token, "ndots") == 0)
            parse_int_option (
                colon + 1, 0, DNS_CONFIG_MAX_NDOTS, &config->ndots);
        }
      else
        {
          if (strcmp (token, "rotate") == 0)
            config->opts |= DNS_CONFIG_OPT_ROTATE;
          else if (strcmp (token, "edns0") == 0)
            config->opts |= DNS_CONFIG_OPT_EDNS0;
          else if (strcmp (token, "use-vc") == 0)
            config->opts |= DNS_CONFIG_OPT_USE_VC;
          else if (strcmp (token, "trust-ad") == 0)
            config->opts |= DNS_CONFIG_OPT_TRUST_AD;
          else if (strcmp (token, "no-aaaa") == 0)
            config->opts |= DNS_CONFIG_OPT_NO_AAAA;
        }
    }
}


static void
parse_line (SocketDNSConfig_T *config, char *line)
{
  char *keyword;
  char *token;
  size_t len;

  len = strlen (line);
  if (len > 0 && line[len - 1] == '\n')
    line[len - 1] = '\0';

  keyword = next_token (&line);
  if (keyword == NULL)
    return;

  if (strcmp (keyword, "nameserver") == 0)
    {
      token = next_token (&line);
      if (token)
        SocketDNSConfig_add_nameserver (config, token);
    }
  else if (strcmp (keyword, "search") == 0)
    {
      config->search_count = 0;
      while ((token = next_token (&line)) != NULL)
        {
          SocketDNSConfig_add_search (config, token);
        }
    }
  else if (strcmp (keyword, "domain") == 0)
    {
      token = next_token (&line);
      if (token)
        {
          config->search_count = 0;
          SocketDNSConfig_add_search (config, token);
          strncpy (config->local_domain, token, DNS_CONFIG_MAX_DOMAIN_LEN);
          config->local_domain[DNS_CONFIG_MAX_DOMAIN_LEN] = '\0';
        }
    }
  else if (strcmp (keyword, "options") == 0)
    {
      parse_options (config, line);
    }
}

void
SocketDNSConfig_init (SocketDNSConfig_T *config)
{
  assert (config != NULL);

  memset (config, 0, sizeof (*config));
  config->timeout_secs = DNS_CONFIG_DEFAULT_TIMEOUT;
  config->attempts = DNS_CONFIG_DEFAULT_ATTEMPTS;
  config->ndots = DNS_CONFIG_DEFAULT_NDOTS;
}

int
SocketDNSConfig_load (SocketDNSConfig_T *config)
{
  return SocketDNSConfig_load_file (config, DNS_CONFIG_DEFAULT_PATH);
}

int
SocketDNSConfig_load_file (SocketDNSConfig_T *config, const char *path)
{
  FILE *fp;
  char line[DNS_CONFIG_MAX_LINE_LEN];

  assert (config != NULL);
  assert (path != NULL);

  SocketDNSConfig_init (config);

  fp = fopen (path, "r");
  if (fp == NULL)
    {
      SocketDNSConfig_add_nameserver (config, DNS_CONFIG_FALLBACK_NAMESERVER);
      return -1;
    }

  while (fgets (line, sizeof (line), fp) != NULL)
    {
      parse_line (config, line);
    }

  fclose (fp);

  if (config->nameserver_count == 0)
    {
      SocketDNSConfig_add_nameserver (config, DNS_CONFIG_FALLBACK_NAMESERVER);
    }

  return 0;
}

int
SocketDNSConfig_parse (SocketDNSConfig_T *config, const char *content)
{
  char *copy;
  char *line;
  char *saveptr;
  size_t len;

  assert (config != NULL);
  assert (content != NULL);

  SocketDNSConfig_init (config);

  len = strlen (content);


  if (len > MAX_CONFIG_SIZE)
    return -1;

  copy = malloc (len + 1);
  if (copy == NULL)
    return -1;

  memcpy (copy, content, len + 1);

  line = strtok_r (copy, "\n", &saveptr);
  while (line != NULL)
    {
      parse_line (config, line);
      line = strtok_r (NULL, "\n", &saveptr);
    }

  free (copy);

  if (config->nameserver_count == 0)
    {
      SocketDNSConfig_add_nameserver (config, DNS_CONFIG_FALLBACK_NAMESERVER);
    }

  return 0;
}

int
SocketDNSConfig_add_nameserver (SocketDNSConfig_T *config, const char *address)
{
  int family;
  size_t len;

  assert (config != NULL);
  assert (address != NULL);

  if (config->nameserver_count >= DNS_CONFIG_MAX_NAMESERVERS)
    return -1;

  family = detect_address_family (address);
  if (family == 0)
    return -1;

  len = strlen (address);
  if (len >= sizeof (config->nameservers[0].address))
    return -1;

  strncpy (config->nameservers[config->nameserver_count].address,
           address,
           sizeof (config->nameservers[0].address) - 1);
  config->nameservers[config->nameserver_count]
      .address[sizeof (config->nameservers[0].address) - 1]
      = '\0';
  config->nameservers[config->nameserver_count].family = family;
  config->nameserver_count++;

  return 0;
}


static int
is_valid_domain_name (const char *domain)
{
  const char *p;

  if (domain == NULL || *domain == '\0')
    return 0;

  for (p = domain; *p != '\0'; p++)
    {
      if (!isalnum ((unsigned char)*p) && *p != '-' && *p != '.')
        return 0;


      if (iscntrl ((unsigned char)*p))
        return 0;
    }


  if (domain[0] == '.' || domain[0] == '-')
    return 0;


  if (p > domain && (*(p - 1) == '.' || *(p - 1) == '-'))
    return 0;

  return 1;
}

int
SocketDNSConfig_add_search (SocketDNSConfig_T *config, const char *domain)
{
  size_t len;

  assert (config != NULL);
  assert (domain != NULL);

  if (config->search_count >= DNS_CONFIG_MAX_SEARCH_DOMAINS)
    return -1;

  len = strlen (domain);
  if (len == 0 || len > DNS_CONFIG_MAX_DOMAIN_LEN)
    return -1;


  if (!is_valid_domain_name (domain))
    return -1;

  strncpy (
      config->search[config->search_count], domain, DNS_CONFIG_MAX_DOMAIN_LEN);
  config->search[config->search_count][DNS_CONFIG_MAX_DOMAIN_LEN] = '\0';
  config->search_count++;

  return 0;
}

int
SocketDNSConfig_has_rotate (const SocketDNSConfig_T *config)
{
  assert (config != NULL);
  return (config->opts & DNS_CONFIG_OPT_ROTATE) != 0;
}

int
SocketDNSConfig_has_edns0 (const SocketDNSConfig_T *config)
{
  assert (config != NULL);
  return (config->opts & DNS_CONFIG_OPT_EDNS0) != 0;
}

int
SocketDNSConfig_use_tcp (const SocketDNSConfig_T *config)
{
  assert (config != NULL);
  return (config->opts & DNS_CONFIG_OPT_USE_VC) != 0;
}

const char *
SocketDNSConfig_local_domain (const SocketDNSConfig_T *config)
{
  assert (config != NULL);

  if (config->local_domain[0] != '\0')
    return config->local_domain;

  if (config->search_count > 0)
    return config->search[0];

  return "";
}

#ifndef NDEBUG
void
SocketDNSConfig_dump (const SocketDNSConfig_T *config)
{
  int i;

  assert (config != NULL);

  fprintf (stderr, "DNS Configuration:\n");
  fprintf (stderr, "  Nameservers (%d):\n", config->nameserver_count);
  for (i = 0; i < config->nameserver_count; i++)
    {
      fprintf (stderr,
               "    [%d] %s (IPv%d)\n",
               i,
               config->nameservers[i].address,
               config->nameservers[i].family == AF_INET6 ? 6 : 4);
    }

  fprintf (stderr, "  Search domains (%d):\n", config->search_count);
  for (i = 0; i < config->search_count; i++)
    {
      fprintf (stderr, "    [%d] %s\n", i, config->search[i]);
    }

  fprintf (stderr, "  Options:\n");
  fprintf (stderr, "    timeout: %d seconds\n", config->timeout_secs);
  fprintf (stderr, "    attempts: %d\n", config->attempts);
  fprintf (stderr, "    ndots: %d\n", config->ndots);
  fprintf (stderr,
           "    rotate: %s\n",
           SocketDNSConfig_has_rotate (config) ? "yes" : "no");
  fprintf (stderr,
           "    edns0: %s\n",
           SocketDNSConfig_has_edns0 (config) ? "yes" : "no");
  fprintf (stderr,
           "    use-vc (TCP): %s\n",
           SocketDNSConfig_use_tcp (config) ? "yes" : "no");

  if (config->local_domain[0] != '\0')
    fprintf (stderr, "  Local domain: %s\n", config->local_domain);
}
#endif
