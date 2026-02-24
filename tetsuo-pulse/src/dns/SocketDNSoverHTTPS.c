/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "dns/SocketDNSoverHTTPS.h"

#if SOCKET_HAS_TLS

#include <assert.h>
#include <errno.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "core/Arena.h"
#include "core/SocketCrypto.h"
#include "core/SocketUtil.h"
#include "dns/SocketDNSWire.h"
#include "http/SocketHTTPClient.h"

#undef T
#define T SocketDNSoverHTTPS_T


#define DOH_MAX_MESSAGE_SIZE SOCKET_DNS_MAX_MESSAGE_SIZE


#define DOH_MAX_URL_LENGTH 2048


#define DOH_MAX_GET_QUERY_SIZE 512


#define ASCII_SPACE 0x20


#define ASCII_DEL 0x7F


static const struct
{
  const char *name;
  const char *url;
} well_known_servers[]
    = { { "google", "https://dns.google/dns-query" },
        { "cloudflare", "https://cloudflare-dns.com/dns-query" },
        { "quad9", "https://dns.quad9.net/dns-query" },
        { "nextdns", "https://dns.nextdns.io" },
        { NULL, NULL } };


struct ServerConfig
{
  char url[DOH_MAX_SERVER_URL_LENGTH];
  SocketDNSoverHTTPS_Method method;
  int prefer_http2;
  int timeout_ms;
};


struct SocketDNSoverHTTPS_Query
{
  uint16_t id;
  unsigned char *query_copy;
  size_t query_len;
  int64_t sent_time_ms;
  int cancelled;
  int completed;
  int error;
  SocketDNSoverHTTPS_Callback callback;
  void *userdata;


  unsigned char *response;
  size_t response_len;

  struct SocketDNSoverHTTPS_Query *next;
  struct SocketDNSoverHTTPS_Query *prev;
};


struct T
{
  Arena_T arena;


  SocketHTTPClient_T http_client;


  struct ServerConfig servers[DOH_MAX_SERVERS];
  int server_count;
  int current_server;


  struct SocketDNSoverHTTPS_Query *pending_head;
  struct SocketDNSoverHTTPS_Query *pending_tail;
  int pending_count;


  SocketDNSoverHTTPS_Stats stats;
};

const Except_T SocketDNSoverHTTPS_Failed
    = { &SocketDNSoverHTTPS_Failed, "DNS-over-HTTPS operation failed" };


static size_t
base64url_encode (const unsigned char *input,
                  size_t input_len,
                  char *output,
                  size_t output_size)
{
  ssize_t len
      = SocketCrypto_base64_encode (input, input_len, output, output_size);
  if (len < 0)
    return 0;


  for (size_t i = 0; i < (size_t)len; i++)
    {
      if (output[i] == '+')
        output[i] = '-';
      else if (output[i] == '/')
        output[i] = '_';
    }


  while (len > 0 && output[len - 1] == '=')
    len--;

  output[len] = '\0';
  return (size_t)len;
}


static uint16_t
extract_query_id (const unsigned char *query, size_t len)
{
  if (len < 2)
    return 0;
  return (uint16_t)((query[0] << 8) | query[1]);
}


static int
rcode_to_error (int rcode)
{
  switch (rcode)
    {
    case DNS_RCODE_NOERROR:
      return DOH_ERROR_SUCCESS;
    case DNS_RCODE_FORMERR:
      return DOH_ERROR_FORMERR;
    case DNS_RCODE_SERVFAIL:
      return DOH_ERROR_SERVFAIL;
    case DNS_RCODE_NXDOMAIN:
      return DOH_ERROR_NXDOMAIN;
    case DNS_RCODE_REFUSED:
      return DOH_ERROR_REFUSED;
    default:
      return DOH_ERROR_INVALID;
    }
}


static void
add_pending_query (T transport, struct SocketDNSoverHTTPS_Query *q)
{
  q->next = NULL;
  q->prev = transport->pending_tail;

  if (transport->pending_tail)
    transport->pending_tail->next = q;
  else
    transport->pending_head = q;

  transport->pending_tail = q;
  transport->pending_count++;
}


static void
remove_pending_query (T transport, struct SocketDNSoverHTTPS_Query *q)
{
  if (q->prev)
    q->prev->next = q->next;
  else
    transport->pending_head = q->next;

  if (q->next)
    q->next->prev = q->prev;
  else
    transport->pending_tail = q->prev;

  transport->pending_count--;
}

T
SocketDNSoverHTTPS_new (Arena_T arena)
{
  T transport;

  assert (arena);

  transport = ALLOC (arena, sizeof (*transport));
  memset (transport, 0, sizeof (*transport));

  transport->arena = arena;


  SocketHTTPClient_Config config;
  SocketHTTPClient_config_defaults (&config);
  config.max_version = HTTP_VERSION_2;
  config.enable_connection_pool = 1;
  config.max_connections_per_host = 2;
  config.request_timeout_ms = DOH_QUERY_TIMEOUT_MS;
  config.connect_timeout_ms = DOH_CONNECT_TIMEOUT_MS;

  transport->http_client = SocketHTTPClient_new (&config);
  if (!transport->http_client)
    RAISE (SocketDNSoverHTTPS_Failed);

  return transport;
}

void
SocketDNSoverHTTPS_free (T *transport)
{
  if (!transport || !*transport)
    return;

  T t = *transport;


  struct SocketDNSoverHTTPS_Query *q = t->pending_head;
  while (q)
    {
      struct SocketDNSoverHTTPS_Query *next = q->next;
      if (!q->completed && q->callback)
        {
          q->callback ((SocketDNSoverHTTPS_Query_T)q,
                       NULL,
                       0,
                       DOH_ERROR_CANCELLED,
                       q->userdata);
        }
      q = next;
    }


  if (t->http_client)
    SocketHTTPClient_free (&t->http_client);

  *transport = NULL;
}

int
SocketDNSoverHTTPS_configure (T transport,
                              const SocketDNSoverHTTPS_Config *config)
{
  assert (transport);
  assert (config);
  assert (config->url);

  if (transport->server_count >= DOH_MAX_SERVERS)
    return -1;

  struct ServerConfig *s = &transport->servers[transport->server_count];

  size_t url_len = strlen (config->url);
  if (url_len >= sizeof (s->url))
    return -1;


  if (strncmp (config->url, "https://", 8) != 0)
    return -1;


  for (size_t i = 0; i < url_len; i++)
    {
      unsigned char c = (unsigned char)config->url[i];
      if (c < ASCII_SPACE || c == ASCII_DEL)
        return -1;
    }

  memcpy (s->url, config->url, url_len + 1);
  s->method = config->method;
  s->prefer_http2 = config->prefer_http2 ? 1 : 0;
  s->timeout_ms
      = config->timeout_ms > 0 ? config->timeout_ms : DOH_QUERY_TIMEOUT_MS;

  transport->server_count++;
  return 0;
}

int
SocketDNSoverHTTPS_add_server (T transport, const char *server_name)
{
  assert (transport);
  assert (server_name);

  for (int i = 0; well_known_servers[i].name; i++)
    {
      if (strcasecmp (server_name, well_known_servers[i].name) == 0)
        {
          SocketDNSoverHTTPS_Config cfg
              = { .url = well_known_servers[i].url,
                  .method = DOH_METHOD_POST,
                  .prefer_http2 = 1,
                  .timeout_ms = DOH_QUERY_TIMEOUT_MS };
          return SocketDNSoverHTTPS_configure (transport, &cfg);
        }
    }

  return -1;
}

void
SocketDNSoverHTTPS_clear_servers (T transport)
{
  assert (transport);
  transport->server_count = 0;
  transport->current_server = 0;
}

int
SocketDNSoverHTTPS_server_count (T transport)
{
  assert (transport);
  return transport->server_count;
}


static int
doh_build_get_request (T transport,
                       const unsigned char *query,
                       size_t len,
                       struct ServerConfig *server,
                       char **url_out,
                       int *error_out)
{
  assert (transport);
  assert (query);
  assert (server);
  assert (url_out);
  assert (error_out);


  if (len > DOH_MAX_GET_QUERY_SIZE)
    {
      *error_out = DOH_ERROR_INVALID;
      return -1;
    }


  size_t b64_size = SocketCrypto_base64_encoded_size (len);
  char *b64 = ALLOC (transport->arena, b64_size);
  size_t b64_len = base64url_encode (query, len, b64, b64_size);

  if (b64_len == 0)
    {
      *error_out = DOH_ERROR_INVALID;
      return -1;
    }


  char *url = ALLOC (transport->arena, DOH_MAX_URL_LENGTH);
  int url_len
      = snprintf (url, DOH_MAX_URL_LENGTH, "%s?dns=%s", server->url, b64);

  if (url_len < 0 || url_len >= DOH_MAX_URL_LENGTH)
    {
      *error_out = DOH_ERROR_INVALID;
      return -1;
    }

  *url_out = url;
  return 0;
}


static const struct
{
  const Except_T *exception;
  int error_code;
} http_exception_map[]
    = { { &SocketHTTPClient_Failed, DOH_ERROR_HTTP },
        { &SocketHTTPClient_DNSFailed, DOH_ERROR_NETWORK },
        { &SocketHTTPClient_ConnectFailed, DOH_ERROR_NETWORK },
        { &SocketHTTPClient_TLSFailed, DOH_ERROR_TLS },
        { &SocketHTTPClient_Timeout, DOH_ERROR_TIMEOUT },
        { NULL, 0 } };


static int
map_http_exception_to_error (volatile const Except_Frame *frame)
{
  for (int i = 0; http_exception_map[i].exception != NULL; i++)
    {
      if (frame->exception == http_exception_map[i].exception)
        return http_exception_map[i].error_code;
    }
  return DOH_ERROR_NETWORK;
}


static int
doh_execute_request (T transport,
                     struct ServerConfig *server,
                     const unsigned char *query,
                     size_t len,
                     SocketHTTPClient_Response *response,
                     int *error_out)
{
  assert (transport);
  assert (server);
  assert (query);
  assert (response);
  assert (error_out);

  volatile int request_ok = 0;
  volatile int http_error = DOH_ERROR_NETWORK;

  TRY
  {
    int ret;

    if (server->method == DOH_METHOD_GET)
      {
        char *url = NULL;
        int build_err = DOH_ERROR_SUCCESS;

        if (doh_build_get_request (
                transport, query, len, server, &url, &build_err)
            != 0)
          {
            http_error = build_err;
            request_ok = 0;
          }
        else
          {
            ret = SocketHTTPClient_get (transport->http_client, url, response);
            request_ok = (ret == 0) ? 1 : 0;
          }
      }
    else
      {
        ret = SocketHTTPClient_post (transport->http_client,
                                     server->url,
                                     "application/dns-message",
                                     query,
                                     len,
                                     response);
        request_ok = (ret == 0) ? 1 : 0;
      }
  }
  ELSE
  {
    request_ok = 0;
    http_error = map_http_exception_to_error (&Except_frame);
  }
  END_TRY;

  if (!request_ok)
    {
      *error_out = http_error;
      return -1;
    }

  return 0;
}


static int
doh_validate_response (const SocketHTTPClient_Response *response,
                       uint16_t expected_id,
                       int *error_out)
{
  assert (response);
  assert (error_out);
  (void)expected_id;


  if (response->status_code != HTTP_STATUS_OK)
    {
      *error_out = DOH_ERROR_HTTP;
      return -1;
    }


  const char *ct = SocketHTTP_Headers_get_n (
      response->headers, "Content-Type", STRLEN_LIT ("Content-Type"));
  if (!ct || strstr (ct, "application/dns-message") == NULL)
    {
      *error_out = DOH_ERROR_CONTENT_TYPE;
      return -1;
    }


  if (response->body_len < DNS_HEADER_SIZE)
    {
      *error_out = DOH_ERROR_INVALID;
      return -1;
    }


  if (response->body_len > DOH_MAX_MESSAGE_SIZE)
    {
      *error_out = DOH_ERROR_INVALID;
      return -1;
    }


  SocketDNS_Header hdr;
  if (SocketDNS_header_decode (response->body, response->body_len, &hdr) != 0)
    {
      *error_out = DOH_ERROR_INVALID;
      return -1;
    }


  *error_out = rcode_to_error (hdr.rcode);
  return 0;
}


static int
validate_query_request (T transport, SocketDNSoverHTTPS_Callback callback)
{
  assert (transport);
  assert (callback);

  if (callback == NULL)
    return DOH_ERROR_INVALID;

  if (transport->server_count == 0)
    return DOH_ERROR_NO_SERVER;

  if (transport->pending_count >= DOH_MAX_PENDING_QUERIES)
    return DOH_ERROR_NETWORK;

  return DOH_ERROR_SUCCESS;
}


static struct SocketDNSoverHTTPS_Query *
allocate_query_structure (T transport,
                          const unsigned char *query,
                          size_t len,
                          SocketDNSoverHTTPS_Callback callback,
                          void *userdata)
{
  assert (transport);
  assert (query);
  assert (callback);

  struct SocketDNSoverHTTPS_Query *q = ALLOC (transport->arena, sizeof (*q));
  memset (q, 0, sizeof (*q));

  q->id = extract_query_id (query, len);
  q->callback = callback;
  q->userdata = userdata;
  q->sent_time_ms = Socket_get_monotonic_ms ();
  q->cancelled = 0;
  q->completed = 0;
  q->error = DOH_ERROR_SUCCESS;


  q->query_copy = ALLOC (transport->arena, len);
  memcpy (q->query_copy, query, len);
  q->query_len = len;

  return q;
}


static void
copy_response_data (T transport,
                    struct SocketDNSoverHTTPS_Query *q,
                    const SocketHTTPClient_Response *response,
                    int error)
{
  assert (transport);
  assert (q);
  assert (response);

  q->response = ALLOC (transport->arena, response->body_len);
  memcpy (q->response, response->body, response->body_len);
  q->response_len = response->body_len;
  q->completed = 1;
  q->error = error;
}


static void
update_query_stats (T transport,
                    size_t query_len,
                    size_t response_len,
                    int error)
{
  assert (transport);

  transport->stats.queries_sent++;
  transport->stats.bytes_sent += query_len;
  transport->stats.bytes_received += response_len;

  if (error == DOH_ERROR_SUCCESS)
    transport->stats.queries_completed++;
  else
    transport->stats.queries_failed++;
}

SocketDNSoverHTTPS_Query_T
SocketDNSoverHTTPS_query (T transport,
                          const unsigned char *query,
                          size_t len,
                          SocketDNSoverHTTPS_Callback callback,
                          void *userdata)
{
  assert (transport);
  assert (query);
  assert (len >= DNS_HEADER_SIZE);
  assert (callback);


  if (len > DOH_MAX_MESSAGE_SIZE)
    {
      callback (NULL, NULL, 0, DOH_ERROR_INVALID, userdata);
      return NULL;
    }


  int validation_error = validate_query_request (transport, callback);
  if (validation_error != DOH_ERROR_SUCCESS)
    {
      callback (NULL, NULL, 0, validation_error, userdata);
      return NULL;
    }


  struct SocketDNSoverHTTPS_Query *q
      = allocate_query_structure (transport, query, len, callback, userdata);


  struct ServerConfig *server = &transport->servers[transport->current_server];


  SocketHTTPClient_Response response = { 0 };
  int exec_error = DOH_ERROR_SUCCESS;

  if (doh_execute_request (
          transport, server, query, len, &response, &exec_error)
      != 0)
    {
      callback ((SocketDNSoverHTTPS_Query_T)q, NULL, 0, exec_error, userdata);
      SocketHTTPClient_Response_free (&response);
      return NULL;
    }


  int validate_error = DOH_ERROR_SUCCESS;

  if (doh_validate_response (&response, q->id, &validate_error) != 0)
    {
      callback (
          (SocketDNSoverHTTPS_Query_T)q, NULL, 0, validate_error, userdata);
      SocketHTTPClient_Response_free (&response);
      transport->stats.queries_sent++;
      transport->stats.queries_failed++;
      return NULL;
    }


  copy_response_data (transport, q, &response, validate_error);


  update_query_stats (transport, len, response.body_len, validate_error);


  callback ((SocketDNSoverHTTPS_Query_T)q,
            q->response,
            q->response_len,
            q->error,
            userdata);

  SocketHTTPClient_Response_free (&response);

  return (SocketDNSoverHTTPS_Query_T)q;
}

int
SocketDNSoverHTTPS_cancel (T transport, SocketDNSoverHTTPS_Query_T query)
{
  assert (transport);
  (void)transport;

  if (!query)
    return -1;

  struct SocketDNSoverHTTPS_Query *q = (struct SocketDNSoverHTTPS_Query *)query;


  q->cancelled = 1;
  return 0;
}

uint16_t
SocketDNSoverHTTPS_query_id (SocketDNSoverHTTPS_Query_T query)
{
  if (!query)
    return 0;

  struct SocketDNSoverHTTPS_Query *q = (struct SocketDNSoverHTTPS_Query *)query;
  return q->id;
}

int
SocketDNSoverHTTPS_process (T transport, int timeout_ms)
{
  assert (transport);
  (void)transport;
  (void)timeout_ms;


  return 0;
}

int
SocketDNSoverHTTPS_pending_count (T transport)
{
  assert (transport);
  (void)transport;

  return 0;
}

void
SocketDNSoverHTTPS_stats (T transport, SocketDNSoverHTTPS_Stats *stats)
{
  assert (transport);
  assert (stats);
  *stats = transport->stats;
}

const char *
SocketDNSoverHTTPS_strerror (int error)
{
  switch (error)
    {
    case DOH_ERROR_SUCCESS:
      return "Success";
    case DOH_ERROR_TIMEOUT:
      return "Query timeout";
    case DOH_ERROR_CANCELLED:
      return "Query cancelled";
    case DOH_ERROR_NETWORK:
      return "Network error";
    case DOH_ERROR_TLS:
      return "TLS error";
    case DOH_ERROR_HTTP:
      return "HTTP error";
    case DOH_ERROR_INVALID:
      return "Invalid response";
    case DOH_ERROR_NO_SERVER:
      return "No server configured";
    case DOH_ERROR_CONTENT_TYPE:
      return "Invalid Content-Type";
    case DOH_ERROR_FORMERR:
      return "Format error (FORMERR)";
    case DOH_ERROR_SERVFAIL:
      return "Server failure (SERVFAIL)";
    case DOH_ERROR_NXDOMAIN:
      return "Domain not found (NXDOMAIN)";
    case DOH_ERROR_REFUSED:
      return "Query refused (REFUSED)";
    default:
      return "Unknown error";
    }
}

#endif
