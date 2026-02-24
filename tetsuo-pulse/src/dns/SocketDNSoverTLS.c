/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "dns/SocketDNSoverTLS.h"

#if SOCKET_HAS_TLS

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "core/Arena.h"
#include "core/SocketUtil.h"
#include "dns/SocketDNSWire.h"
#include "socket/Socket.h"
#include "socket/SocketCommon-private.h"
#include "tls/SocketTLS.h"
#include "tls/SocketTLSContext.h"

#undef T
#define T SocketDNSoverTLS_T


#define DOT_MAX_MESSAGE_SIZE SOCKET_DNS_MAX_MESSAGE_SIZE


#define DOT_SESSION_CACHE_MAX SOCKET_DOT_SESSION_CACHE_MAX


#define DOT_SESSION_CACHE_TTL SOCKET_DOT_SESSION_CACHE_TTL


#define DOT_RECV_BUFFER_SIZE SOCKET_DEFAULT_BUFFER_SIZE


#define DOT_MAX_TOTAL_QUERY_BYTES (10 * 1024 * 1024)


#define DOT_SERVER_ADDRESS_SIZE 64


#define DOT_SERVER_NAME_SIZE 256


#define DOT_SPKI_PIN_SIZE 64


static const struct
{
  const char *name;
  const char *address;
  const char *server_name;
  int is_ipv6;
} well_known_servers[]
    = { { "google", "8.8.8.8", "dns.google", 0 },
        { "google-v6", "2001:4860:4860::8888", "dns.google", 1 },
        { "cloudflare", "1.1.1.1", "cloudflare-dns.com", 0 },
        { "cloudflare-v6", "2606:4700:4700::1111", "cloudflare-dns.com", 1 },
        { "quad9", "9.9.9.9", "dns.quad9.net", 0 },
        { "quad9-v6", "2620:fe::fe", "dns.quad9.net", 1 },
        { NULL, NULL, NULL, 0 } };


struct ServerConfig
{
  char address[DOT_SERVER_ADDRESS_SIZE];
  int port;
  char server_name[DOT_SERVER_NAME_SIZE];
  SocketDNSoverTLS_Mode mode;
  char spki_pin[DOT_SPKI_PIN_SIZE];
  char spki_pin_backup[DOT_SPKI_PIN_SIZE];
  int family;
};


typedef enum
{
  CONN_STATE_DISCONNECTED = 0,
  CONN_STATE_CONNECTING,
  CONN_STATE_HANDSHAKING,
  CONN_STATE_CONNECTED,
  CONN_STATE_ERROR
} ConnectionState;


struct Connection
{
  Socket_T socket;
  SocketTLSContext_T tls_ctx;
  ConnectionState state;
  int64_t connect_start_ms;
  int64_t last_activity_ms;
  int server_index;


  unsigned char len_buf[2];
  size_t len_received;
  size_t msg_len;
  unsigned char *recv_buf;
  size_t recv_len;
  size_t recv_alloc;


  unsigned char *send_buf;
  size_t send_len;
  size_t send_offset;
};


struct SocketDNSoverTLS_Query
{
  uint16_t id;
  unsigned char *query;
  size_t query_len;
  int64_t sent_time_ms;
  int cancelled;
  int completed;
  SocketDNSoverTLS_Callback callback;
  void *userdata;
  struct SocketDNSoverTLS_Query *next;
  struct SocketDNSoverTLS_Query *prev;
};


struct T
{
  Arena_T arena;


  struct ServerConfig servers[DOT_MAX_CONNECTIONS];
  int server_count;
  int current_server;


  struct Connection conn;


  struct SocketDNSoverTLS_Query *pending_head;
  struct SocketDNSoverTLS_Query *pending_tail;
  int pending_count;


  size_t total_query_bytes;


  SocketDNSoverTLS_Stats stats;


  int handshake_timeout_ms;
  int query_timeout_ms;
  int idle_timeout_ms;
};

const Except_T SocketDNSoverTLS_Failed
    = { &SocketDNSoverTLS_Failed, "DNS-over-TLS operation failed" };


#define get_monotonic_ms() Socket_get_monotonic_ms ()


static int
detect_address_family (const char *address)
{
  struct in_addr addr4;
  struct in6_addr addr6;

  if (inet_pton (AF_INET, address, &addr4) == 1)
    return AF_INET;
  if (inet_pton (AF_INET6, address, &addr6) == 1)
    return AF_INET6;
  return -1;
}


static void
init_connection (struct Connection *conn)
{
  memset (conn, 0, sizeof (*conn));
  conn->socket = NULL;
  conn->tls_ctx = NULL;
  conn->state = CONN_STATE_DISCONNECTED;
  conn->server_index = -1;
}


static void
close_connection (T transport, struct Connection *conn)
{
  if (conn->socket)
    {
      if (conn->state == CONN_STATE_CONNECTED)
        {
          SocketTLS_disable (conn->socket);
        }
      Socket_free (&conn->socket);
    }

  if (conn->tls_ctx)
    {
      SocketTLSContext_free (&conn->tls_ctx);
    }

  conn->state = CONN_STATE_DISCONNECTED;
  conn->len_received = 0;
  conn->msg_len = 0;
  conn->recv_len = 0;
  conn->send_len = 0;
  conn->send_offset = 0;
  (void)transport;
}


static SocketTLSContext_T
create_tls_context (T transport, struct ServerConfig *server)
{
  SocketTLSContext_T ctx = NULL;

  TRY
  {
    ctx = SocketTLSContext_new_client (NULL);


    if (server->mode == DOT_MODE_STRICT)
      {
        SocketTLSContext_set_verify_mode (ctx, TLS_VERIFY_PEER);
      }
    else
      {
        SocketTLSContext_set_verify_mode (ctx, TLS_VERIFY_NONE);
      }


    SocketTLSContext_enable_session_cache (
        ctx, DOT_SESSION_CACHE_MAX, DOT_SESSION_CACHE_TTL);


    if (server->spki_pin[0] != '\0')
      {
        SocketTLSContext_add_pin_hex (ctx, server->spki_pin);
        SocketTLSContext_set_pin_enforcement (ctx, 1);
      }
    if (server->spki_pin_backup[0] != '\0')
      {
        SocketTLSContext_add_pin_hex (ctx, server->spki_pin_backup);
      }
  }
  EXCEPT (SocketTLS_Failed)
  {
    if (ctx)
      SocketTLSContext_free (&ctx);
    ctx = NULL;
  }
  END_TRY;

  (void)transport;
  return ctx;
}


static int
setup_server_address (const struct ServerConfig *server,
                      struct sockaddr_storage *addr,
                      socklen_t *addrlen)
{
  memset (addr, 0, sizeof (*addr));

  if (server->family == AF_INET)
    {
      struct sockaddr_in *addr4 = (struct sockaddr_in *)addr;
      addr4->sin_family = AF_INET;
      addr4->sin_port = htons (server->port);
      if (inet_pton (AF_INET, server->address, &addr4->sin_addr) != 1)
        return -1;
      *addrlen = sizeof (*addr4);
    }
  else if (server->family == AF_INET6)
    {
      struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)addr;
      addr6->sin6_family = AF_INET6;
      addr6->sin6_port = htons (server->port);
      if (inet_pton (AF_INET6, server->address, &addr6->sin6_addr) != 1)
        return -1;
      *addrlen = sizeof (*addr6);
    }
  else
    {
      return -1;
    }

  return 0;
}


static int
start_tcp_connect (T transport,
                   struct Connection *conn,
                   struct ServerConfig *server,
                   int server_index)
{
  TRY
  {
    struct sockaddr_storage addr;
    socklen_t addrlen;
    int fd;


    conn->socket = Socket_new (server->family, SOCK_STREAM, 0);
    Socket_setnonblocking (conn->socket);
    fd = Socket_fd (conn->socket);


    if (setup_server_address (server, &addr, &addrlen) < 0)
      RAISE (Socket_Failed);


    int ret = connect (fd, (struct sockaddr *)&addr, addrlen);
    if (ret < 0 && errno != EINPROGRESS)
      {
        RAISE (Socket_Failed);
      }

    conn->state = CONN_STATE_CONNECTING;
    conn->connect_start_ms = get_monotonic_ms ();
    conn->server_index = server_index;
    transport->stats.connections_opened++;
  }
  EXCEPT (Socket_Failed)
  {
    close_connection (transport, conn);
    transport->stats.handshake_failures++;
    return -1;
  }
  END_TRY;

  return 0;
}


static int
start_connection (T transport, int server_index)
{
  struct ServerConfig *server;
  struct Connection *conn;

  if (server_index < 0 || server_index >= transport->server_count)
    return -1;

  server = &transport->servers[server_index];
  conn = &transport->conn;


  if (conn->state != CONN_STATE_DISCONNECTED)
    close_connection (transport, conn);


  conn->tls_ctx = create_tls_context (transport, server);
  if (!conn->tls_ctx)
    {
      transport->stats.handshake_failures++;
      return -1;
    }

  return start_tcp_connect (transport, conn, server, server_index);
}


static int
check_tcp_connect_complete (T transport, struct Connection *conn)
{
  struct ServerConfig *server = &transport->servers[conn->server_index];
  int fd = Socket_fd (conn->socket);
  struct pollfd pfd;
  SOCKET_INIT_POLLFD (pfd, fd, POLLOUT);
  int ret = poll (&pfd, 1, 0);

  if (ret <= 0)
    return 0;

  if (pfd.revents & (POLLERR | POLLHUP))
    {
      close_connection (transport, conn);
      transport->stats.handshake_failures++;
      return -1;
    }


  if (socket_check_so_error (fd) < 0)
    {
      close_connection (transport, conn);
      transport->stats.handshake_failures++;
      return -1;
    }


  TRY
  {
    SocketTLS_enable (conn->socket, conn->tls_ctx);
    SocketTLS_set_hostname (conn->socket, server->server_name);
    conn->state = CONN_STATE_HANDSHAKING;
  }
  EXCEPT (SocketTLS_Failed)
  {
    close_connection (transport, conn);
    transport->stats.handshake_failures++;
    return -1;
  }
  END_TRY;

  return 0;
}


static int
perform_tls_handshake (T transport, struct Connection *conn, int64_t now)
{
  volatile TLSHandshakeState hs_state;

  TRY
  {
    hs_state = SocketTLS_handshake (conn->socket);
  }
  EXCEPT (SocketTLS_HandshakeFailed)
  {
    close_connection (transport, conn);
    transport->stats.handshake_failures++;
    return -1;
  }
  EXCEPT (SocketTLS_VerifyFailed)
  {
    close_connection (transport, conn);
    transport->stats.verify_failures++;
    return -1;
  }
  END_TRY;

  switch (hs_state)
    {
    case TLS_HANDSHAKE_COMPLETE:
      conn->state = CONN_STATE_CONNECTED;
      conn->last_activity_ms = now;
      return 1;

    case TLS_HANDSHAKE_ERROR:
      close_connection (transport, conn);
      transport->stats.handshake_failures++;
      return -1;

    case TLS_HANDSHAKE_WANT_READ:
    case TLS_HANDSHAKE_WANT_WRITE:
    case TLS_HANDSHAKE_IN_PROGRESS:
    case TLS_HANDSHAKE_NOT_STARTED:
      return 0;
    }

  return 0;
}


static int
continue_connection (T transport)
{
  struct Connection *conn = &transport->conn;
  int64_t now;

  if (conn->state == CONN_STATE_DISCONNECTED
      || conn->state == CONN_STATE_CONNECTED)
    return 0;

  now = get_monotonic_ms ();


  if (now - conn->connect_start_ms > transport->handshake_timeout_ms)
    {
      close_connection (transport, conn);
      transport->stats.handshake_failures++;
      return -1;
    }

  if (conn->state == CONN_STATE_CONNECTING)
    {
      return check_tcp_connect_complete (transport, conn);
    }

  if (conn->state == CONN_STATE_HANDSHAKING)
    {
      return perform_tls_handshake (transport, conn, now);
    }

  return 0;
}


static int
send_pending (T transport)
{
  struct Connection *conn = &transport->conn;
  volatile ssize_t sent;

  if (conn->state != CONN_STATE_CONNECTED)
    return 0;

  while (conn->send_offset < conn->send_len)
    {
      TRY
      {
        sent = SocketTLS_send (conn->socket,
                               conn->send_buf + conn->send_offset,
                               conn->send_len - conn->send_offset);
      }
      EXCEPT (SocketTLS_Failed)
      {
        close_connection (transport, conn);
        return -1;
      }
      END_TRY;

      if (sent <= 0)
        {
          return 0;
        }

      conn->send_offset += (size_t)sent;
      transport->stats.bytes_sent += (uint64_t)sent;
      conn->last_activity_ms = get_monotonic_ms ();
    }


  conn->send_len = 0;
  conn->send_offset = 0;
  return 1;
}


static int
queue_query (T transport, struct SocketDNSoverTLS_Query *query)
{
  struct Connection *conn = &transport->conn;
  size_t total_len;


  if (query->query_len > DOT_MAX_MESSAGE_SIZE)
    {
      return -1;
    }


  total_len = 2 + query->query_len;


  if (!conn->send_buf)
    {
      conn->send_buf = ALLOC (transport->arena, DOT_MAX_MESSAGE_SIZE + 2);
    }


  if (total_len > DOT_MAX_MESSAGE_SIZE + 2 - conn->send_len)
    {
      return -1;
    }


  conn->send_buf[conn->send_len] = (unsigned char)(query->query_len >> 8);
  conn->send_buf[conn->send_len + 1] = (unsigned char)(query->query_len & 0xFF);
  memcpy (conn->send_buf + conn->send_len + 2, query->query, query->query_len);
  conn->send_len += total_len;

  return 0;
}


static int
read_tls_data (T transport,
               unsigned char *buf,
               size_t bufsize,
               ssize_t *bytes_read)
{
  volatile ssize_t n;

  assert (transport != NULL);
  assert (buf != NULL);
  assert (bytes_read != NULL);

  TRY
  {
    n = SocketTLS_recv (transport->conn.socket, buf, bufsize);
  }
  EXCEPT (SocketTLS_Failed)
  {
    close_connection (transport, &transport->conn);
    return -1;
  }
  END_TRY;

  *bytes_read = n;
  return 0;
}


static int
parse_length_prefix (struct Connection *conn,
                     const unsigned char *buf,
                     size_t buf_len,
                     size_t *processed)
{
  assert (conn != NULL);
  assert (buf != NULL);
  assert (processed != NULL);


  while (conn->len_received < 2 && *processed < buf_len)
    {
      conn->len_buf[conn->len_received++] = buf[(*processed)++];
    }


  if (conn->len_received == 2 && conn->msg_len == 0)
    {
      conn->msg_len
          = ((size_t)conn->len_buf[0] << 8) | (size_t)conn->len_buf[1];


      if (conn->msg_len == 0 || conn->msg_len > DOT_MAX_MESSAGE_SIZE)
        {
          return -1;
        }
    }

  return 0;
}


static int
allocate_recv_buffer (T transport, struct Connection *conn)
{
  assert (transport != NULL);
  assert (conn != NULL);
  assert (conn->msg_len > 0);
  assert (conn->msg_len <= DOT_MAX_MESSAGE_SIZE);


  if (!conn->recv_buf || conn->recv_alloc < conn->msg_len)
    {
      conn->recv_buf = ALLOC (transport->arena, conn->msg_len);
      if (!conn->recv_buf)
        {
          return -1;
        }
      conn->recv_alloc = conn->msg_len;
    }

  conn->recv_len = 0;
  return 0;
}


static void
append_to_recv_buffer (struct Connection *conn,
                       const unsigned char *buf,
                       size_t len)
{
  assert (conn != NULL);
  assert (buf != NULL);
  assert (conn->recv_buf != NULL);
  assert (conn->recv_len + len <= conn->msg_len);

  memcpy (conn->recv_buf + conn->recv_len, buf, len);
  conn->recv_len += len;
}


static int
reassemble_dns_message (T transport,
                        struct Connection *conn,
                        const unsigned char *buf,
                        size_t buf_len)
{
  size_t processed = 0;

  while (processed < buf_len)
    {
      if (parse_length_prefix (conn, buf, buf_len, &processed) < 0)
        {
          close_connection (transport, conn);
          return -1;
        }

      if (conn->len_received < 2)
        break;


      if (conn->recv_buf == NULL)
        {
          if (allocate_recv_buffer (transport, conn) < 0)
            {
              close_connection (transport, conn);
              return -1;
            }
        }


      size_t need = conn->msg_len - conn->recv_len;
      size_t avail = buf_len - processed;
      size_t copy = (need < avail) ? need : avail;

      append_to_recv_buffer (conn, buf + processed, copy);
      processed += copy;


      if (conn->recv_len == conn->msg_len)
        return 1;
    }

  return 0;
}


static int
receive_data (T transport)
{
  struct Connection *conn = &transport->conn;
  unsigned char buf[DOT_RECV_BUFFER_SIZE];
  ssize_t n;

  if (conn->state != CONN_STATE_CONNECTED)
    return 0;


  if (read_tls_data (transport, buf, sizeof (buf), &n) < 0)
    return -1;

  if (n <= 0)
    {
      if (n == 0)
        close_connection (transport, conn);
      return (int)n;
    }

  transport->stats.bytes_received += (uint64_t)n;
  conn->last_activity_ms = get_monotonic_ms ();

  return reassemble_dns_message (transport, conn, buf, (size_t)n);
}


static struct SocketDNSoverTLS_Query *
find_query_by_id (T transport, uint16_t id)
{
  struct SocketDNSoverTLS_Query *q;
  for (q = transport->pending_head; q != NULL; q = q->next)
    {
      if (q->id == id && !q->cancelled && !q->completed)
        return q;
    }
  return NULL;
}


static void
complete_query (T transport,
                struct SocketDNSoverTLS_Query *query,
                const unsigned char *response,
                size_t len,
                int error)
{
  query->completed = 1;


  if (query->prev)
    query->prev->next = query->next;
  else
    transport->pending_head = query->next;

  if (query->next)
    query->next->prev = query->prev;
  else
    transport->pending_tail = query->prev;

  transport->pending_count--;


  if (transport->total_query_bytes >= query->query_len)
    {
      transport->total_query_bytes -= query->query_len;
    }
  else
    {
      transport->total_query_bytes = 0;
    }


  if (error == DOT_ERROR_SUCCESS)
    transport->stats.queries_completed++;
  else
    transport->stats.queries_failed++;


  if (query->callback)
    {
      query->callback (query, response, len, error, query->userdata);
    }
}


static int
rcode_to_error (int rcode)
{
  switch (rcode)
    {
    case DNS_RCODE_NOERROR:
      return DOT_ERROR_SUCCESS;
    case DNS_RCODE_FORMERR:
      return DOT_ERROR_FORMERR;
    case DNS_RCODE_SERVFAIL:
      return DOT_ERROR_SERVFAIL;
    case DNS_RCODE_NXDOMAIN:
      return DOT_ERROR_NXDOMAIN;
    case DNS_RCODE_REFUSED:
      return DOT_ERROR_REFUSED;
    default:
      return DOT_ERROR_INVALID;
    }
}


static void
process_response (T transport)
{
  struct Connection *conn = &transport->conn;
  SocketDNS_Header hdr;
  struct SocketDNSoverTLS_Query *query;
  int error;

  if (conn->recv_len < DNS_HEADER_SIZE)
    {
      return;
    }


  if (SocketDNS_header_decode (conn->recv_buf, conn->recv_len, &hdr) != 0)
    {
      return;
    }


  query = find_query_by_id (transport, hdr.id);
  if (!query)
    {
      return;
    }


  if (!hdr.qr)
    {
      return;
    }

  error = rcode_to_error (hdr.rcode);
  complete_query (transport, query, conn->recv_buf, conn->recv_len, error);


  conn->len_received = 0;
  conn->msg_len = 0;
  conn->recv_len = 0;
}


static void
cancel_all_queries (T transport, int error)
{
  struct SocketDNSoverTLS_Query *q, *next;

  for (q = transport->pending_head; q != NULL; q = next)
    {
      next = q->next;
      complete_query (transport, q, NULL, 0, error);
    }
}


static void
queue_pending_queries (T transport)
{
  struct SocketDNSoverTLS_Query *q;

  for (q = transport->pending_head; q != NULL; q = q->next)
    {
      if (!q->cancelled && !q->completed)
        {
          queue_query (transport, q);
        }
    }
}


static int
process_query_timeouts (T transport, int64_t now)
{
  struct SocketDNSoverTLS_Query *q, *next;
  struct Connection *conn;
  int completed;

  completed = 0;
  conn = &transport->conn;


  for (q = transport->pending_head; q != NULL; q = next)
    {
      next = q->next;
      if (!q->cancelled && !q->completed)
        {
          if (now - q->sent_time_ms > transport->query_timeout_ms)
            {
              complete_query (transport, q, NULL, 0, DOT_ERROR_TIMEOUT);
              completed++;
            }
        }
    }


  if (conn->state == CONN_STATE_CONNECTED
      && now - conn->last_activity_ms > transport->idle_timeout_ms)
    {
      close_connection (transport, conn);
    }

  return completed;
}


static int
process_connection_state (T transport)
{
  struct Connection *conn;
  int ret;

  conn = &transport->conn;


  if (conn->state == CONN_STATE_CONNECTING
      || conn->state == CONN_STATE_HANDSHAKING)
    {
      ret = continue_connection (transport);
      if (ret < 0)
        {
          cancel_all_queries (transport, DOT_ERROR_TLS_HANDSHAKE);
          return -1;
        }

      if (ret > 0)
        {
          queue_pending_queries (transport);
          transport->stats.connections_reused++;
        }
    }


  if (conn->state == CONN_STATE_DISCONNECTED)
    {
      if (transport->pending_count > 0)
        {
          start_connection (transport, transport->current_server);
        }
      return 0;
    }

  return 1;
}


static int
get_poll_events (const struct Connection *conn)
{
  int events = POLLIN;

  if (conn->state == CONN_STATE_CONNECTING
      || conn->state == CONN_STATE_HANDSHAKING || conn->send_len > 0)
    {
      events |= POLLOUT;
    }

  return events;
}


static int
handle_connection_progress (T transport, struct Connection *conn)
{
  int ret;

  if (conn->state != CONN_STATE_CONNECTING
      && conn->state != CONN_STATE_HANDSHAKING)
    {
      return 0;
    }

  ret = continue_connection (transport);
  if (ret < 0)
    {
      cancel_all_queries (transport, DOT_ERROR_TLS_HANDSHAKE);
      return -1;
    }

  if (ret > 0)
    {
      queue_pending_queries (transport);
    }

  return ret;
}


static int
handle_connected_io (T transport, struct Connection *conn, short revents)
{
  int completed = 0;
  int ret;

  (void)conn;


  if (revents & POLLOUT)
    {
      send_pending (transport);
    }


  if (revents & POLLIN)
    {
      ret = receive_data (transport);
      if (ret > 0)
        {
          process_response (transport);
          completed++;
        }
    }

  return completed;
}


static int
process_socket_io (T transport, int timeout_ms)
{
  struct Connection *conn;
  struct pollfd pfd;
  int fd;
  int ret;

  conn = &transport->conn;


  fd = Socket_fd (conn->socket);
  if (fd < 0)
    return 0;


  SOCKET_INIT_POLLFD (pfd, fd, get_poll_events (conn));


  ret = poll (&pfd, 1, timeout_ms);
  if (ret <= 0)
    return 0;


  if (pfd.revents & (POLLERR | POLLHUP))
    {
      close_connection (transport, conn);
      cancel_all_queries (transport, DOT_ERROR_NETWORK);
      return 0;
    }


  if (handle_connection_progress (transport, conn) < 0)
    return 0;


  if (conn->state == CONN_STATE_CONNECTED)
    return handle_connected_io (transport, conn, pfd.revents);

  return 0;
}

T
SocketDNSoverTLS_new (Arena_T arena)
{
  T transport;

  assert (arena);

  transport = ALLOC (arena, sizeof (*transport));
  memset (transport, 0, sizeof (*transport));

  transport->arena = arena;
  transport->handshake_timeout_ms = DOT_HANDSHAKE_TIMEOUT_MS;
  transport->query_timeout_ms = DOT_DEFAULT_QUERY_TIMEOUT_MS;
  transport->idle_timeout_ms = DOT_IDLE_TIMEOUT_MS;

  init_connection (&transport->conn);

  return transport;
}

void
SocketDNSoverTLS_free (T *transport_p)
{
  T transport;

  if (!transport_p || !*transport_p)
    return;

  transport = *transport_p;


  cancel_all_queries (transport, DOT_ERROR_CANCELLED);


  close_connection (transport, &transport->conn);

  *transport_p = NULL;
}

int
SocketDNSoverTLS_configure (T transport, const SocketDNSoverTLS_Config *config)
{
  struct ServerConfig *server;
  int family;

  assert (transport);
  assert (config);
  assert (config->server_address);

  if (transport->server_count >= DOT_MAX_CONNECTIONS)
    return -1;

  family = detect_address_family (config->server_address);
  if (family < 0)
    return -1;

  server = &transport->servers[transport->server_count];
  memset (server, 0, sizeof (*server));

  if (!socket_util_safe_strncpy (
          server->address, config->server_address, sizeof (server->address)))
    return -1;

  server->port = (config->port > 0) ? config->port : DOT_PORT;
  server->family = family;
  server->mode = config->mode;

  if (config->server_name)
    {
      if (!socket_util_safe_strncpy (server->server_name,
                                     config->server_name,
                                     sizeof (server->server_name)))
        return -1;
    }
  else
    {
      if (!socket_util_safe_strncpy (server->server_name,
                                     config->server_address,
                                     sizeof (server->server_name)))
        return -1;
    }

  if (config->spki_pin)
    {
      if (!socket_util_safe_strncpy (
              server->spki_pin, config->spki_pin, sizeof (server->spki_pin)))
        return -1;
    }

  if (config->spki_pin_backup)
    {
      if (!socket_util_safe_strncpy (server->spki_pin_backup,
                                     config->spki_pin_backup,
                                     sizeof (server->spki_pin_backup)))
        return -1;
    }

  transport->server_count++;
  return 0;
}

int
SocketDNSoverTLS_add_server (T transport,
                             const char *server_name,
                             SocketDNSoverTLS_Mode mode)
{
  SocketDNSoverTLS_Config config;
  int i;

  assert (transport);
  assert (server_name);


  for (i = 0; well_known_servers[i].name != NULL; i++)
    {
      if (strcmp (server_name, well_known_servers[i].name) == 0)
        {
          memset (&config, 0, sizeof (config));
          config.server_address = well_known_servers[i].address;
          config.port = DOT_PORT;
          config.server_name = well_known_servers[i].server_name;
          config.mode = mode;
          return SocketDNSoverTLS_configure (transport, &config);
        }
    }

  return -1;
}

void
SocketDNSoverTLS_clear_servers (T transport)
{
  assert (transport);

  close_connection (transport, &transport->conn);
  transport->server_count = 0;
  transport->current_server = 0;
}

int
SocketDNSoverTLS_server_count (T transport)
{
  assert (transport);
  return transport->server_count;
}


static int
validate_query_submission (T transport, size_t query_len)
{
  if (transport->server_count == 0)
    return -1;


  if (query_len > DOT_MAX_MESSAGE_SIZE)
    return -1;

  if (transport->pending_count >= DOT_MAX_PENDING_QUERIES)
    return -1;


  if (transport->total_query_bytes + query_len > DOT_MAX_TOTAL_QUERY_BYTES)
    return -1;

  return 0;
}


static struct SocketDNSoverTLS_Query *
create_query (T transport,
              const unsigned char *query,
              size_t len,
              uint16_t id,
              SocketDNSoverTLS_Callback callback,
              void *userdata)
{
  struct SocketDNSoverTLS_Query *q;

  q = ALLOC (transport->arena, sizeof (*q));
  memset (q, 0, sizeof (*q));

  q->id = id;
  q->query = ALLOC (transport->arena, len);
  memcpy (q->query, query, len);
  q->query_len = len;
  q->sent_time_ms = get_monotonic_ms ();
  q->callback = callback;
  q->userdata = userdata;

  return q;
}


static void
enqueue_query (T transport, struct SocketDNSoverTLS_Query *q)
{
  q->next = NULL;
  q->prev = transport->pending_tail;
  if (transport->pending_tail)
    transport->pending_tail->next = q;
  else
    transport->pending_head = q;
  transport->pending_tail = q;
  transport->pending_count++;
  transport->stats.queries_sent++;
}


static int
ensure_connected (T transport)
{
  if (transport->conn.state != CONN_STATE_DISCONNECTED)
    return 0;


  if (start_connection (transport, transport->current_server) == 0)
    return 0;


  if (transport->server_count > 0)
    {
      transport->current_server
          = (transport->current_server + 1) % transport->server_count;
      if (start_connection (transport, transport->current_server) == 0)
        return 0;
    }

  return -1;
}

SocketDNSoverTLS_Query_T
SocketDNSoverTLS_query (T transport,
                        const unsigned char *query,
                        size_t len,
                        SocketDNSoverTLS_Callback callback,
                        void *userdata)
{
  struct SocketDNSoverTLS_Query *q;
  SocketDNS_Header hdr;

  assert (transport);
  assert (query);
  assert (callback);
  assert (len >= DNS_HEADER_SIZE);


  if (validate_query_submission (transport, len) < 0)
    return NULL;


  if (SocketDNS_header_decode (query, len, &hdr) != 0)
    return NULL;


  q = create_query (transport, query, len, hdr.id, callback, userdata);


  transport->total_query_bytes += len;


  enqueue_query (transport, q);


  if (ensure_connected (transport) < 0)
    {
      complete_query (transport, q, NULL, 0, DOT_ERROR_NETWORK);
      return NULL;
    }


  if (transport->conn.state == CONN_STATE_CONNECTED)
    queue_query (transport, q);

  return q;
}

int
SocketDNSoverTLS_cancel (T transport, SocketDNSoverTLS_Query_T query)
{
  assert (transport);

  if (!query || query->cancelled || query->completed)
    return -1;

  query->cancelled = 1;
  complete_query (transport, query, NULL, 0, DOT_ERROR_CANCELLED);
  return 0;
}

uint16_t
SocketDNSoverTLS_query_id (SocketDNSoverTLS_Query_T query)
{
  assert (query);
  return query->id;
}

int
SocketDNSoverTLS_process (T transport, int timeout_ms)
{
  int completed;
  int64_t now;
  int state_result;

  assert (transport);

  completed = 0;
  now = get_monotonic_ms ();


  completed += process_query_timeouts (transport, now);


  if (transport->server_count == 0)
    {
      return completed;
    }


  state_result = process_connection_state (transport);
  if (state_result < 0)
    {
      return completed;
    }

  if (state_result == 0)
    {
      return completed;
    }


  completed += process_socket_io (transport, timeout_ms);

  return completed;
}

int
SocketDNSoverTLS_fd (T transport)
{
  assert (transport);

  if (transport->conn.socket
      && transport->conn.state != CONN_STATE_DISCONNECTED)
    {
      return Socket_fd (transport->conn.socket);
    }

  return -1;
}

int
SocketDNSoverTLS_pending_count (T transport)
{
  assert (transport);
  return transport->pending_count;
}

void
SocketDNSoverTLS_close_all (T transport)
{
  assert (transport);

  cancel_all_queries (transport, DOT_ERROR_CANCELLED);
  close_connection (transport, &transport->conn);
}

int
SocketDNSoverTLS_is_connected (T transport)
{
  assert (transport);
  return (transport->conn.state == CONN_STATE_CONNECTED) ? 1 : 0;
}

void
SocketDNSoverTLS_stats (T transport, SocketDNSoverTLS_Stats *stats)
{
  assert (transport);
  assert (stats);
  *stats = transport->stats;
}


static const char *error_messages[] = {
  [0] = "Success",
  [1] = "Query timeout",
  [2] = "Query cancelled",
  [3] = "Network error",
  [4] = "TLS handshake failed",
  [5] = "Certificate verification failed",
  [6] = "TLS I/O error",
  [7] = "Invalid response",
  [8] = "No server configured",
  [9] = "Server returned FORMERR",
  [10] = "Server returned SERVFAIL",
  [11] = "Domain does not exist",
  [12] = "Server refused query",
  [13] = "SPKI pin mismatch",
};

#define ERROR_MESSAGE_COUNT \
  (sizeof (error_messages) / sizeof (error_messages[0]))

const char *
SocketDNSoverTLS_strerror (int error)
{
  int index = (error <= 0) ? -error : error;

  if (index >= (int)ERROR_MESSAGE_COUNT)
    return "Unknown error";

  return error_messages[index];
}

#endif
