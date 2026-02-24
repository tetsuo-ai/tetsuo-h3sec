/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "socket/SocketProxy-private.h"
#include "socket/SocketProxy.h"

#include "core/SocketCrypto.h"
#include "core/SocketUTF8.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <string.h>


static SocketProxy_Result
proxy_socks5_check_version (struct SocketProxy_Conn_T *conn,
                            unsigned char got,
                            unsigned char expected,
                            const char *field)
{
  if (got != expected)
    {
      socketproxy_set_error (
          conn,
          PROXY_ERROR_PROTOCOL,
          "Invalid SOCKS5 %s version: got 0x%02X expected 0x%02X",
          field,
          got,
          expected);
      return PROXY_ERROR_PROTOCOL;
    }
  return PROXY_OK;
}


static inline SocketProxy_Result
proxy_socks5_ensure_data (struct SocketProxy_Conn_T *conn, size_t needed)
{
  if (conn->recv_len < needed)
    return PROXY_IN_PROGRESS;
  return PROXY_OK;
}


static SocketProxy_Result
calculate_socks5_connect_response_length (struct SocketProxy_Conn_T *conn,
                                          unsigned char *buf,
                                          size_t *needed_out)
{
  size_t needed;
  size_t addr_len;

  switch (buf[3])
    {
    case SOCKS5_ATYP_IPV4:

      needed = SOCKS5_CONNECT_IPV4_RESPONSE_SIZE;
      break;

    case SOCKS5_ATYP_DOMAIN:

      {
        SocketProxy_Result res = proxy_socks5_ensure_data (
            conn, SOCKS5_CONNECT_HEADER_SIZE + SOCKS5_DOMAIN_LENGTH_SIZE);
        if (res != PROXY_OK)
          return res;
      }
      addr_len = buf[4];

      needed = SOCKS5_CONNECT_HEADER_SIZE + SOCKS5_DOMAIN_LENGTH_SIZE + addr_len
               + SOCKS5_PORT_SIZE;
      break;

    case SOCKS5_ATYP_IPV6:

      needed = SOCKS5_CONNECT_IPV6_RESPONSE_SIZE;
      break;

    default:
      socketproxy_set_error (conn,
                             PROXY_ERROR_PROTOCOL,
                             "Unknown address type in response: 0x%02X",
                             buf[3]);
      return PROXY_ERROR_PROTOCOL;
    }

  *needed_out = needed;
  return PROXY_OK;
}


static int
validate_credential_utf8 (struct SocketProxy_Conn_T *conn,
                          const char *credential,
                          const char *field_name)
{
  if (SocketUTF8_validate_str (credential) != UTF8_VALID)
    {
      socketproxy_set_error (
          conn, PROXY_ERROR, "Invalid UTF-8 in %s", field_name);
      return -1;
    }
  return 0;
}
int
proxy_socks5_send_greeting (struct SocketProxy_Conn_T *conn)
{
  unsigned char *buf = conn->send_buf;
  size_t len = 0;


  buf[len++] = SOCKS5_VERSION;


  if (conn->username != NULL && conn->password != NULL)
    {
      buf[len++] = 2;
      buf[len++] = SOCKS5_AUTH_NONE;
      buf[len++] = SOCKS5_AUTH_PASSWORD;
    }
  else
    {
      buf[len++] = 1;
      buf[len++] = SOCKS5_AUTH_NONE;
    }

  conn->send_len = len;
  conn->send_offset = 0;
  conn->proto_state = PROTO_STATE_SOCKS5_GREETING_SENT;

  return 0;
}

static void
socks5_accept_method (struct SocketProxy_Conn_T *conn, int need_auth)
{
  conn->socks5_need_auth = need_auth;
  conn->proto_state = PROTO_STATE_SOCKS5_METHOD_RECEIVED;
  conn->recv_len = 0;
  conn->recv_offset = 0;
}

static SocketProxy_Result
socks5_dispatch_auth_method (struct SocketProxy_Conn_T *conn)
{
  if (conn->socks5_auth_method == SOCKS5_AUTH_NO_ACCEPTABLE)
    {
      socketproxy_set_error (conn,
                             PROXY_ERROR_AUTH_REQUIRED,
                             "No acceptable authentication method");
      return PROXY_ERROR_AUTH_REQUIRED;
    }

  if (conn->socks5_auth_method == SOCKS5_AUTH_NONE)
    {
      socks5_accept_method (conn, 0);
      return PROXY_OK;
    }

  if (conn->socks5_auth_method == SOCKS5_AUTH_PASSWORD)
    {
      if (conn->username == NULL || conn->password == NULL)
        {
          socketproxy_set_error (
              conn,
              PROXY_ERROR_AUTH_REQUIRED,
              "Server requires authentication but no credentials provided");
          return PROXY_ERROR_AUTH_REQUIRED;
        }
      socks5_accept_method (conn, 1);
      return PROXY_OK;
    }

  socketproxy_set_error (conn,
                         PROXY_ERROR_UNSUPPORTED,
                         "Unsupported authentication method: 0x%02X",
                         conn->socks5_auth_method);
  return PROXY_ERROR_UNSUPPORTED;
}

SocketProxy_Result
proxy_socks5_recv_method (struct SocketProxy_Conn_T *conn)
{
  unsigned char *buf = conn->recv_buf;


  {
    SocketProxy_Result res
        = proxy_socks5_ensure_data (conn, SOCKS5_METHOD_RESPONSE_SIZE);
    if (res != PROXY_OK)
      return res;
  }


  {
    SocketProxy_Result res
        = proxy_socks5_check_version (conn, buf[0], SOCKS5_VERSION, "protocol");
    if (res != PROXY_OK)
      return res;
  }

  conn->socks5_auth_method = buf[1];
  return socks5_dispatch_auth_method (conn);
}


static int
validate_socks5_auth_credentials (struct SocketProxy_Conn_T *conn,
                                  size_t ulen,
                                  size_t plen)
{
  if (ulen > SOCKET_PROXY_MAX_USERNAME_LEN)
    {
      socketproxy_set_error (
          conn, PROXY_ERROR, "Username too long: %zu bytes", ulen);
      return -1;
    }
  if (plen > SOCKET_PROXY_MAX_PASSWORD_LEN)
    {
      socketproxy_set_error (
          conn, PROXY_ERROR, "Password too long: %zu bytes", plen);
      return -1;
    }


  if (validate_credential_utf8 (conn, conn->username, "username") != 0)
    return -1;
  if (validate_credential_utf8 (conn, conn->password, "password") != 0)
    return -1;

  return 0;
}

int
proxy_socks5_send_auth (struct SocketProxy_Conn_T *conn)
{
  unsigned char *buf = conn->send_buf;
  size_t len = 0;
  size_t ulen;
  size_t plen;

  assert (conn->username != NULL);
  assert (conn->password != NULL);

  ulen = strlen (conn->username);
  plen = strlen (conn->password);
  conn->password_len = plen;


  if (validate_socks5_auth_credentials (conn, ulen, plen) != 0)
    return -1;


  buf[len++] = SOCKS5_AUTH_VERSION;
  buf[len++] = (unsigned char)ulen;
  memcpy (buf + len, conn->username, ulen);
  len += ulen;
  buf[len++] = (unsigned char)plen;
  memcpy (buf + len, conn->password, plen);
  len += plen;

  conn->send_len = len;
  conn->send_offset = 0;
  conn->proto_state = PROTO_STATE_SOCKS5_AUTH_SENT;

  return 0;
}

SocketProxy_Result
proxy_socks5_recv_auth (struct SocketProxy_Conn_T *conn)
{
  unsigned char *buf = conn->recv_buf;


  {
    SocketProxy_Result res
        = proxy_socks5_ensure_data (conn, SOCKS5_AUTH_RESPONSE_SIZE);
    if (res != PROXY_OK)
      return res;
  }


  {
    SocketProxy_Result res = proxy_socks5_check_version (
        conn, buf[0], SOCKS5_AUTH_VERSION, "auth sub-negotiation");
    if (res != PROXY_OK)
      return res;
  }


  if (buf[1] != 0)
    {
      socketproxy_set_error (conn,
                             PROXY_ERROR_AUTH_FAILED,
                             "Authentication failed (status: 0x%02X)",
                             buf[1]);
      return PROXY_ERROR_AUTH_FAILED;
    }


  if (conn->password != NULL)
    {
      SocketCrypto_secure_clear (conn->password, conn->password_len);
    }

  conn->proto_state = PROTO_STATE_SOCKS5_AUTH_RECEIVED;
  conn->recv_len = 0;
  conn->recv_offset = 0;

  return PROXY_OK;
}


static int
encode_ipv4_address (unsigned char *buf,
                     size_t *len_inout,
                     const struct in_addr *ipv4)
{
  size_t len = *len_inout;
  buf[len++] = SOCKS5_ATYP_IPV4;
  memcpy (buf + len, ipv4, SOCKS5_IPV4_ADDR_SIZE);
  len += SOCKS5_IPV4_ADDR_SIZE;
  *len_inout = len;
  return 0;
}


static int
encode_ipv6_address (unsigned char *buf,
                     size_t *len_inout,
                     const struct in6_addr *ipv6)
{
  size_t len = *len_inout;
  buf[len++] = SOCKS5_ATYP_IPV6;
  memcpy (buf + len, ipv6, SOCKS5_IPV6_ADDR_SIZE);
  len += SOCKS5_IPV6_ADDR_SIZE;
  *len_inout = len;
  return 0;
}


static int
encode_domain_address (unsigned char *buf,
                       size_t *len_inout,
                       const char *domain,
                       struct SocketProxy_Conn_T *conn)
{
  size_t len = *len_inout;
  size_t host_len = strlen (domain);


  if (host_len == 0 || host_len > SOCKET_PROXY_MAX_HOSTNAME_LEN)
    {
      socketproxy_set_error (
          conn,
          PROXY_ERROR,
          "Hostname invalid length: %zu bytes (must be 1-%d)",
          host_len,
          SOCKET_PROXY_MAX_HOSTNAME_LEN);
      return -1;
    }
  if (strpbrk (domain, "\r\n") != NULL)
    {
      socketproxy_set_error (
          conn,
          PROXY_ERROR,
          "Hostname contains forbidden characters (CR or LF)");
      return -1;
    }

  buf[len++] = SOCKS5_ATYP_DOMAIN;
  buf[len++] = (unsigned char)host_len;
  memcpy (buf + len, domain, host_len);
  len += host_len;
  *len_inout = len;
  return 0;
}


static int
encode_socks5_destination_address (unsigned char *buf,
                                   size_t *len_inout,
                                   const char *target_host,
                                   struct SocketProxy_Conn_T *conn)
{
  struct in_addr ipv4;
  struct in6_addr ipv6;

  if (inet_pton (AF_INET, target_host, &ipv4) == 1)
    {
      return encode_ipv4_address (buf, len_inout, &ipv4);
    }
  if (inet_pton (AF_INET6, target_host, &ipv6) == 1)
    {
      return encode_ipv6_address (buf, len_inout, &ipv6);
    }
  return encode_domain_address (buf, len_inout, target_host, conn);
}

int
proxy_socks5_send_connect (struct SocketProxy_Conn_T *conn)
{
  unsigned char *buf = conn->send_buf;
  size_t len = 0;


  if (conn->target_port < 1 || conn->target_port > SOCKET_MAX_PORT)
    {
      socketproxy_set_error (conn,
                             PROXY_ERROR,
                             "Invalid target port %d (must be 1-65535)",
                             conn->target_port);
      return -1;
    }


  if (conn->target_host == NULL || conn->target_host[0] == '\0')
    {
      socketproxy_set_error (conn, PROXY_ERROR, "Target host is empty");
      return -1;
    }
  if (SocketUTF8_validate_str (conn->target_host) != UTF8_VALID)
    {
      socketproxy_set_error (conn, PROXY_ERROR, "Invalid UTF-8 in target host");
      return -1;
    }


  buf[len++] = SOCKS5_VERSION;
  buf[len++] = SOCKS5_CMD_CONNECT;
  buf[len++] = 0x00;


  if (encode_socks5_destination_address (buf, &len, conn->target_host, conn)
      < 0)
    {
      return -1;
    }


  uint16_t port_nbo = htons (conn->target_port);
  memcpy (buf + len, &port_nbo, sizeof (port_nbo));
  len += sizeof (port_nbo);

  conn->send_len = len;
  conn->send_offset = 0;
  conn->proto_state = PROTO_STATE_SOCKS5_CONNECT_SENT;

  return 0;
}

SocketProxy_Result
proxy_socks5_recv_connect (struct SocketProxy_Conn_T *conn)
{
  unsigned char *buf = conn->recv_buf;
  size_t needed;


  {
    SocketProxy_Result res
        = proxy_socks5_ensure_data (conn, SOCKS5_CONNECT_HEADER_SIZE);
    if (res != PROXY_OK)
      return res;
  }


  {
    SocketProxy_Result res = proxy_socks5_check_version (
        conn, buf[0], SOCKS5_VERSION, "connect response");
    if (res != PROXY_OK)
      return res;
  }


  if (buf[1] != SOCKS5_REPLY_SUCCESS)
    {
      return proxy_socks5_reply_to_result (buf[1]);
    }


  {
    SocketProxy_Result res
        = calculate_socks5_connect_response_length (conn, buf, &needed);
    if (res != PROXY_OK)
      return res;
  }


  {
    SocketProxy_Result res = proxy_socks5_ensure_data (conn, needed);
    if (res != PROXY_OK)
      return res;
  }


  conn->proto_state = PROTO_STATE_SOCKS5_CONNECT_RECEIVED;
  return PROXY_OK;
}

SocketProxy_Result
proxy_socks5_reply_to_result (int reply)
{
  switch (reply)
    {
    case SOCKS5_REPLY_SUCCESS:
      return PROXY_OK;

    case SOCKS5_REPLY_GENERAL_FAILURE:
      return PROXY_ERROR;

    case SOCKS5_REPLY_NOT_ALLOWED:
      return PROXY_ERROR_FORBIDDEN;

    case SOCKS5_REPLY_NETWORK_UNREACHABLE:
      return PROXY_ERROR_NETWORK_UNREACHABLE;

    case SOCKS5_REPLY_HOST_UNREACHABLE:
      return PROXY_ERROR_HOST_UNREACHABLE;

    case SOCKS5_REPLY_CONNECTION_REFUSED:
      return PROXY_ERROR_CONNECTION_REFUSED;

    case SOCKS5_REPLY_TTL_EXPIRED:
      return PROXY_ERROR_TTL_EXPIRED;

    case SOCKS5_REPLY_COMMAND_NOT_SUPPORTED:
      return PROXY_ERROR_UNSUPPORTED;

    case SOCKS5_REPLY_ADDRESS_TYPE_NOT_SUPPORTED:
      return PROXY_ERROR_UNSUPPORTED;

    default:
      return PROXY_ERROR_PROTOCOL;
    }
}
