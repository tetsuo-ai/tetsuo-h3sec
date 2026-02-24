/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "core/SocketUTF8.h"
#include "socket/SocketCommon.h"
#include "socket/SocketCommon-private.h"
#include "socket/SocketProxy-private.h"
#include "socket/SocketProxy.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <string.h>


#define SOCKS4_RESPONSE_SIZE 8


static const unsigned char SOCKS4A_MARKER_IP[4] = { 0x00, 0x00, 0x00, 0x01 };


static inline int
socks4_ensure_buffer_space (struct SocketProxy_Conn_T *conn,
                            size_t current_len,
                            size_t needed_bytes)
{
  if (current_len + needed_bytes > sizeof (conn->send_buf))
    {
      socketproxy_set_error (
          conn, PROXY_ERROR_PROTOCOL, "SOCKS4 request too large for buffer");
      return -1;
    }
  return 0;
}


static size_t
socks4_write_header (unsigned char *buf, int port)
{
  buf[0] = SOCKS4_VERSION;
  buf[1] = SOCKS4_CMD_CONNECT;
  buf[2] = (unsigned char)((port >> 8) & 0xFF);
  buf[3] = (unsigned char)(port & 0xFF);
  return 4;
}


static int
socks4_write_userid (unsigned char *buf,
                     size_t buf_remaining,
                     const char *username,
                     size_t *bytes_written)
{
  const char *userid = (username != NULL) ? username : "";
  size_t userid_len = strlen (userid);


  if (userid_len + 1 > buf_remaining)
    {
      *bytes_written = 0;
      return -1;
    }

  memcpy (buf, userid, userid_len);
  buf[userid_len] = 0x00;
  *bytes_written = userid_len + 1;
  return 0;
}


static int
socks4_validate_username (struct SocketProxy_Conn_T *conn)
{
  if (conn->username == NULL)
    return 0;

  size_t user_len = strlen (conn->username);
  if (user_len > SOCKET_PROXY_MAX_USERNAME_LEN)
    {
      socketproxy_set_error (conn,
                             PROXY_ERROR_PROTOCOL,
                             "Username too long (max %d): %zu",
                             SOCKET_PROXY_MAX_USERNAME_LEN,
                             user_len);
      return -1;
    }

  if (SocketUTF8_validate_str (conn->username) != UTF8_VALID)
    {
      socketproxy_set_error (
          conn, PROXY_ERROR_PROTOCOL, "Invalid UTF-8 in username");
      return -1;
    }

  return 0;
}


static int
socks4_validate_inputs (struct SocketProxy_Conn_T *conn, size_t *out_host_len)
{
  size_t host_len = 0;

  TRY
  {
    SocketCommon_validate_port (conn->target_port, SocketProxy_Failed);


    if (socketcommon_validate_hostname_internal (
            conn->target_host, 1, SocketProxy_Failed, &host_len)
        != 0)
      {
        RETURN - 1;
      }


    if (SocketUTF8_validate_str (conn->target_host) != UTF8_VALID)
      {
        socketproxy_set_error (
            conn, PROXY_ERROR_PROTOCOL, "Invalid UTF-8 in target host");
        RETURN - 1;
      }
  }
  EXCEPT (SocketProxy_Failed)
  {
    socketproxy_set_error (conn, PROXY_ERROR_PROTOCOL, "%s", socket_error_buf);
    RETURN - 1;
  }
  END_TRY;


  if (socks4_validate_username (conn) != 0)
    return -1;


  if (out_host_len)
    *out_host_len = host_len;

  return 0;
}


static int
socks4_write_header_and_ip (struct SocketProxy_Conn_T *conn,
                            unsigned char *buf,
                            size_t *len,
                            const struct in_addr *ipv4)
{
  if (socks4_ensure_buffer_space (conn, *len, 4) < 0)
    return -1;
  if (*len + 4 > sizeof (conn->send_buf))
    {
      socketproxy_set_error (
          conn, PROXY_ERROR_PROTOCOL, "SOCKS4 request too large");
      return -1;
    }
  *len += socks4_write_header (buf + *len, conn->target_port);


  if (socks4_ensure_buffer_space (conn, *len, 4) < 0)
    return -1;
  if (*len + 4 > sizeof (conn->send_buf))
    {
      socketproxy_set_error (
          conn, PROXY_ERROR_PROTOCOL, "SOCKS4 request too large");
      return -1;
    }
  memcpy (buf + *len, ipv4, 4);
  *len += 4;

  return 0;
}

int
proxy_socks4_send_connect (struct SocketProxy_Conn_T *conn)
{
  unsigned char *buf = conn->send_buf;
  size_t len = 0;
  struct in_addr ipv4;
  size_t userid_written;

  assert (conn != NULL);

  if (socks4_validate_inputs (conn, NULL) < 0)
    return -1;

  if (inet_pton (AF_INET, conn->target_host, &ipv4) != 1)
    {
      socketproxy_set_error (
          conn,
          PROXY_ERROR_PROTOCOL,
          "SOCKS4 requires IPv4 address (use SOCKS4A for hostnames)");
      return -1;
    }

  if (socks4_write_header_and_ip (conn, buf, &len, &ipv4) < 0)
    return -1;

  if (socks4_write_userid (buf + len,
                           sizeof (conn->send_buf) - len,
                           conn->username,
                           &userid_written)
      < 0)
    {
      socketproxy_set_error (
          conn, PROXY_ERROR_PROTOCOL, "SOCKS4 request too large for buffer");
      return -1;
    }
  len += userid_written;

  conn->send_len = len;
  conn->send_offset = 0;
  conn->proto_state = PROTO_STATE_SOCKS4_CONNECT_SENT;

  return 0;
}


static int
socks4a_is_ipv4_target (const char *host)
{
  struct in_addr ipv4;
  return inet_pton (AF_INET, host, &ipv4) == 1;
}


static int
socks4a_write_marker_ip (struct SocketProxy_Conn_T *conn,
                         unsigned char *buf,
                         size_t *len)
{
  if (socks4_ensure_buffer_space (conn, *len, 4) < 0)
    return -1;

  memcpy (buf + *len, SOCKS4A_MARKER_IP, 4);
  *len += 4;
  return 0;
}


static int
socks4a_write_hostname (struct SocketProxy_Conn_T *conn,
                        unsigned char *buf,
                        size_t *len,
                        const char *host,
                        size_t host_len)
{
  if (socks4_ensure_buffer_space (conn, *len, host_len + 1) < 0)
    return -1;

  memcpy (buf + *len, host, host_len);
  *len += host_len;
  buf[(*len)++] = 0x00;
  return 0;
}

int
proxy_socks4a_send_connect (struct SocketProxy_Conn_T *conn)
{
  unsigned char *buf = conn->send_buf;
  size_t len = 0;
  size_t userid_written;
  size_t host_len;

  assert (conn != NULL);

  if (socks4_validate_inputs (conn, &host_len) < 0)
    return -1;


  if (socks4a_is_ipv4_target (conn->target_host))
    return proxy_socks4_send_connect (conn);


  if (socks4_ensure_buffer_space (conn, len, 4) < 0)
    return -1;
  len += socks4_write_header (buf + len, conn->target_port);


  if (socks4a_write_marker_ip (conn, buf, &len) < 0)
    return -1;


  if (socks4_write_userid (buf + len,
                           sizeof (conn->send_buf) - len,
                           conn->username,
                           &userid_written)
      < 0)
    {
      socketproxy_set_error (
          conn, PROXY_ERROR_PROTOCOL, "SOCKS4 request too large for buffer");
      return -1;
    }
  len += userid_written;


  if (socks4a_write_hostname (conn, buf, &len, conn->target_host, host_len) < 0)
    return -1;

  conn->send_len = len;
  conn->send_offset = 0;
  conn->proto_state = PROTO_STATE_SOCKS4_CONNECT_SENT;
  return 0;
}

SocketProxy_Result
proxy_socks4_recv_response (struct SocketProxy_Conn_T *conn)
{
  unsigned char *buf = conn->recv_buf;

  assert (conn != NULL);


  if (conn->recv_len < SOCKS4_RESPONSE_SIZE)
    return PROXY_IN_PROGRESS;


  if (buf[0] != 0)
    {
      socketproxy_set_error (
          conn,
          PROXY_ERROR_PROTOCOL,
          "Invalid SOCKS4 reply version: 0x%02X (expected 0x00)",
          buf[0]);
      return PROXY_ERROR_PROTOCOL;
    }


  if (buf[1] != SOCKS4_REPLY_GRANTED)
    return proxy_socks4_reply_to_result (buf[1]);


  conn->proto_state = PROTO_STATE_SOCKS4_CONNECT_RECEIVED;
  conn->recv_offset += SOCKS4_RESPONSE_SIZE;
  return PROXY_OK;
}

SocketProxy_Result
proxy_socks4_reply_to_result (int reply)
{
  switch (reply)
    {
    case SOCKS4_REPLY_GRANTED:
      return PROXY_OK;

    case SOCKS4_REPLY_REJECTED:
      return PROXY_ERROR_FORBIDDEN;

    case SOCKS4_REPLY_NO_IDENTD:
      PROXY_ERROR_MSG ("SOCKS4 rejected: no identd service on client");
      return PROXY_ERROR_AUTH_REQUIRED;

    case SOCKS4_REPLY_IDENTD_MISMATCH:
      PROXY_ERROR_MSG ("SOCKS4 rejected: identd user mismatch");
      return PROXY_ERROR_AUTH_FAILED;

    default:
      PROXY_ERROR_MSG ("Unknown SOCKS4 reply code: %d", reply);
      return PROXY_ERROR_PROTOCOL;
    }
}
