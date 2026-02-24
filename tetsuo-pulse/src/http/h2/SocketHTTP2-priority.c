/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "http/SocketHTTP2-private.h"
#include "http/SocketHTTP2.h"

#include "core/SocketUtil.h"

#include <assert.h>
#include <ctype.h>
#include <limits.h>
#include <string.h>

#undef SOCKET_LOG_COMPONENT
#define SOCKET_LOG_COMPONENT "HTTP2"


#define PRIORITY_UPDATE_MIN_PAYLOAD_SIZE 4


#define PRIORITY_UPDATE_STREAM_ID_SIZE 4

void
SocketHTTP2_Priority_init (SocketHTTP2_Priority *priority)
{
  assert (priority);
  priority->urgency = SOCKETHTTP2_PRIORITY_DEFAULT_URGENCY;
  priority->incremental = 0;
}


static const char *
skip_ows (const char *p, const char *end)
{
  while (p < end && (*p == ' ' || *p == '\t'))
    p++;
  return p;
}


static int
parse_key (const char **pp,
           const char *end,
           const char **key_start,
           size_t *key_len)
{
  const char *p = *pp;
  const char *start;

  if (p >= end)
    return -1;


  if (!((*p >= 'a' && *p <= 'z') || *p == '*'))
    return -1;

  start = p;
  p++;


  while (p < end)
    {
      char c = *p;
      if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
          || c == '-' || c == '.' || c == '*')
        {
          p++;
        }
      else
        {
          break;
        }
    }

  *key_start = start;
  *key_len = (size_t)(p - start);
  *pp = p;
  return 0;
}


static int
parse_urgency_value (const char **pp, const char *end)
{
  const char *p = *pp;
  int urgency = 0;
  int digits = 0;

  if (p >= end)
    {
      SOCKET_LOG_DEBUG_MSG ("Priority parse error: invalid u value");
      return -1;
    }


  while (p < end && *p >= '0' && *p <= '9')
    {
      int digit = *p - '0';


      if (urgency > (INT_MAX - digit) / 10)
        {
          SOCKET_LOG_DEBUG_MSG ("Priority parse error: u value would overflow");
          return -1;
        }

      urgency = urgency * 10 + digit;
      digits++;
      p++;


      if (urgency > SOCKETHTTP2_PRIORITY_MAX_URGENCY)
        {
          SOCKET_LOG_DEBUG_MSG ("Priority parse error: u=%d out of range [0-7]",
                                urgency);
          return -1;
        }

      if (digits > 15)
        {
          SOCKET_LOG_DEBUG_MSG (
              "Priority parse error: invalid u value (too many digits)");
          return -1;
        }
    }

  if (digits == 0)
    {
      SOCKET_LOG_DEBUG_MSG ("Priority parse error: invalid u value");
      return -1;
    }

  *pp = p;
  return urgency;
}


static int
parse_urgency_parameter (const char **pp, const char *end, uint8_t *urgency_out)
{
  const char *p = *pp;
  int urgency;

  p = skip_ows (p, end);


  if (p >= end || *p != '=')
    {
      SOCKET_LOG_DEBUG_MSG ("Priority parse error: u requires value");
      return -1;
    }

  p++;
  p = skip_ows (p, end);

  urgency = parse_urgency_value (&p, end);
  if (urgency < 0)
    return -1;

  *urgency_out = (uint8_t)urgency;
  *pp = p;
  return 0;
}


static int
parse_incremental_parameter (const char **pp,
                             const char *end,
                             int *incremental_out)
{
  const char *p = *pp;

  p = skip_ows (p, end);


  if (p >= end || *p != '=')
    {
      *incremental_out = 1;
      *pp = p;
      return 0;
    }


  p++;
  p = skip_ows (p, end);

  if (p >= end || *p != '?')
    {
      SOCKET_LOG_DEBUG_MSG ("Priority parse error: i= requires ?0 or ?1");
      return -1;
    }

  p++;
  if (p >= end)
    {
      SOCKET_LOG_DEBUG_MSG ("Priority parse error: invalid boolean for i");
      return -1;
    }

  if (*p == '1')
    {
      *incremental_out = 1;
    }
  else if (*p == '0')
    {
      *incremental_out = 0;
    }
  else
    {
      SOCKET_LOG_DEBUG_MSG ("Priority parse error: invalid boolean for i");
      return -1;
    }

  p++;
  *pp = p;
  return 0;
}


int
SocketHTTP2_Priority_parse (const char *value,
                            size_t len,
                            SocketHTTP2_Priority *priority)
{
  const char *p;
  const char *end;
  int found_urgency = 0;
  int found_incremental = 0;

  assert (priority);


  SocketHTTP2_Priority_init (priority);

  if (!value || len == 0)
    return 0;

  p = value;
  end = value + len;

  while (p < end)
    {
      const char *key_start;
      size_t key_len;


      p = skip_ows (p, end);
      if (p >= end)
        break;


      if (parse_key (&p, end, &key_start, &key_len) < 0)
        {
          SOCKET_LOG_DEBUG_MSG ("Priority parse error: invalid key");
          return -1;
        }


      if (key_len == 1 && *key_start == 'u')
        {
          if (parse_urgency_parameter (&p, end, &priority->urgency) < 0)
            return -1;
          found_urgency = 1;
        }
      else if (key_len == 1 && *key_start == 'i')
        {
          if (parse_incremental_parameter (&p, end, &priority->incremental) < 0)
            return -1;
          found_incremental = 1;
        }
      else
        {
          while (p < end && *p != ',')
            p++;
        }


      p = skip_ows (p, end);
      if (p < end && *p == ',')
        {
          p++;
        }
    }


  if (found_urgency || found_incremental)
    {
      SOCKET_LOG_DEBUG_MSG ("Parsed Priority: u=%d, i=%d",
                            priority->urgency,
                            priority->incremental);
    }

  return 0;
}

ssize_t
SocketHTTP2_Priority_serialize (const SocketHTTP2_Priority *priority,
                                char *buf,
                                size_t buf_size)
{
  size_t len = 0;
  int wrote_param = 0;

  assert (priority);
  assert (buf || buf_size == 0);


  if (priority->urgency != SOCKETHTTP2_PRIORITY_DEFAULT_URGENCY)
    {
      if (buf_size < 3)
        return -1;
      buf[len++] = 'u';
      buf[len++] = '=';
      buf[len++] = (char)('0' + priority->urgency);
      wrote_param = 1;
    }


  if (priority->incremental)
    {
      if (wrote_param)
        {
          if (len + 3 > buf_size)
            return -1;
          buf[len++] = ',';
          buf[len++] = ' ';
        }
      if (len + 1 > buf_size)
        return -1;
      buf[len++] = 'i';
    }


  return (ssize_t)len;
}

int
SocketHTTP2_Stream_get_priority (SocketHTTP2_Stream_T stream,
                                 SocketHTTP2_Priority *priority)
{
  assert (stream);
  assert (priority);

  *priority = stream->priority;
  return 0;
}

int
SocketHTTP2_Stream_set_priority (SocketHTTP2_Stream_T stream,
                                 const SocketHTTP2_Priority *priority)
{
  assert (stream);
  assert (priority);

  if (priority->urgency > SOCKETHTTP2_PRIORITY_MAX_URGENCY)
    return -1;

  stream->priority = *priority;
  return 0;
}

int
SocketHTTP2_send_priority_update (SocketHTTP2_Conn_T conn,
                                  uint32_t stream_id,
                                  const SocketHTTP2_Priority *priority)
{
  SocketHTTP2_FrameHeader header;
  unsigned char payload[SOCKETHTTP2_PRIORITY_UPDATE_MAX_PAYLOAD];
  char priority_field[SOCKETHTTP2_PRIORITY_FIELD_MAX_LEN];
  ssize_t priority_len;
  size_t payload_len;

  assert (conn);
  assert (priority);

  if (stream_id == 0)
    return -1;


  priority_len = SocketHTTP2_Priority_serialize (
      priority, priority_field, sizeof (priority_field));
  if (priority_len < 0)
    return -1;


  payload_len = PRIORITY_UPDATE_STREAM_ID_SIZE + (size_t)priority_len;
  if (payload_len > sizeof (payload))
    return -1;


  write_u31_be (payload, stream_id);


  if (priority_len > 0)
    memcpy (payload + PRIORITY_UPDATE_STREAM_ID_SIZE,
            priority_field,
            (size_t)priority_len);


  header.length = (uint32_t)payload_len;
  header.type = HTTP2_FRAME_PRIORITY_UPDATE;
  header.flags = 0;
  header.stream_id = 0;

  SOCKET_LOG_DEBUG_MSG ("Sending PRIORITY_UPDATE: stream=%u u=%d i=%d",
                        stream_id,
                        priority->urgency,
                        priority->incremental);

  return http2_frame_send (conn, &header, payload, payload_len);
}

int
http2_process_priority_update (SocketHTTP2_Conn_T conn,
                               const SocketHTTP2_FrameHeader *header,
                               const unsigned char *payload)
{
  uint32_t prioritized_stream_id;
  SocketHTTP2_Stream_T stream;
  SocketHTTP2_Priority priority;

  assert (conn);
  assert (header);
  assert (payload || header->length == 0);


  if (header->stream_id != 0)
    {
      SOCKET_LOG_WARN_MSG ("PRIORITY_UPDATE received on stream %u (must be 0)",
                           header->stream_id);
      http2_send_connection_error (conn, HTTP2_PROTOCOL_ERROR);
      return -1;
    }


  if (header->length < PRIORITY_UPDATE_MIN_PAYLOAD_SIZE)
    {
      SOCKET_LOG_WARN_MSG ("PRIORITY_UPDATE frame too small: %u bytes",
                           header->length);
      http2_send_connection_error (conn, HTTP2_FRAME_SIZE_ERROR);
      return -1;
    }


  prioritized_stream_id = read_u31_be (payload);


  if (prioritized_stream_id == 0)
    {
      SOCKET_LOG_WARN_MSG ("PRIORITY_UPDATE with zero Prioritized Stream ID");
      http2_send_connection_error (conn, HTTP2_PROTOCOL_ERROR);
      return -1;
    }


  int expected_parity = (conn->role == HTTP2_ROLE_SERVER) ? 1 : 0;
  if ((prioritized_stream_id & 1U) != (unsigned int)expected_parity)
    {
      SOCKET_LOG_WARN_MSG (
          "PRIORITY_UPDATE for wrong-parity stream %u (role=%d)",
          prioritized_stream_id,
          conn->role);
      http2_send_connection_error (conn, HTTP2_PROTOCOL_ERROR);
      return -1;
    }


  SocketHTTP2_Priority_init (&priority);
  if (header->length > PRIORITY_UPDATE_MIN_PAYLOAD_SIZE)
    {
      const char *priority_value
          = (const char *)(payload + PRIORITY_UPDATE_STREAM_ID_SIZE);
      size_t priority_len = header->length - PRIORITY_UPDATE_STREAM_ID_SIZE;

      if (SocketHTTP2_Priority_parse (priority_value, priority_len, &priority)
          < 0)
        {
          SOCKET_LOG_DEBUG_MSG ("PRIORITY_UPDATE parse error, using defaults");
          SocketHTTP2_Priority_init (&priority);
        }
    }


  stream = http2_stream_lookup (conn, prioritized_stream_id);
  if (stream)
    {
      stream->priority = priority;
      SOCKET_LOG_DEBUG_MSG ("PRIORITY_UPDATE applied: stream=%u u=%d i=%d",
                            prioritized_stream_id,
                            priority.urgency,
                            priority.incremental);
    }
  else
    {
      SOCKET_LOG_DEBUG_MSG ("PRIORITY_UPDATE for unknown stream %u ignored",
                            prioritized_stream_id);
    }

  return 0;
}
