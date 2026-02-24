/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <string.h>

#include "h3sec.h"
#include "h3sec_internal.h"
#include "http/SocketHTTP3-constants.h"
#include "http/SocketHTTP3-frame.h"
#include "quic/SocketQUICVarInt.h"


#define QPACK_LITERAL_NAME_PREFIX_BITS 3
#define QPACK_LITERAL_NAME_MASK 0x20

size_t
h3sec_build_frame (uint8_t *buf,
                   size_t cap,
                   uint64_t type,
                   const uint8_t *payload,
                   size_t payload_len)
{
  uint8_t hdr[H3SEC_FRAME_HEADER_MAX];
  int hdr_len
      = SocketHTTP3_Frame_write_header (type, payload_len, hdr, sizeof (hdr));
  if (hdr_len < 0)
    return 0;

  if ((size_t)hdr_len + payload_len > cap)
    return 0;

  memcpy (buf, hdr, (size_t)hdr_len);
  if (payload && payload_len > 0)
    memcpy (buf + hdr_len, payload, payload_len);

  return (size_t)hdr_len + payload_len;
}

size_t
h3sec_build_settings_frame (uint8_t *buf, size_t cap)
{
  SocketHTTP3_Settings settings;
  SocketHTTP3_Settings_init (&settings);

  uint8_t payload[HTTP3_SETTINGS_MAX_WRITE_SIZE];
  int payload_len
      = SocketHTTP3_Settings_write (&settings, payload, sizeof (payload));
  if (payload_len < 0)
    return 0;

  return h3sec_build_frame (
      buf, cap, HTTP3_FRAME_SETTINGS, payload, (size_t)payload_len);
}

size_t
h3sec_build_goaway_frame (uint8_t *buf, size_t cap, uint64_t id)
{
  uint8_t payload[QUIC_VARINT_MAX_SIZE];
  int payload_len = SocketHTTP3_Goaway_write (id, payload, sizeof (payload));
  if (payload_len < 0)
    return 0;

  return h3sec_build_frame (
      buf, cap, HTTP3_FRAME_GOAWAY, payload, (size_t)payload_len);
}

size_t
h3sec_build_push_promise_frame (uint8_t *buf, size_t cap, uint64_t push_id)
{
  uint8_t payload[QUIC_VARINT_MAX_SIZE + 2];
  size_t pos = 0;

  size_t id_len = SocketQUICVarInt_encode (
      push_id, payload + pos, sizeof (payload) - pos);
  if (id_len == 0)
    return 0;
  pos += id_len;

  payload[pos++] = 0x00;
  payload[pos++] = 0x00;

  return h3sec_build_frame (buf, cap, HTTP3_FRAME_PUSH_PROMISE, payload, pos);
}

size_t
h3sec_build_cancel_push_frame (uint8_t *buf, size_t cap, uint64_t push_id)
{
  uint8_t payload[QUIC_VARINT_MAX_SIZE];
  int payload_len
      = SocketHTTP3_CancelPush_write (push_id, payload, sizeof (payload));
  if (payload_len < 0)
    return 0;

  return h3sec_build_frame (
      buf, cap, HTTP3_FRAME_CANCEL_PUSH, payload, (size_t)payload_len);
}

size_t
h3sec_build_max_push_id_frame (uint8_t *buf, size_t cap, uint64_t push_id)
{
  uint8_t payload[QUIC_VARINT_MAX_SIZE];
  int payload_len
      = SocketHTTP3_MaxPushId_write (push_id, payload, sizeof (payload));
  if (payload_len < 0)
    return 0;

  return h3sec_build_frame (
      buf, cap, HTTP3_FRAME_MAX_PUSH_ID, payload, (size_t)payload_len);
}

size_t
h3sec_build_literal_headers (uint8_t *buf,
                             size_t cap,
                             const h3sec_header_pair *headers,
                             size_t header_count)
{
  size_t pos = 0;


  size_t prefix_len
      = h3sec_build_field_section_prefix (buf + pos, cap - pos, 0, 0, 0);
  if (prefix_len == 0)
    return 0;
  pos += prefix_len;

  for (size_t i = 0; i < header_count; i++)
    {
      const h3sec_header_pair *h = &headers[i];

      if (pos >= cap)
        return 0;


      size_t name_hdr_len = encode_prefix_int (buf + pos,
                                               cap - pos,
                                               h->name_len,
                                               QPACK_LITERAL_NAME_PREFIX_BITS,
                                               QPACK_LITERAL_NAME_MASK);
      if (name_hdr_len == 0)
        return 0;
      pos += name_hdr_len;

      if (pos + h->name_len > cap)
        return 0;
      memcpy (buf + pos, h->name, h->name_len);
      pos += h->name_len;

      size_t val_hdr_len = encode_string_literal (
          buf + pos, cap - pos, h->value, h->value_len);
      if (val_hdr_len == 0)
        return 0;
      pos += val_hdr_len;
    }

  return pos;
}
