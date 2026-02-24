/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "quic/SocketQUICVersion.h"
#include "quic/SocketQUICConnectionID.h"
#include "core/SocketUtil.h"

#include <stdint.h>
#include <string.h>


int
SocketQUICVersion_create_negotiation (const SocketQUICConnectionID_T *dcid,
                                      const SocketQUICConnectionID_T *scid,
                                      const uint32_t *versions,
                                      size_t count,
                                      uint8_t *output,
                                      size_t output_size)
{
  if (!dcid || !scid || !versions || !output)
    return -QUIC_VERSION_NEG_ERROR_NULL;

  if (count == 0)
    return -QUIC_VERSION_NEG_ERROR_LENGTH;


  if (count > SIZE_MAX / 4)
    return -QUIC_VERSION_NEG_ERROR_LENGTH;


  size_t fixed_overhead = 1 + 4 + 1 + dcid->len + 1 + scid->len;


  size_t version_list_size = count * 4;
  if (fixed_overhead > SIZE_MAX - version_list_size)
    return -QUIC_VERSION_NEG_ERROR_LENGTH;

  size_t required = fixed_overhead + version_list_size;

  if (output_size < required)
    return -QUIC_VERSION_NEG_ERROR_BUFFER;

  size_t pos = 0;


  output[pos++] = 0x80;


  output[pos++] = 0x00;
  output[pos++] = 0x00;
  output[pos++] = 0x00;
  output[pos++] = 0x00;


  output[pos++] = dcid->len;
  if (dcid->len > 0)
    {
      memcpy (&output[pos], dcid->data, dcid->len);
      pos += dcid->len;
    }


  output[pos++] = scid->len;
  if (scid->len > 0)
    {
      memcpy (&output[pos], scid->data, scid->len);
      pos += scid->len;
    }


  for (size_t i = 0; i < count; i++)
    {
      socket_util_pack_be32 (&output[pos], versions[i]);
      pos += 4;
    }

  return (int)pos;
}


SocketQUICVersion_NegResult
SocketQUICVersion_parse_negotiation (const uint8_t *data,
                                     size_t len,
                                     SocketQUICConnectionID_T *dcid,
                                     SocketQUICConnectionID_T *scid,
                                     uint32_t *versions_out,
                                     size_t max_versions,
                                     size_t *count_out)
{
  if (!data || !dcid || !scid || !versions_out || !count_out)
    return QUIC_VERSION_NEG_ERROR_NULL;


  if (len < 7)
    return QUIC_VERSION_NEG_ERROR_PARSE;

  size_t pos = 0;


  uint8_t first_byte = data[pos++];
  if ((first_byte & 0x80) == 0)
    return QUIC_VERSION_NEG_ERROR_PARSE;


  uint32_t version = socket_util_unpack_be32 (&data[pos]);
  pos += 4;

  if (version != QUIC_VERSION_NEGOTIATION)
    return QUIC_VERSION_NEG_ERROR_PARSE;


  if (pos >= len)
    return QUIC_VERSION_NEG_ERROR_PARSE;

  uint8_t dcid_len = data[pos++];
  if (dcid_len > QUIC_CONNID_MAX_LEN)
    return QUIC_VERSION_NEG_ERROR_LENGTH;

  if (pos + dcid_len > len)
    return QUIC_VERSION_NEG_ERROR_PARSE;

  SocketQUICConnectionID_init (dcid);
  if (dcid_len > 0)
    {
      memcpy (dcid->data, &data[pos], dcid_len);
      dcid->len = dcid_len;
      pos += dcid_len;
    }


  if (pos >= len)
    return QUIC_VERSION_NEG_ERROR_PARSE;

  uint8_t scid_len = data[pos++];
  if (scid_len > QUIC_CONNID_MAX_LEN)
    return QUIC_VERSION_NEG_ERROR_LENGTH;

  if (pos + scid_len > len)
    return QUIC_VERSION_NEG_ERROR_PARSE;

  SocketQUICConnectionID_init (scid);
  if (scid_len > 0)
    {
      memcpy (scid->data, &data[pos], scid_len);
      scid->len = scid_len;
      pos += scid_len;
    }


  size_t remaining = len - pos;


  if (remaining % 4 != 0)
    return QUIC_VERSION_NEG_ERROR_PARSE;

  size_t version_count = remaining / 4;
  size_t versions_to_copy
      = version_count < max_versions ? version_count : max_versions;

  for (size_t i = 0; i < versions_to_copy; i++)
    {
      versions_out[i] = socket_util_unpack_be32 (&data[pos]);
      pos += 4;
    }

  *count_out = versions_to_copy;

  return QUIC_VERSION_NEG_OK;
}
