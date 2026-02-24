/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <string.h>

#include "h3sec.h"
#include "h3sec_internal.h"

size_t
h3sec_build_set_capacity (uint8_t *buf, size_t cap, uint64_t capacity)
{
  return encode_prefix_int (buf, cap, capacity, 5, QPACK_SET_CAPACITY);
}

size_t
h3sec_build_insert_literal (uint8_t *buf,
                            size_t cap,
                            const char *name,
                            size_t name_len,
                            const char *value,
                            size_t value_len)
{
  size_t pos = encode_prefix_int (buf, cap, name_len, 5, 0x40);
  if (pos == 0)
    return 0;

  if (pos + name_len > cap)
    return 0;
  memcpy (buf + pos, name, name_len);
  pos += name_len;

  size_t vlen = encode_string_literal (buf + pos, cap - pos, value, value_len);
  if (vlen == 0)
    return 0;

  return pos + vlen;
}

size_t
h3sec_build_duplicate (uint8_t *buf, size_t cap, uint64_t index)
{
  return encode_prefix_int (buf, cap, index, 5, 0x00);
}

size_t
h3sec_build_insert_count_inc (uint8_t *buf, size_t cap, uint64_t increment)
{
  return encode_prefix_int (buf, cap, increment, 6, 0x00);
}

size_t
h3sec_build_field_section_prefix (uint8_t *buf,
                                  size_t cap,
                                  uint64_t required_insert_count,
                                  uint64_t base,
                                  uint64_t max_entries)
{
  uint64_t eric = 0;
  if (required_insert_count > 0 && max_entries > 0)


    eric = (required_insert_count % (2 * max_entries)) + 1;
  else if (required_insert_count > 0)
    eric = required_insert_count;

  size_t pos = encode_prefix_int (buf, cap, eric, 8, 0x00);
  if (pos == 0)
    return 0;

  int sign = (base < required_insert_count) ? 1 : 0;
  uint64_t delta_base = sign ? (required_insert_count - base - 1)
                             : (base - required_insert_count);

  uint8_t sign_mask = sign ? 0x80 : 0x00;
  size_t dlen
      = encode_prefix_int (buf + pos, cap - pos, delta_base, 7, sign_mask);
  if (dlen == 0)
    return 0;

  return pos + dlen;
}

static int
append_static_indexed_field (uint8_t *buf,
                             size_t cap,
                             size_t *pos,
                             uint8_t index)
{
  if (*pos >= cap)
    return -1;

  buf[(*pos)++] = QPACK_INDEXED_STATIC | index;
  return 0;
}

static int
append_literal_nameref (uint8_t *buf,
                        size_t cap,
                        size_t *pos,
                        uint64_t nameref_index,
                        const char *value,
                        size_t value_len)
{
  size_t ref_len = encode_prefix_int (
      buf + *pos, cap - *pos, nameref_index, 4, QPACK_LITERAL_NAMEREF_STATIC);
  if (ref_len == 0)
    return -1;
  *pos += ref_len;

  size_t val_len
      = encode_string_literal (buf + *pos, cap - *pos, value, value_len);
  if (val_len == 0 && value_len > 0)
    return -1;
  *pos += val_len;

  return 0;
}

static int
append_path_header (uint8_t *buf, size_t cap, size_t *pos, const char *path)
{
  if (path && strcmp (path, "/") == 0)
    return append_static_indexed_field (buf, cap, pos, QPACK_STATIC_PATH_SLASH);

  size_t plen = path ? strlen (path) : 1;
  const char *literal_path = path ? path : "/";

  return append_literal_nameref (
      buf, cap, pos, QPACK_STATIC_PATH_SLASH, literal_path, plen);
}

static int
append_authority_header (uint8_t *buf,
                         size_t cap,
                         size_t *pos,
                         const char *authority)
{
  size_t auth_len = authority ? strlen (authority) : 0;
  const char *auth_value = authority ? authority : "";

  return append_literal_nameref (
      buf, cap, pos, QPACK_STATIC_AUTHORITY, auth_value, auth_len);
}

size_t
h3sec_build_static_get_headers (uint8_t *buf,
                                size_t cap,
                                const char *authority,
                                const char *path)
{
  size_t pos = 0;

  size_t prefix_len
      = h3sec_build_field_section_prefix (buf + pos, cap - pos, 0, 0, 0);
  if (prefix_len == 0)
    return 0;
  pos += prefix_len;


  if (append_static_indexed_field (buf, cap, &pos, QPACK_STATIC_METHOD_GET) < 0)
    return 0;


  if (append_static_indexed_field (buf, cap, &pos, QPACK_STATIC_SCHEME_HTTPS)
      < 0)
    return 0;


  if (append_path_header (buf, cap, &pos, path) < 0)
    return 0;


  if (append_authority_header (buf, cap, &pos, authority) < 0)
    return 0;

  return pos;
}
