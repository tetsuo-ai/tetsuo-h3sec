/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "deflate/SocketDeflate.h"


static inline uint16_t
read_le16 (const uint8_t *p)
{
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}


static inline uint32_t
read_le32 (const uint8_t *p)
{
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}


static size_t
find_null (const uint8_t *data, size_t len)
{
  for (size_t i = 0; i < len; i++)
    {
      if (data[i] == 0)
        return i;
    }
  return len;
}


static SocketDeflate_Result
parse_fextra (const uint8_t *data, size_t len, size_t *pos)
{
  if (len < *pos + 2)
    return DEFLATE_INCOMPLETE;

  uint16_t xlen = read_le16 (data + *pos);
  *pos += 2;


  if (xlen > len || *pos > len - xlen)
    return DEFLATE_INCOMPLETE;

  *pos += xlen;
  return DEFLATE_OK;
}


static SocketDeflate_Result
parse_null_string (const uint8_t *data,
                   size_t len,
                   size_t *pos,
                   const uint8_t **out_str)
{
  if (*pos >= len)
    return DEFLATE_INCOMPLETE;

  size_t null_pos = find_null (data + *pos, len - *pos);
  if (null_pos == len - *pos)
    return DEFLATE_INCOMPLETE;

  *out_str = data + *pos;
  *pos += null_pos + 1;
  return DEFLATE_OK;
}


static SocketDeflate_Result
verify_fhcrc (const uint8_t *data, size_t len, size_t *pos)
{
  if (len < *pos + 2)
    return DEFLATE_INCOMPLETE;

  uint16_t stored = read_le16 (data + *pos);
  uint16_t computed = (uint16_t)(SocketDeflate_crc32 (0, data, *pos) & 0xFFFF);

  if (stored != computed)
    return DEFLATE_ERROR_GZIP_HCRC;

  *pos += 2;
  return DEFLATE_OK;
}


static void
parse_fixed_fields (const uint8_t *data, SocketDeflate_GzipHeader *header)
{
  header->method = data[2];
  header->flags = data[3];
  header->mtime = read_le32 (data + 4);
  header->xfl = data[8];
  header->os = data[9];
  header->filename = NULL;
  header->comment = NULL;
}


static SocketDeflate_Result
validate_gzip_magic (const uint8_t *data, size_t len)
{
  if (len < GZIP_HEADER_MIN_SIZE)
    return DEFLATE_INCOMPLETE;

  if (data[0] != GZIP_MAGIC_0 || data[1] != GZIP_MAGIC_1)
    return DEFLATE_ERROR_GZIP_MAGIC;

  if (data[2] != GZIP_METHOD_DEFLATE)
    return DEFLATE_ERROR_GZIP_METHOD;

  return DEFLATE_OK;
}


static SocketDeflate_Result
parse_optional_fields (const uint8_t *data,
                       size_t len,
                       size_t *pos,
                       SocketDeflate_GzipHeader *header)
{
  SocketDeflate_Result result;

  if (header->flags & GZIP_FLAG_FEXTRA)
    {
      result = parse_fextra (data, len, pos);
      if (result != DEFLATE_OK)
        return result;
    }

  if (header->flags & GZIP_FLAG_FNAME)
    {
      result = parse_null_string (data, len, pos, &header->filename);
      if (result != DEFLATE_OK)
        return result;
    }

  if (header->flags & GZIP_FLAG_FCOMMENT)
    {
      result = parse_null_string (data, len, pos, &header->comment);
      if (result != DEFLATE_OK)
        return result;
    }

  if (header->flags & GZIP_FLAG_FHCRC)
    {
      result = verify_fhcrc (data, len, pos);
      if (result != DEFLATE_OK)
        return result;
    }

  return DEFLATE_OK;
}


SocketDeflate_Result
SocketDeflate_gzip_parse_header (const uint8_t *data,
                                 size_t len,
                                 SocketDeflate_GzipHeader *header)
{
  SocketDeflate_Result result;
  size_t pos;

  if (data == NULL || header == NULL)
    return DEFLATE_ERROR;

  result = validate_gzip_magic (data, len);
  if (result != DEFLATE_OK)
    return result;

  parse_fixed_fields (data, header);
  pos = GZIP_HEADER_MIN_SIZE;

  result = parse_optional_fields (data, len, &pos, header);
  if (result != DEFLATE_OK)
    return result;

  header->header_size = pos;
  return DEFLATE_OK;
}


SocketDeflate_Result
SocketDeflate_gzip_verify_trailer (const uint8_t *trailer,
                                   uint32_t computed_crc,
                                   uint32_t computed_size)
{
  uint32_t stored_crc;
  uint32_t stored_size;

  if (trailer == NULL)
    return DEFLATE_ERROR;


  stored_crc = read_le32 (trailer);
  stored_size = read_le32 (trailer + 4);


  if (stored_crc != computed_crc)
    return DEFLATE_ERROR_GZIP_CRC;


  if (stored_size != computed_size)
    return DEFLATE_ERROR_GZIP_SIZE;

  return DEFLATE_OK;
}


static const char *os_names[] = {
  "FAT",       "Amiga", "VMS",       "Unix",         "VM/CMS",
  "Atari TOS", "HPFS",  "Macintosh", "Z-System",     "CP/M",
  "TOPS-20",   "NTFS",  "QDOS",      "Acorn RISCOS",
};

#define OS_NAMES_COUNT (sizeof (os_names) / sizeof (os_names[0]))


int
SocketDeflate_gzip_is_valid_os (uint8_t os)
{
  return (os < OS_NAMES_COUNT) || (os == GZIP_OS_UNKNOWN);
}


const char *
SocketDeflate_gzip_os_string (uint8_t os)
{
  if (os < OS_NAMES_COUNT)
    return os_names[os];

  if (os == GZIP_OS_UNKNOWN)
    return "unknown";

  return "reserved";
}
