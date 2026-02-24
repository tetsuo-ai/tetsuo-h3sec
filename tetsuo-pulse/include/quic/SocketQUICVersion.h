/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICVERSION_INCLUDED
#define SOCKETQUICVERSION_INCLUDED

#include <stddef.h>
#include <stdint.h>


typedef enum
{


  QUIC_VERSION_NEGOTIATION = 0x00000000,


  QUIC_VERSION_1 = 0x00000001,


  QUIC_VERSION_2 = 0x6b3343cf

} SocketQUIC_Version;


#define QUIC_VERSION_IS_GREASE(v) (((v) & 0x0f0f0f0f) == 0x0a0a0a0a)


#define QUIC_VERSION_GREASE(nibble)                                            \
  ((((uint32_t)(nibble) & 0x0f) << 28) | 0x0a0a0a0a                            \
   | (((uint32_t)(nibble) & 0x0f) << 20) | (((uint32_t)(nibble) & 0x0f) << 12) \
   | (((uint32_t)(nibble) & 0x0f) << 4))


#define QUIC_VERSION_IS_IETF_RESERVED(v) (((v) & 0xFFFF0000) == 0)


#define QUIC_VERSION_IS_SUPPORTED(v) \
  ((v) == QUIC_VERSION_1 || (v) == QUIC_VERSION_2)


#define QUIC_VERSION_IS_REAL(v) \
  ((v) != QUIC_VERSION_NEGOTIATION && !QUIC_VERSION_IS_GREASE (v))


static inline int
SocketQUIC_version_is_valid (uint32_t version)
{
  if (version == QUIC_VERSION_NEGOTIATION)
    return 0;


  if (QUIC_VERSION_IS_GREASE (version))
    return 0;


  return QUIC_VERSION_IS_SUPPORTED (version);
}


static inline int
SocketQUIC_version_needs_negotiation (uint32_t version)
{
  if (version == QUIC_VERSION_NEGOTIATION)
    return 0;


  if (QUIC_VERSION_IS_SUPPORTED (version))
    return 0;

  return 1;
}


static inline const char *
SocketQUIC_version_string (uint32_t version)
{
  switch (version)
    {
    case QUIC_VERSION_NEGOTIATION:
      return "VERSION_NEGOTIATION";
    case QUIC_VERSION_1:
      return "QUICv1 (RFC 9000)";
    case QUIC_VERSION_2:
      return "QUICv2 (RFC 9369)";
    default:
      if (QUIC_VERSION_IS_GREASE (version))
        return "GREASE";
      return "UNKNOWN";
    }
}


static inline const uint32_t *
SocketQUIC_supported_versions (size_t *count)
{
  static const uint32_t versions[] = { QUIC_VERSION_1, QUIC_VERSION_2 };

  if (count)
    *count = sizeof (versions) / sizeof (versions[0]);

  return versions;
}


struct SocketQUICConnectionID;
typedef struct SocketQUICConnectionID SocketQUICConnectionID_T;


typedef enum
{
  QUIC_VERSION_NEG_OK = 0,
  QUIC_VERSION_NEG_ERROR_NULL,
  QUIC_VERSION_NEG_ERROR_BUFFER,
  QUIC_VERSION_NEG_ERROR_LENGTH,
  QUIC_VERSION_NEG_ERROR_PARSE
} SocketQUICVersion_NegResult;


extern int
SocketQUICVersion_create_negotiation (const SocketQUICConnectionID_T *dcid,
                                      const SocketQUICConnectionID_T *scid,
                                      const uint32_t *versions,
                                      size_t count,
                                      uint8_t *output,
                                      size_t output_size);


extern SocketQUICVersion_NegResult
SocketQUICVersion_parse_negotiation (const uint8_t *data,
                                     size_t len,
                                     SocketQUICConnectionID_T *dcid,
                                     SocketQUICConnectionID_T *scid,
                                     uint32_t *versions_out,
                                     size_t max_versions,
                                     size_t *count_out);


#endif
