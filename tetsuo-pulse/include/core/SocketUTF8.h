/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETUTF8_INCLUDED
#define SOCKETUTF8_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "core/Except.h"


#define SOCKET_UTF8_MAX_BYTES 4


#define SOCKET_UTF8_MAX_CODEPOINT 0x10FFFF


#define SOCKET_UTF8_SURROGATE_MIN 0xD800


#define SOCKET_UTF8_SURROGATE_MAX 0xDFFF


#define SOCKET_UTF8_1BYTE_MAX 0x7F


#define SOCKET_UTF8_2BYTE_MAX 0x7FF


#define SOCKET_UTF8_3BYTE_MAX 0xFFFF


#define SOCKET_UTF8_4BYTE_MIN 0x10000


extern const Except_T SocketUTF8_Failed;


typedef enum
{
  UTF8_VALID = 0,
  UTF8_INVALID,
  UTF8_INCOMPLETE,
  UTF8_OVERLONG,
  UTF8_SURROGATE,
  UTF8_TOO_LARGE
} SocketUTF8_Result;


extern SocketUTF8_Result
SocketUTF8_validate (const unsigned char *data, size_t len);


extern SocketUTF8_Result SocketUTF8_validate_str (const char *str);


typedef struct SocketUTF8_State
{
  uint32_t state;
  uint8_t bytes_needed;
  uint8_t bytes_seen;
} SocketUTF8_State;


extern void SocketUTF8_init (SocketUTF8_State *state);


extern SocketUTF8_Result SocketUTF8_update (SocketUTF8_State *state,
                                            const unsigned char *data,
                                            size_t len);


extern SocketUTF8_Result SocketUTF8_finish (const SocketUTF8_State *state);


extern void SocketUTF8_reset (SocketUTF8_State *state);


extern int SocketUTF8_codepoint_len (uint32_t codepoint);


extern int SocketUTF8_sequence_len (unsigned char first_byte);


extern int SocketUTF8_encode (uint32_t codepoint, unsigned char *output);


extern SocketUTF8_Result SocketUTF8_decode (const unsigned char *data,
                                            size_t len,
                                            uint32_t *codepoint,
                                            size_t *consumed);


extern SocketUTF8_Result SocketUTF8_count_codepoints (const unsigned char *data,
                                                      size_t len,
                                                      size_t *count);


extern const char *SocketUTF8_result_string (SocketUTF8_Result result);

#endif
