/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETHTTP3_FRAME_INCLUDED
#define SOCKETHTTP3_FRAME_INCLUDED

#include <stddef.h>
#include <stdint.h>


typedef enum
{
  HTTP3_PARSE_OK = 0,
  HTTP3_PARSE_INCOMPLETE,
  HTTP3_PARSE_ERROR
} SocketHTTP3_ParseResult;


typedef enum
{
  HTTP3_STREAM_CONTROL,
  HTTP3_STREAM_REQUEST,
  HTTP3_STREAM_PUSH
} SocketHTTP3_StreamContext;


typedef struct
{
  uint64_t type;
  uint64_t length;
} SocketHTTP3_FrameHeader;


typedef struct
{
  uint64_t max_field_section_size;
  uint64_t qpack_max_table_capacity;
  uint64_t qpack_blocked_streams;
} SocketHTTP3_Settings;


#define HTTP3_SETTINGS_MAX_WRITE_SIZE 48


SocketHTTP3_ParseResult
SocketHTTP3_Frame_parse_header (const uint8_t *buf,
                                size_t buflen,
                                SocketHTTP3_FrameHeader *header,
                                size_t *consumed);


int SocketHTTP3_Frame_write_header (uint64_t type,
                                    uint64_t length,
                                    uint8_t *buf,
                                    size_t buflen);


void SocketHTTP3_Settings_init (SocketHTTP3_Settings *settings);


int SocketHTTP3_Settings_parse (const uint8_t *buf,
                                size_t len,
                                SocketHTTP3_Settings *settings);


int SocketHTTP3_Settings_write (const SocketHTTP3_Settings *settings,
                                uint8_t *buf,
                                size_t buflen);


int SocketHTTP3_Goaway_parse (const uint8_t *buf, size_t len, uint64_t *id);


int SocketHTTP3_Goaway_write (uint64_t id, uint8_t *buf, size_t buflen);


int SocketHTTP3_MaxPushId_parse (const uint8_t *buf, size_t len, uint64_t *id);


int SocketHTTP3_MaxPushId_write (uint64_t id, uint8_t *buf, size_t buflen);


int SocketHTTP3_CancelPush_parse (const uint8_t *buf,
                                  size_t len,
                                  uint64_t *push_id);


int
SocketHTTP3_CancelPush_write (uint64_t push_id, uint8_t *buf, size_t buflen);


int SocketHTTP3_PushPromise_parse_id (const uint8_t *buf,
                                      size_t len,
                                      uint64_t *push_id,
                                      size_t *payload_offset);


uint64_t SocketHTTP3_Frame_validate (uint64_t frame_type,
                                     SocketHTTP3_StreamContext stream_type,
                                     int is_first_frame);

#endif
