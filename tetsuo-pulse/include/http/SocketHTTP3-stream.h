/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETHTTP3_STREAM_INCLUDED
#define SOCKETHTTP3_STREAM_INCLUDED

#include <stdint.h>

#include "core/Arena.h"


typedef enum
{
  H3_STREAM_ROLE_REQUEST,
  H3_STREAM_ROLE_CONTROL,
  H3_STREAM_ROLE_PUSH,
  H3_STREAM_ROLE_QPACK_ENCODER,
  H3_STREAM_ROLE_QPACK_DECODER,
  H3_STREAM_ROLE_UNKNOWN
} SocketHTTP3_StreamRole;


#define H3_STREAM_ID_NONE ((int64_t) - 1)


typedef struct SocketHTTP3_StreamMap *SocketHTTP3_StreamMap_T;


SocketHTTP3_StreamMap_T SocketHTTP3_StreamMap_new (Arena_T arena);


uint64_t SocketHTTP3_StreamMap_register (SocketHTTP3_StreamMap_T map,
                                         uint64_t stream_id,
                                         uint64_t stream_type);


SocketHTTP3_StreamRole
SocketHTTP3_StreamMap_role (SocketHTTP3_StreamMap_T map, uint64_t stream_id);


int SocketHTTP3_StreamMap_critical_streams_ready (SocketHTTP3_StreamMap_T map);


int64_t SocketHTTP3_StreamMap_get_control (SocketHTTP3_StreamMap_T map);


int64_t SocketHTTP3_StreamMap_get_qpack_encoder (SocketHTTP3_StreamMap_T map);


int64_t SocketHTTP3_StreamMap_get_qpack_decoder (SocketHTTP3_StreamMap_T map);


void SocketHTTP3_StreamMap_set_local_control (SocketHTTP3_StreamMap_T map,
                                              uint64_t id);


void SocketHTTP3_StreamMap_set_local_qpack_encoder (SocketHTTP3_StreamMap_T map,
                                                    uint64_t id);


void SocketHTTP3_StreamMap_set_local_qpack_decoder (SocketHTTP3_StreamMap_T map,
                                                    uint64_t id);


const char *SocketHTTP3_StreamRole_name (SocketHTTP3_StreamRole role);

#endif
