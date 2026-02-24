/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQPACK_ENCODER_STREAM_INCLUDED
#define SOCKETQPACK_ENCODER_STREAM_INCLUDED

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/Arena.h"
#include "http/qpack/SocketQPACK.h"


#define QPACK_ENCODER_STREAM_TYPE 0x02


#define QPACK_DECODER_STREAM_TYPE 0x03


typedef enum
{
  QPACK_STREAM_OK = 0,
  QPACK_STREAM_ERR_BUFFER_FULL,
  QPACK_STREAM_ERR_ALREADY_INIT,
  QPACK_STREAM_ERR_NOT_INIT,
  QPACK_STREAM_ERR_INVALID_TYPE,
  QPACK_STREAM_ERR_CLOSED_CRITICAL,
  QPACK_STREAM_ERR_NULL_PARAM,
  QPACK_STREAM_ERR_INVALID_INDEX,
  QPACK_STREAM_ERR_CAPACITY_EXCEED,
  QPACK_STREAM_ERR_INTERNAL
} SocketQPACKStream_Result;


#ifndef QPACK_ENCODER_STREAM_DEFAULT_BUFSIZE
#define QPACK_ENCODER_STREAM_DEFAULT_BUFSIZE 512
#endif


#ifndef QPACK_ENCODER_STREAM_MAX_BUFSIZE
#define QPACK_ENCODER_STREAM_MAX_BUFSIZE (256 * 1024)
#endif


#define QPACK_INSTR_SET_CAPACITY_MASK 0x20
#define QPACK_INSTR_SET_CAPACITY_PREFIX 5


#define QPACK_INSTR_INSERT_NAMEREF_MASK 0x80
#define QPACK_INSTR_INSERT_NAMEREF_STATIC 0x40
#define QPACK_INSTR_INSERT_NAMEREF_PREFIX 6


#define QPACK_INSTR_INSERT_LITERAL_MASK 0x40
#define QPACK_INSTR_INSERT_LITERAL_HUFFMAN 0x20
#define QPACK_INSTR_INSERT_LITERAL_PREFIX 5


#define QPACK_INSTR_DUPLICATE_MASK 0x00
#define QPACK_INSTR_DUPLICATE_PREFIX 5


#define QPACK_VALUE_HUFFMAN_MASK 0x80
#define QPACK_VALUE_LENGTH_PREFIX 7


typedef struct SocketQPACK_EncoderStream *SocketQPACK_EncoderStream_T;


extern SocketQPACK_EncoderStream_T
SocketQPACK_EncoderStream_new (Arena_T arena,
                               uint64_t stream_id,
                               uint64_t max_capacity);


extern SocketQPACKStream_Result
SocketQPACK_EncoderStream_init (SocketQPACK_EncoderStream_T stream);


extern SocketQPACKStream_Result
SocketQPACK_EncoderStream_validate_type (uint8_t type_byte);


extern bool
SocketQPACK_EncoderStream_is_open (SocketQPACK_EncoderStream_T stream);


extern uint64_t
SocketQPACK_EncoderStream_get_id (SocketQPACK_EncoderStream_T stream);


extern SocketQPACKStream_Result
SocketQPACK_EncoderStream_write_capacity (SocketQPACK_EncoderStream_T stream,
                                          uint64_t capacity);


extern SocketQPACKStream_Result SocketQPACK_EncoderStream_write_insert_nameref (
    SocketQPACK_EncoderStream_T stream,
    bool is_static,
    uint64_t name_index,
    const unsigned char *value,
    size_t value_len,
    bool use_huffman);


extern SocketQPACKStream_Result SocketQPACK_EncoderStream_write_insert_literal (
    SocketQPACK_EncoderStream_T stream,
    const unsigned char *name,
    size_t name_len,
    bool name_huffman,
    const unsigned char *value,
    size_t value_len,
    bool value_huffman);


extern SocketQPACKStream_Result
SocketQPACK_EncoderStream_write_duplicate (SocketQPACK_EncoderStream_T stream,
                                           uint64_t rel_index,
                                           uint64_t insert_count,
                                           uint64_t dropped_count);


extern const unsigned char *
SocketQPACK_EncoderStream_get_buffer (SocketQPACK_EncoderStream_T stream,
                                      size_t *len);


extern SocketQPACKStream_Result
SocketQPACK_EncoderStream_reset_buffer (SocketQPACK_EncoderStream_T stream);


extern size_t
SocketQPACK_EncoderStream_buffer_size (SocketQPACK_EncoderStream_T stream);


extern const char *
SocketQPACKStream_result_string (SocketQPACKStream_Result result);


extern uint64_t
SocketQPACKStream_result_to_h3_error (SocketQPACKStream_Result result);


typedef struct
{
  bool is_static;
  uint64_t name_index;
  const unsigned char *value;
  size_t value_len;
  bool value_huffman;
} SocketQPACK_InsertNameRef;


extern SocketQPACKStream_Result
SocketQPACK_encode_insert_nameref (unsigned char *output,
                                   size_t output_size,
                                   bool is_static,
                                   uint64_t name_index,
                                   const unsigned char *value,
                                   size_t value_len,
                                   bool use_huffman,
                                   size_t *bytes_written);


extern SocketQPACKStream_Result
SocketQPACK_decode_insert_nameref (const unsigned char *input,
                                   size_t input_len,
                                   Arena_T arena,
                                   SocketQPACK_InsertNameRef *result,
                                   size_t *consumed);


extern SocketQPACKStream_Result
SocketQPACK_validate_nameref_index (bool is_static,
                                    uint64_t name_index,
                                    uint64_t insert_count,
                                    uint64_t dropped_count);


#endif
