/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQPACK_DECODER_STREAM_INCLUDED
#define SOCKETQPACK_DECODER_STREAM_INCLUDED

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/Arena.h"
#include "http/qpack/SocketQPACK.h"
#include "http/qpack/SocketQPACKEncoderStream.h"


#define QPACK_DINSTR_SECTION_ACK_MASK 0x80
#define QPACK_DINSTR_SECTION_ACK_PREFIX 7


#define QPACK_DINSTR_STREAM_CANCEL_MASK 0x40
#define QPACK_DINSTR_STREAM_CANCEL_PREFIX 6


#define QPACK_DINSTR_INSERT_COUNT_INC_MASK 0x00
#define QPACK_DINSTR_INSERT_COUNT_INC_PREFIX 6


#ifndef QPACK_DECODER_STREAM_DEFAULT_BUFSIZE
#define QPACK_DECODER_STREAM_DEFAULT_BUFSIZE 256
#endif


#ifndef QPACK_DECODER_STREAM_MAX_BUFSIZE
#define QPACK_DECODER_STREAM_MAX_BUFSIZE (64 * 1024)
#endif


typedef struct SocketQPACK_DecoderStream *SocketQPACK_DecoderStream_T;


extern SocketQPACK_DecoderStream_T
SocketQPACK_DecoderStream_new (Arena_T arena, uint64_t stream_id);


extern SocketQPACKStream_Result
SocketQPACK_DecoderStream_init (SocketQPACK_DecoderStream_T stream);


extern SocketQPACKStream_Result
SocketQPACK_DecoderStream_validate_type (uint8_t type_byte);


extern SocketQPACKStream_Result
SocketQPACK_DecoderStream_validate_id (SocketQPACK_DecoderStream_T stream,
                                       uint64_t stream_id);


extern bool
SocketQPACK_DecoderStream_is_open (SocketQPACK_DecoderStream_T stream);


extern uint64_t
SocketQPACK_DecoderStream_get_id (SocketQPACK_DecoderStream_T stream);


extern SocketQPACKStream_Result
SocketQPACK_DecoderStream_write_section_ack (SocketQPACK_DecoderStream_T stream,
                                             uint64_t stream_id);


extern SocketQPACKStream_Result SocketQPACK_DecoderStream_write_stream_cancel (
    SocketQPACK_DecoderStream_T stream, uint64_t stream_id);


extern SocketQPACKStream_Result
SocketQPACK_DecoderStream_write_insert_count_inc (
    SocketQPACK_DecoderStream_T stream, uint64_t increment);


extern const unsigned char *
SocketQPACK_DecoderStream_get_buffer (SocketQPACK_DecoderStream_T stream,
                                      size_t *len);


extern SocketQPACKStream_Result
SocketQPACK_DecoderStream_reset_buffer (SocketQPACK_DecoderStream_T stream);


extern size_t
SocketQPACK_DecoderStream_buffer_size (SocketQPACK_DecoderStream_T stream);


typedef enum
{
  QPACK_DINSTR_TYPE_SECTION_ACK,
  QPACK_DINSTR_TYPE_STREAM_CANCEL,
  QPACK_DINSTR_TYPE_INSERT_COUNT_INC,
  QPACK_DINSTR_TYPE_UNKNOWN
} SocketQPACK_DecoderInstrType;


typedef struct
{
  SocketQPACK_DecoderInstrType type;
  uint64_t value;
} SocketQPACK_DecoderInstruction;


extern SocketQPACK_DecoderInstrType
SocketQPACK_identify_decoder_instruction (uint8_t first_byte);


extern SocketQPACKStream_Result
SocketQPACK_decode_section_ack (const unsigned char *input,
                                size_t input_len,
                                uint64_t *stream_id,
                                size_t *consumed);


extern SocketQPACKStream_Result
SocketQPACK_decode_stream_cancel (const unsigned char *input,
                                  size_t input_len,
                                  uint64_t *stream_id,
                                  size_t *consumed);


extern SocketQPACKStream_Result
SocketQPACK_stream_cancel_validate_id (uint64_t stream_id);


extern SocketQPACKStream_Result
SocketQPACK_stream_cancel_release_refs (SocketQPACK_Table_T table,
                                        uint64_t stream_id);


extern SocketQPACKStream_Result
SocketQPACK_decode_insert_count_inc (const unsigned char *input,
                                     size_t input_len,
                                     uint64_t *increment,
                                     size_t *consumed);


extern SocketQPACKStream_Result
SocketQPACK_encode_insert_count_inc (unsigned char *output,
                                     size_t output_size,
                                     uint64_t increment,
                                     size_t *bytes_written);


extern SocketQPACKStream_Result
SocketQPACK_apply_insert_count_inc (uint64_t *known_received_count,
                                    uint64_t insert_count,
                                    uint64_t increment);


extern SocketQPACKStream_Result
SocketQPACK_validate_insert_count_inc (uint64_t known_received_count,
                                       uint64_t insert_count,
                                       uint64_t increment);


extern SocketQPACKStream_Result
SocketQPACK_decode_decoder_instruction (const unsigned char *input,
                                        size_t input_len,
                                        SocketQPACK_DecoderInstruction *instr,
                                        size_t *consumed);


typedef struct SocketQPACK_AckState *SocketQPACK_AckState_T;


extern SocketQPACK_AckState_T SocketQPACK_AckState_new (Arena_T arena);


extern SocketQPACKStream_Result
SocketQPACK_AckState_register_section (SocketQPACK_AckState_T state,
                                       uint64_t stream_id,
                                       uint64_t required_insert_count);


extern SocketQPACKStream_Result
SocketQPACK_AckState_process_section_ack (SocketQPACK_AckState_T state,
                                          uint64_t stream_id,
                                          uint64_t insert_count);


extern SocketQPACKStream_Result
SocketQPACK_AckState_process_stream_cancel (SocketQPACK_AckState_T state,
                                            uint64_t stream_id);


extern SocketQPACKStream_Result
SocketQPACK_AckState_process_insert_count_inc (SocketQPACK_AckState_T state,
                                               uint64_t increment);


extern uint64_t
SocketQPACK_AckState_get_known_received_count (SocketQPACK_AckState_T state);


extern bool SocketQPACK_AckState_can_evict (SocketQPACK_AckState_T state,
                                            uint64_t abs_index);


typedef struct SocketQPACK_DecoderSync *SocketQPACK_DecoderSync_T;


extern SocketQPACK_DecoderSync_T
SocketQPACK_DecoderSync_new (Arena_T arena,
                             SocketQPACK_DecoderStream_T decoder_stream);


extern SocketQPACKStream_Result
SocketQPACK_DecoderSync_on_section_decoded (SocketQPACK_DecoderSync_T sync,
                                            uint64_t stream_id,
                                            uint64_t required_insert_count);


extern SocketQPACKStream_Result
SocketQPACK_DecoderSync_on_stream_reset (SocketQPACK_DecoderSync_T sync,
                                         uint64_t stream_id);


extern SocketQPACKStream_Result
SocketQPACK_DecoderSync_on_insert_received (SocketQPACK_DecoderSync_T sync,
                                            uint64_t count);


extern SocketQPACKStream_Result
SocketQPACK_DecoderSync_flush (SocketQPACK_DecoderSync_T sync);


extern uint64_t
SocketQPACK_DecoderSync_get_insert_count (SocketQPACK_DecoderSync_T sync);


extern uint64_t
SocketQPACK_DecoderSync_get_acknowledged_count (SocketQPACK_DecoderSync_T sync);


extern SocketQPACKStream_Result
SocketQPACK_DecoderSync_set_coalesce_threshold (SocketQPACK_DecoderSync_T sync,
                                                uint64_t threshold);


extern uint64_t
SocketQPACK_DecoderSync_get_coalesce_threshold (SocketQPACK_DecoderSync_T sync);


#endif
