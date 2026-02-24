/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQPACK_INCLUDED
#define SOCKETQPACK_INCLUDED

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/Arena.h"
#include "core/Except.h"

#if defined(__GNUC__) || defined(__clang__)
#define QPACK_WARN_UNUSED __attribute__ ((warn_unused_result))
#else
#define QPACK_WARN_UNUSED
#endif


#if defined(__GNUC__) || defined(__clang__)
#define QPACK_NONNULL(...) __attribute__ ((nonnull (__VA_ARGS__)))
#else
#define QPACK_NONNULL(...)
#endif

#ifndef SOCKETQPACK_DEFAULT_TABLE_SIZE
#define SOCKETQPACK_DEFAULT_TABLE_SIZE 4096
#endif

#ifndef SOCKETQPACK_MAX_TABLE_SIZE
#define SOCKETQPACK_MAX_TABLE_SIZE (64 * 1024)
#endif

#ifndef SOCKETQPACK_MAX_BLOCKED_STREAMS
#define SOCKETQPACK_MAX_BLOCKED_STREAMS 100
#endif


#ifndef SOCKETQPACK_MAX_HEADER_VALUE_SIZE
#define SOCKETQPACK_MAX_HEADER_VALUE_SIZE (64 * 1024)
#endif


#define SOCKETQPACK_ENTRY_OVERHEAD 32


#define SOCKETQPACK_STATIC_TABLE_SIZE 99


#define SETTINGS_QPACK_MAX_TABLE_CAPACITY 0x01


#define SETTINGS_QPACK_BLOCKED_STREAMS 0x07


typedef struct
{
  uint64_t max_table_capacity;
  uint64_t blocked_streams;
} SocketQPACK_Settings;


typedef struct SocketQPACK_Config *SocketQPACK_Config_T;


typedef enum
{
  QPACK_OK = 0,
  QPACK_INCOMPLETE,
  QPACK_ERR_INVALID_INDEX,
  QPACK_ERR_EVICTED_INDEX,
  QPACK_ERR_FUTURE_INDEX,
  QPACK_ERR_BASE_OVERFLOW,
  QPACK_ERR_TABLE_SIZE,
  QPACK_ERR_HEADER_SIZE,
  QPACK_ERR_HUFFMAN,
  QPACK_ERR_INTEGER,
  QPACK_ERR_DECOMPRESSION,
  QPACK_ERR_NULL_PARAM,
  QPACK_ERR_INTERNAL,
  QPACK_ERR_INVALID_BASE,
  QPACK_ERR_0RTT_MISMATCH
} SocketQPACK_Result;


#define QPACK_RESULT_COUNT (QPACK_ERR_0RTT_MISMATCH + 1)


#include "http/SocketHTTP3-constants.h"


#define QPACK_DECOMPRESSION_FAILED 0x0200


#define QPACK_ENCODER_STREAM_ERROR 0x0201


#define QPACK_DECODER_STREAM_ERROR 0x0202


typedef struct SocketQPACK_Table *SocketQPACK_Table_T;


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_abs_to_relative_encoder (uint64_t insert_count,
                                     uint64_t abs_index,
                                     uint64_t *rel_out);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_relative_to_abs_encoder (uint64_t insert_count,
                                     uint64_t rel_index,
                                     uint64_t *abs_out);


extern QPACK_WARN_UNUSED SocketQPACK_Result SocketQPACK_abs_to_relative_field (
    uint64_t base, uint64_t abs_index, uint64_t *rel_out);


extern QPACK_WARN_UNUSED SocketQPACK_Result SocketQPACK_relative_to_abs_field (
    uint64_t base, uint64_t rel_index, uint64_t *abs_out);


extern QPACK_WARN_UNUSED SocketQPACK_Result SocketQPACK_abs_to_postbase (
    uint64_t base, uint64_t abs_index, uint64_t *pb_out);


extern QPACK_WARN_UNUSED SocketQPACK_Result SocketQPACK_postbase_to_abs (
    uint64_t base, uint64_t pb_index, uint64_t *abs_out);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_is_valid_relative_encoder (uint64_t insert_count,
                                       uint64_t dropped_count,
                                       uint64_t rel_index);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_is_valid_relative_field (uint64_t base,
                                     uint64_t dropped_count,
                                     uint64_t rel_index);


extern QPACK_WARN_UNUSED SocketQPACK_Result SocketQPACK_is_valid_postbase (
    uint64_t base, uint64_t insert_count, uint64_t pb_index);


extern QPACK_WARN_UNUSED SocketQPACK_Result SocketQPACK_is_valid_absolute (
    uint64_t insert_count, uint64_t dropped_count, uint64_t abs_index);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_encode_set_capacity (uint64_t capacity,
                                 unsigned char *output,
                                 size_t output_size,
                                 size_t *written);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_decode_set_capacity (const unsigned char *input,
                                 size_t input_len,
                                 uint64_t *capacity,
                                 size_t *consumed);


extern bool SocketQPACK_can_reduce_capacity (SocketQPACK_Table_T table,
                                             uint64_t new_capacity);


extern QPACK_WARN_UNUSED SocketQPACK_Result SocketQPACK_apply_set_capacity (
    SocketQPACK_Table_T table, uint64_t capacity, uint64_t max_capacity);


extern SocketQPACK_Table_T
SocketQPACK_Table_new (Arena_T arena, size_t max_size);


extern size_t SocketQPACK_Table_size (SocketQPACK_Table_T table);


extern size_t SocketQPACK_Table_count (SocketQPACK_Table_T table);


extern size_t SocketQPACK_Table_max_size (SocketQPACK_Table_T table);


extern uint64_t SocketQPACK_Table_insert_count (SocketQPACK_Table_T table);


extern uint64_t SocketQPACK_Table_dropped_count (SocketQPACK_Table_T table);


extern void
SocketQPACK_Table_set_max_size (SocketQPACK_Table_T table, size_t max_size);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_Table_insert_literal (SocketQPACK_Table_T table,
                                  const char *name,
                                  size_t name_len,
                                  const char *value,
                                  size_t value_len);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_Table_get (SocketQPACK_Table_T table,
                       uint64_t abs_index,
                       const char **name,
                       size_t *name_len,
                       const char **value,
                       size_t *value_len);


extern SocketQPACK_Result
SocketQPACK_Table_record_stream_ref (SocketQPACK_Table_T table,
                                     uint64_t stream_id,
                                     uint64_t abs_index);


extern void SocketQPACK_Table_release_stream_refs (SocketQPACK_Table_T table,
                                                   uint64_t stream_id);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_encode_insert_literal_name (unsigned char *buf,
                                        size_t buf_size,
                                        const unsigned char *name,
                                        size_t name_len,
                                        bool name_huffman,
                                        const unsigned char *value,
                                        size_t value_len,
                                        bool value_huffman,
                                        size_t *bytes_written);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_decode_insert_literal_name (const unsigned char *buf,
                                        size_t buf_len,
                                        SocketQPACK_Table_T table,
                                        unsigned char *name_out,
                                        size_t name_out_size,
                                        size_t *name_len_out,
                                        unsigned char *value_out,
                                        size_t value_out_size,
                                        size_t *value_len_out,
                                        size_t *bytes_consumed);


typedef struct
{
  uint64_t required_insert_count;
  int64_t delta_base;
  uint64_t base;
} SocketQPACK_FieldSectionPrefix;


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_encode_prefix (uint64_t required_insert_count,
                           uint64_t base,
                           uint64_t max_entries,
                           unsigned char *output,
                           size_t output_size,
                           size_t *bytes_written);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_decode_prefix (const unsigned char *input,
                           size_t input_len,
                           uint64_t max_entries,
                           uint64_t total_insert_count,
                           SocketQPACK_FieldSectionPrefix *prefix,
                           size_t *bytes_consumed);


extern QPACK_WARN_UNUSED SocketQPACK_Result SocketQPACK_validate_prefix (
    const SocketQPACK_FieldSectionPrefix *prefix, uint64_t total_insert_count);


extern uint64_t SocketQPACK_compute_max_entries (uint64_t max_table_capacity);


extern uint64_t SocketQPACK_max_entries (uint64_t max_table_capacity);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_static_table_get (uint64_t index,
                              const char **name,
                              size_t *name_len,
                              const char **value,
                              size_t *value_len);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_encode_required_insert_count (uint64_t required_insert_count,
                                          uint64_t max_entries,
                                          uint64_t *encoded_ric);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_decode_required_insert_count (uint64_t encoded_ric,
                                          uint64_t max_entries,
                                          uint64_t total_insert_count,
                                          uint64_t *required_insert_count);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_calculate_base (int sign,
                            uint64_t req_insert_count,
                            uint64_t delta_base,
                            uint64_t *base_out);


extern QPACK_WARN_UNUSED SocketQPACK_Result SocketQPACK_validate_base (
    int sign, uint64_t req_insert_count, uint64_t delta_base);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_encode_base (uint64_t req_insert_count,
                         uint64_t base,
                         int *sign_out,
                         uint64_t *delta_out);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_encode_indexed_field (unsigned char *output,
                                  size_t output_size,
                                  uint64_t index,
                                  int is_static,
                                  size_t *bytes_written);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_decode_indexed_field (const unsigned char *input,
                                  size_t input_len,
                                  uint64_t *index,
                                  int *is_static,
                                  size_t *bytes_consumed);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_resolve_indexed_field (uint64_t index,
                                   int is_static,
                                   uint64_t base,
                                   uint64_t dropped_count,
                                   uint64_t *abs_index);


extern int SocketQPACK_is_indexed_field_line (unsigned char byte);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_encode_indexed_postbase (uint64_t post_base_index,
                                     unsigned char *output,
                                     size_t output_size,
                                     size_t *bytes_written);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_decode_indexed_postbase (const unsigned char *input,
                                     size_t input_len,
                                     uint64_t *post_base_index,
                                     size_t *bytes_consumed);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_validate_indexed_postbase (uint64_t base,
                                       uint64_t insert_count,
                                       uint64_t post_base_index);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_indexed_postbase_to_absolute (uint64_t base,
                                          uint64_t post_base_index,
                                          uint64_t *absolute_index);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_lookup_indexed_postbase (SocketQPACK_Table_T table,
                                     uint64_t base,
                                     uint64_t post_base_index,
                                     const char **name,
                                     size_t *name_len,
                                     const char **value,
                                     size_t *value_len);


extern bool SocketQPACK_is_indexed_postbase (uint8_t first_byte);


typedef struct
{
  uint64_t name_index;
  bool is_static;
  bool never_indexed;
  bool value_huffman;
  const char *value;
  size_t value_len;
} SocketQPACK_LiteralNameRef;


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_encode_literal_name_ref (unsigned char *output,
                                     size_t output_size,
                                     bool is_static,
                                     uint64_t name_index,
                                     bool never_indexed,
                                     const unsigned char *value,
                                     size_t value_len,
                                     bool use_huffman,
                                     size_t *bytes_written);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_decode_literal_name_ref (const unsigned char *input,
                                     size_t input_len,
                                     SocketQPACK_LiteralNameRef *result,
                                     size_t *consumed);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_decode_literal_name_ref_arena (const unsigned char *input,
                                           size_t input_len,
                                           Arena_T arena,
                                           SocketQPACK_LiteralNameRef *result,
                                           size_t *consumed);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_validate_literal_name_ref_index (bool is_static,
                                             uint64_t name_index,
                                             uint64_t base,
                                             uint64_t dropped_count);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_resolve_literal_name_ref (bool is_static,
                                      uint64_t name_index,
                                      uint64_t base,
                                      SocketQPACK_Table_T table,
                                      const char **name,
                                      size_t *name_len);


typedef struct
{
  const unsigned char *name;
  size_t name_len;
  const unsigned char *value;
  size_t value_len;
  bool never_indexed;
} SocketQPACK_LiteralFieldLine;


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_encode_literal_field_literal_name (unsigned char *output,
                                               size_t output_size,
                                               const unsigned char *name,
                                               size_t name_len,
                                               bool name_huffman,
                                               const unsigned char *value,
                                               size_t value_len,
                                               bool value_huffman,
                                               bool never_indexed,
                                               size_t *bytes_written);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_decode_literal_field_literal_name (const unsigned char *input,
                                               size_t input_len,
                                               unsigned char *name_out,
                                               size_t name_out_size,
                                               size_t *name_len,
                                               unsigned char *value_out,
                                               size_t value_out_size,
                                               size_t *value_len,
                                               bool *never_indexed,
                                               size_t *bytes_consumed);


extern bool SocketQPACK_is_literal_field_literal_name (uint8_t first_byte);


extern const char *SocketQPACK_result_string (SocketQPACK_Result result);


extern size_t SocketQPACK_estimate_capacity (size_t max_size);


typedef struct
{
  uint64_t name_index;
  int never_index;
  int value_huffman;
  const unsigned char *value;
  size_t value_len;
} SocketQPACK_LiteralPostBaseName;


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_encode_literal_postbase_name (unsigned char *output,
                                          size_t output_size,
                                          uint64_t name_index,
                                          int never_index,
                                          const unsigned char *value,
                                          size_t value_len,
                                          int use_huffman,
                                          size_t *bytes_written);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_decode_literal_postbase_name (
    const unsigned char *input,
    size_t input_len,
    Arena_T arena,
    SocketQPACK_LiteralPostBaseName *result,
    size_t *consumed);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_validate_literal_postbase_index (uint64_t base,
                                             uint64_t insert_count,
                                             uint64_t post_base_idx);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_resolve_postbase_name (SocketQPACK_Table_T table,
                                   uint64_t base,
                                   uint64_t post_base_idx,
                                   const char **name,
                                   size_t *name_len);


typedef struct SocketQPACK_BlockedManager *SocketQPACK_BlockedManager_T;


typedef enum
{
  QPACK_BLOCKED_OK = 0,
  QPACK_BLOCKED_WOULD_BLOCK,
  QPACK_BLOCKED_LIMIT_STREAMS,
  QPACK_BLOCKED_LIMIT_BYTES,
  QPACK_BLOCKED_ERR_NULL_PARAM,
  QPACK_BLOCKED_ERR_NOT_FOUND,
  QPACK_BLOCKED_ERR_INTERNAL,
  QPACK_BLOCKED_ERR_INVALID_RIC,
  QPACK_BLOCKED_ERR_SECTION_LIMIT
} SocketQPACK_BlockedResult;


typedef struct
{
  size_t max_blocked_streams;
  size_t max_blocked_bytes;
} SocketQPACK_BlockedConfig;


typedef int (*SocketQPACK_UnblockCallback) (uint64_t stream_id,
                                            const unsigned char *data,
                                            size_t data_len,
                                            uint64_t ric,
                                            void *user_data);


extern SocketQPACK_BlockedManager_T
SocketQPACK_BlockedManager_new (Arena_T arena,
                                const SocketQPACK_BlockedConfig *config);


extern bool SocketQPACK_would_block (uint64_t required_insert_count,
                                     uint64_t current_insert_count);


extern QPACK_WARN_UNUSED SocketQPACK_BlockedResult
SocketQPACK_queue_blocked (SocketQPACK_BlockedManager_T manager,
                           uint64_t stream_id,
                           uint64_t ric,
                           const unsigned char *data,
                           size_t data_len);


extern QPACK_WARN_UNUSED SocketQPACK_BlockedResult
SocketQPACK_process_unblocked (SocketQPACK_BlockedManager_T manager,
                               uint64_t current_insert_count,
                               SocketQPACK_UnblockCallback callback,
                               void *user_data,
                               size_t *unblocked_count);


extern QPACK_WARN_UNUSED SocketQPACK_BlockedResult
SocketQPACK_cancel_blocked_stream (SocketQPACK_BlockedManager_T manager,
                                   uint64_t stream_id);


extern size_t
SocketQPACK_get_blocked_stream_count (SocketQPACK_BlockedManager_T manager);


extern size_t
SocketQPACK_get_blocked_bytes (SocketQPACK_BlockedManager_T manager);


extern uint64_t
SocketQPACK_get_peak_blocked_count (SocketQPACK_BlockedManager_T manager);


extern uint64_t
SocketQPACK_get_total_unblock_count (SocketQPACK_BlockedManager_T manager);


extern bool SocketQPACK_is_stream_blocked (SocketQPACK_BlockedManager_T manager,
                                           uint64_t stream_id);


extern uint64_t
SocketQPACK_get_min_blocked_ric (SocketQPACK_BlockedManager_T manager);


extern const char *
SocketQPACK_blocked_result_string (SocketQPACK_BlockedResult result);


typedef struct SocketQPACK_Encoder *SocketQPACK_Encoder_T;


extern SocketQPACK_Encoder_T
SocketQPACK_Encoder_new (Arena_T arena, size_t max_table_size);


extern uint64_t
SocketQPACK_Encoder_known_received_count (SocketQPACK_Encoder_T encoder);


extern bool SocketQPACK_Encoder_is_acknowledged (SocketQPACK_Encoder_T encoder,
                                                 uint64_t absolute_index);


extern QPACK_WARN_UNUSED SocketQPACK_Result SocketQPACK_Encoder_on_section_ack (
    SocketQPACK_Encoder_T encoder, uint64_t stream_id);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_Encoder_on_insert_count_inc (SocketQPACK_Encoder_T encoder,
                                         uint64_t increment);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_Encoder_on_stream_cancel (SocketQPACK_Encoder_T encoder,
                                      uint64_t stream_id);


extern QPACK_WARN_UNUSED SocketQPACK_Result
SocketQPACK_Encoder_register_section (SocketQPACK_Encoder_T encoder,
                                      uint64_t stream_id,
                                      uint64_t required_insert_count);


extern SocketQPACK_Table_T
SocketQPACK_Encoder_get_table (SocketQPACK_Encoder_T encoder);


extern uint64_t
SocketQPACK_Encoder_insert_count (SocketQPACK_Encoder_T encoder);


extern SocketQPACK_Result
SocketQPACK_settings_defaults (SocketQPACK_Settings *settings);


extern SocketQPACK_Result
SocketQPACK_settings_validate (const SocketQPACK_Settings *settings);


extern SocketQPACK_Config_T SocketQPACK_Config_new (Arena_T arena);


extern SocketQPACK_Result
SocketQPACK_Config_set_local (SocketQPACK_Config_T config,
                              const SocketQPACK_Settings *settings);


extern SocketQPACK_Result
SocketQPACK_Config_get_local (SocketQPACK_Config_T config,
                              SocketQPACK_Settings *settings);


extern SocketQPACK_Result
SocketQPACK_Config_apply_peer (SocketQPACK_Config_T config,
                               const SocketQPACK_Settings *settings);


extern SocketQPACK_Result
SocketQPACK_Config_get_peer (SocketQPACK_Config_T config,
                             SocketQPACK_Settings *settings);


extern bool SocketQPACK_Config_has_peer_settings (SocketQPACK_Config_T config);


extern SocketQPACK_Result
SocketQPACK_Config_store_for_0rtt (SocketQPACK_Config_T config,
                                   const SocketQPACK_Settings *settings);


extern bool SocketQPACK_Config_has_0rtt_settings (SocketQPACK_Config_T config);


extern SocketQPACK_Result
SocketQPACK_Config_get_0rtt (SocketQPACK_Config_T config,
                             SocketQPACK_Settings *settings);


extern SocketQPACK_Result
SocketQPACK_Config_validate_0rtt (SocketQPACK_Config_T config,
                                  const SocketQPACK_Settings *peer_settings);


extern const char *SocketQPACK_settings_id_string (uint64_t setting_id);


extern const char *SocketQPACK_result_string (SocketQPACK_Result result);


extern uint64_t SocketQPACK_result_to_h3_error (SocketQPACK_Result result);


#endif
