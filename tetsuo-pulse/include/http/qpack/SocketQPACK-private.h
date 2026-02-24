/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQPACK_PRIVATE_INCLUDED
#define SOCKETQPACK_PRIVATE_INCLUDED

#include "http/qpack/SocketQPACK.h"
#include <stdint.h>

#include "core/SocketSecurity.h"


#define QPACK_AVERAGE_ENTRY_SIZE 50


#define QPACK_MIN_TABLE_CAPACITY 16


#define QPACK_DEFAULT_MAX_BLOCKED_BYTES (256 * 1024)


#define QPACK_BLOCKED_INITIAL_CAPACITY 8


#define QPACK_MAX_SECTIONS_PER_STREAM 64


#define QPACK_FIELD_LITERAL_LITERAL_PATTERN 0x20
#define QPACK_FIELD_LITERAL_LITERAL_MASK 0xE0
#define QPACK_FIELD_LITERAL_NEVER_INDEX 0x10
#define QPACK_FIELD_LITERAL_NAME_HUFFMAN 0x08
#define QPACK_FIELD_LITERAL_NAME_PREFIX 3
#define QPACK_FIELD_LITERAL_NAME_PREFIX_MASK 0x07
#define QPACK_FIELD_LITERAL_VALUE_HUFFMAN 0x80
#define QPACK_FIELD_LITERAL_VALUE_PREFIX 7


struct QPACKIndexMetadata
{
  uint64_t abs_index;
  uint64_t insert_count;
  uint32_t ref_count;
};


typedef struct
{
  char *name;
  size_t name_len;
  char *value;
  size_t value_len;
  struct QPACKIndexMetadata meta;
} QPACK_DynamicEntry;


typedef struct
{
  uint64_t stream_id;
  uint64_t abs_index;
} QPACK_StreamRef;


#ifndef QPACK_STREAM_REF_INIT_CAP
#define QPACK_STREAM_REF_INIT_CAP 64
#endif


#ifndef QPACK_MAX_STREAM_REFS
#define QPACK_MAX_STREAM_REFS 4096
#endif


struct SocketQPACK_Table
{
  QPACK_DynamicEntry *entries;
  size_t capacity;
  size_t head;
  size_t tail;
  size_t count;
  size_t size;
  size_t max_size;


  uint64_t insert_count;
  uint64_t dropped_count;
  uint64_t known_received;


  QPACK_StreamRef *stream_refs;
  size_t stream_ref_count;
  size_t stream_ref_capacity;

  Arena_T arena;
};


static inline size_t
qpack_entry_size (size_t name_len, size_t value_len)
{
  size_t temp;
  if (SocketSecurity_check_add (name_len, value_len, &temp)
      && SocketSecurity_check_add (temp, SOCKETQPACK_ENTRY_OVERHEAD, &temp))
    {
      return temp;
    }
  return SIZE_MAX;
}


typedef struct
{
  uint64_t required_insert_count;
  unsigned char *data;
  size_t data_len;
} SocketQPACK_BlockedSection;


typedef struct
{
  uint64_t stream_id;
  SocketQPACK_BlockedSection *sections;
  size_t section_count;
  size_t section_alloc;
  size_t total_bytes;
  uint64_t min_required_insert_count;
} SocketQPACK_BlockedStream;


struct SocketQPACK_BlockedManager
{
  Arena_T arena;


  SocketQPACK_BlockedStream *streams;
  size_t stream_count;
  size_t stream_alloc;


  size_t max_blocked_streams;
  size_t max_blocked_bytes;
  size_t total_blocked_bytes;


  uint64_t peak_blocked_count;
  uint64_t total_unblock_count;
};


typedef struct
{
  uint64_t stream_id;
  uint64_t required_insert_count;
} SocketQPACK_EncoderBlockedRef;

#endif
