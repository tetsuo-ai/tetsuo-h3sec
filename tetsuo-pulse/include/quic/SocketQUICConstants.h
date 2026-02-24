/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETQUICCONSTANTS_INCLUDED
#define SOCKETQUICCONSTANTS_INCLUDED

#include <stdint.h>


#define QUIC_HASH_FNV1A_OFFSET_BASIS 2166136261u


#define QUIC_HASH_FNV1A_PRIME 16777619u


#define QUIC_HASH_MURMUR3_MIX 0xff51afd7ed558ccdULL


#define QUIC_HASH_KNUTH_CONSTANT 2654435761ULL


#define QUIC_HKDF_TLS13_PREFIX_LEN 6


#define QUIC_HKDF_LABEL_MAX_SIZE 520


#define QUIC_STREAM_ID_INCREMENT 4


#define QUIC_MAX_DATAGRAM_SIZE 1200


#define QUIC_INITIAL_CWND_PACKETS 10


#define QUIC_INITIAL_CWND (QUIC_INITIAL_CWND_PACKETS * QUIC_MAX_DATAGRAM_SIZE)


#define QUIC_MAX_CWND (1024 * 1024)


#define QUIC_MIN_CWND (2 * QUIC_MAX_DATAGRAM_SIZE)


#define QUIC_LOSS_REDUCTION_FACTOR_NUM 1
#define QUIC_LOSS_REDUCTION_FACTOR_DEN 2


#define QUIC_PERSISTENT_CONGESTION_THRESHOLD 3


#define QUIC_INITIAL_RTT_US 500000


#define QUIC_RTT_ALPHA 0.125


#define QUIC_RTT_BETA 0.25


#define QUIC_RTT_SMOOTH_WEIGHT 7


#define QUIC_RTT_SMOOTH_DENOM 8


#define QUIC_RTT_VAR_WEIGHT 3


#define QUIC_RTT_VAR_DENOM 4


#define QUIC_SENT_PACKET_HASH_SIZE 128


#define QUIC_PACKET_REORDER_THRESHOLD 3


#define QUIC_TIME_THRESHOLD_NUM 9
#define QUIC_TIME_THRESHOLD_DEN 8


#define QUIC_TIMER_GRANULARITY_US 1000


#define QUIC_CLOSING_TIMEOUT_PTO_MULT 3


#define QUIC_AEAD_TAG_LEN 16


#define QUIC_AEAD_NONCE_LEN 12


#define QUIC_STATELESS_RESET_TOKEN_LEN 16


#define QUIC_RETRY_INTEGRITY_TAG_LEN 16


#define QUIC_HEADER_FORM_BIT 0x80


#define QUIC_PN_LENGTH_MASK 0x03


#define QUIC_HP_SAMPLE_OFFSET 4


#define QUIC_HP_LONG_HEADER_MASK 0x0F


#define QUIC_HP_SHORT_HEADER_MASK 0x1F


#define QUIC_ADDR_VALIDATION_TOKEN_SIZE 56


#define QUIC_ADDR_HASH_SIZE 16


#define QUIC_STATELESS_RESET_MIN_SIZE 38


#define QUIC_IPV4_ADDR_LEN 4


#define QUIC_IPV6_ADDR_LEN 16


#define QUIC_PORT_LEN 2


#define QUIC_PREFERRED_ADDR_MIN_SIZE 41


#define QUIC_SOCKADDR_STRING_MAX 64


#define QUIC_TP_TYPICAL_IDLE_TIMEOUT_MS 30000


#define QUIC_TP_TYPICAL_INITIAL_MAX_DATA (1024 * 1024)


#define QUIC_TP_TYPICAL_INITIAL_MAX_STREAM_DATA (256 * 1024)


#define QUIC_TP_TYPICAL_INITIAL_MAX_STREAMS 100


#define QUIC_TP_TYPICAL_ACTIVE_CONNID_LIMIT 8


#define QUIC_TP_DUPLICATE_CHECK_MAX_ID 63


#define QUIC_HASH_FNV1A_STEP(hash, byte) \
  (((hash) ^ (uint8_t)(byte)) * QUIC_HASH_FNV1A_PRIME)


#define DEFINE_RESULT_STRING_FUNC(prefix, max_val)            \
  const char *prefix##_result_string (prefix##_Result result) \
  {                                                           \
    if (result < 0 || result > (max_val))                     \
      return "Unknown error";                                 \
    return result_strings[result];                            \
  }


#endif
