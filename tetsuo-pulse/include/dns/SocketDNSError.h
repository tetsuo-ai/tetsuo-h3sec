/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNSERROR_INCLUDED
#define SOCKETDNSERROR_INCLUDED


#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>


#define DNS_EDE_OPTION_CODE 15


#define DNS_EDE_MIN_SIZE 2


#define DNS_EDE_MAX_EXTRA_TEXT 256


typedef enum
{

  DNS_EDE_OTHER = 0,


  DNS_EDE_UNSUPPORTED_DNSKEY_ALGORITHM = 1,


  DNS_EDE_UNSUPPORTED_DS_DIGEST_TYPE = 2,


  DNS_EDE_STALE_ANSWER = 3,


  DNS_EDE_FORGED_ANSWER = 4,


  DNS_EDE_DNSSEC_INDETERMINATE = 5,


  DNS_EDE_DNSSEC_BOGUS = 6,


  DNS_EDE_SIGNATURE_EXPIRED = 7,


  DNS_EDE_SIGNATURE_NOT_YET_VALID = 8,


  DNS_EDE_DNSKEY_MISSING = 9,


  DNS_EDE_RRSIGS_MISSING = 10,


  DNS_EDE_NO_ZONE_KEY_BIT_SET = 11,


  DNS_EDE_NSEC_MISSING = 12,


  DNS_EDE_CACHED_ERROR = 13,


  DNS_EDE_NOT_READY = 14,


  DNS_EDE_BLOCKED = 15,


  DNS_EDE_CENSORED = 16,


  DNS_EDE_FILTERED = 17,


  DNS_EDE_PROHIBITED = 18,


  DNS_EDE_STALE_NXDOMAIN_ANSWER = 19,


  DNS_EDE_NOT_AUTHORITATIVE = 20,


  DNS_EDE_NOT_SUPPORTED = 21,


  DNS_EDE_NO_REACHABLE_AUTHORITY = 22,


  DNS_EDE_NETWORK_ERROR = 23,


  DNS_EDE_INVALID_DATA = 24,


  DNS_EDE_MAX_DEFINED = 24
} SocketDNS_EDECode;


typedef enum
{

  DNS_EDE_CATEGORY_GENERAL = 0,


  DNS_EDE_CATEGORY_DNSSEC = 1,


  DNS_EDE_CATEGORY_STALE = 2,


  DNS_EDE_CATEGORY_POLICY = 3,


  DNS_EDE_CATEGORY_SERVER = 4,


  DNS_EDE_CATEGORY_NETWORK = 5
} SocketDNS_EDECategory;


typedef struct
{
  uint16_t info_code;


  bool present;


  size_t extra_text_len;


  char extra_text[DNS_EDE_MAX_EXTRA_TEXT + 1];
} SocketDNS_ExtendedError;


extern void SocketDNS_ede_init (SocketDNS_ExtendedError *ede);


extern int SocketDNS_ede_parse (const unsigned char *data,
                                size_t len,
                                SocketDNS_ExtendedError *ede);


extern int SocketDNS_ede_encode (const SocketDNS_ExtendedError *ede,
                                 unsigned char *buf,
                                 size_t buflen);


extern const char *SocketDNS_ede_code_name (uint16_t code);


extern const char *SocketDNS_ede_code_description (uint16_t code);


extern SocketDNS_EDECategory SocketDNS_ede_category (uint16_t code);


extern const char *SocketDNS_ede_category_name (SocketDNS_EDECategory category);


extern bool SocketDNS_ede_is_dnssec_error (uint16_t code);


extern bool SocketDNS_ede_is_stale (uint16_t code);


extern bool SocketDNS_ede_is_filtered (uint16_t code);


extern bool SocketDNS_ede_is_retriable (uint16_t code);


extern int SocketDNS_ede_format (const SocketDNS_ExtendedError *ede,
                                 char *buf,
                                 size_t buflen);


extern int SocketDNS_ede_parse_all (const unsigned char *rdata,
                                    size_t rdlen,
                                    SocketDNS_ExtendedError *ede_array,
                                    size_t max_count);


extern int SocketDNS_ede_to_edns_option (const SocketDNS_ExtendedError *ede,
                                         void *opt,
                                         unsigned char *opt_data,
                                         size_t data_len);


#endif
