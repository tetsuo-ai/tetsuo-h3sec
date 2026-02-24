/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNSSEC_INCLUDED
#define SOCKETDNSSEC_INCLUDED


#include "core/Arena.h"
#include "core/Except.h"
#include "dns/SocketDNSWire.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>


extern const Except_T SocketDNSSEC_Failed;


#define DNS_TYPE_DNSKEY 48


#define DNS_TYPE_RRSIG 46


#define DNS_TYPE_DS 43


#define DNS_TYPE_NSEC 47


#define DNS_TYPE_NSEC3 50


#define DNS_TYPE_NSEC3PARAM 51


typedef enum
{
  DNSSEC_ALGO_DELETE = 0,
  DNSSEC_ALGO_RSAMD5 = 1,
  DNSSEC_ALGO_DH = 2,
  DNSSEC_ALGO_DSA = 3,
  DNSSEC_ALGO_RSASHA1 = 5,
  DNSSEC_ALGO_DSA_NSEC3_SHA1 = 6,
  DNSSEC_ALGO_RSASHA1_NSEC3_SHA1 = 7,
  DNSSEC_ALGO_RSASHA256 = 8,
  DNSSEC_ALGO_RSASHA512 = 10,
  DNSSEC_ALGO_ECC_GOST = 12,
  DNSSEC_ALGO_ECDSAP256SHA256 = 13,
  DNSSEC_ALGO_ECDSAP384SHA384 = 14,
  DNSSEC_ALGO_ED25519 = 15,
  DNSSEC_ALGO_ED448 = 16,
  DNSSEC_ALGO_INDIRECT = 252,
  DNSSEC_ALGO_PRIVATEDNS = 253,
  DNSSEC_ALGO_PRIVATEOID = 254,
} SocketDNSSEC_Algorithm;


typedef enum
{
  DNSSEC_DIGEST_SHA1 = 1,
  DNSSEC_DIGEST_SHA256 = 2,
  DNSSEC_DIGEST_GOST = 3,
  DNSSEC_DIGEST_SHA384 = 4,
} SocketDNSSEC_DigestType;


#define DNSKEY_FLAG_ZONE_KEY 0x0100


#define DNSKEY_FLAG_SEP 0x0001


#define DNSKEY_FLAG_REVOKE 0x0080


typedef enum
{
  DNSSEC_SECURE = 0,
  DNSSEC_INSECURE = 1,
  DNSSEC_BOGUS = 2,
  DNSSEC_INDETERMINATE = 3
} SocketDNSSEC_Status;


typedef struct
{
  uint16_t flags;
  uint8_t protocol;
  uint8_t algorithm;
  const unsigned char *pubkey;
  uint16_t pubkey_len;
  uint16_t key_tag;
} SocketDNSSEC_DNSKEY;


#define DNSSEC_DNSKEY_FIXED_SIZE 4


typedef struct
{
  uint16_t type_covered;
  uint8_t algorithm;
  uint8_t labels;
  uint32_t original_ttl;
  uint32_t sig_expiration;
  uint32_t sig_inception;
  uint16_t key_tag;
  char signer_name[DNS_MAX_NAME_LEN];
  const unsigned char *signature;
  uint16_t signature_len;
} SocketDNSSEC_RRSIG;


#define DNSSEC_RRSIG_FIXED_SIZE 18


typedef struct
{
  uint16_t key_tag;
  uint8_t algorithm;
  uint8_t digest_type;
  const unsigned char *digest;
  uint16_t digest_len;
} SocketDNSSEC_DS;


#define DNSSEC_DS_FIXED_SIZE 4


#define DNSSEC_DS_MAX_DIGEST_LEN 48


typedef struct
{
  char next_domain[DNS_MAX_NAME_LEN];
  const unsigned char *type_bitmaps;
  uint16_t type_bitmaps_len;
} SocketDNSSEC_NSEC;


typedef struct
{
  uint8_t hash_algorithm;
  uint8_t flags;
  uint16_t iterations;
  uint8_t salt_len;
  const unsigned char *salt;
  uint8_t hash_len;
  const unsigned char *next_hashed;
  const unsigned char *type_bitmaps;
  uint16_t type_bitmaps_len;
} SocketDNSSEC_NSEC3;


#define DNSSEC_NSEC3_FIXED_SIZE 5


#define NSEC3_FLAG_OPT_OUT 0x01


extern int
SocketDNSSEC_parse_dnskey (const SocketDNS_RR *rr, SocketDNSSEC_DNSKEY *dnskey);


extern int SocketDNSSEC_parse_rrsig (const unsigned char *msg,
                                     size_t msglen,
                                     const SocketDNS_RR *rr,
                                     SocketDNSSEC_RRSIG *rrsig);


extern int SocketDNSSEC_parse_ds (const SocketDNS_RR *rr, SocketDNSSEC_DS *ds);


extern int SocketDNSSEC_parse_nsec (const unsigned char *msg,
                                    size_t msglen,
                                    const SocketDNS_RR *rr,
                                    SocketDNSSEC_NSEC *nsec);


extern int
SocketDNSSEC_parse_nsec3 (const SocketDNS_RR *rr, SocketDNSSEC_NSEC3 *nsec3);


extern int SocketDNSSEC_type_in_bitmap (const unsigned char *bitmaps,
                                        size_t bitmaps_len,
                                        uint16_t rrtype);


extern uint16_t
SocketDNSSEC_calculate_keytag (const unsigned char *rdata, size_t rdlen);


extern int
SocketDNSSEC_rrsig_valid_time (const SocketDNSSEC_RRSIG *rrsig, time_t now);


extern int SocketDNSSEC_verify_rrsig (const SocketDNSSEC_RRSIG *rrsig,
                                      const SocketDNSSEC_DNSKEY *dnskey,
                                      const unsigned char *msg,
                                      size_t msglen,
                                      size_t rrset_offset,
                                      size_t rrset_count);


extern int SocketDNSSEC_verify_ds (const SocketDNSSEC_DS *ds,
                                   const SocketDNSSEC_DNSKEY *dnskey,
                                   const char *owner_name);


extern int SocketDNSSEC_algorithm_supported (uint8_t algorithm);


extern int SocketDNSSEC_digest_supported (uint8_t digest_type);


#define DNSSEC_ROOT_KSK_2017_KEYTAG 20326


typedef struct SocketDNSSEC_TrustAnchor
{
  char zone[DNS_MAX_NAME_LEN];
  enum
  {
    TRUST_ANCHOR_DNSKEY,
    TRUST_ANCHOR_DS
  } type;
  union
  {
    SocketDNSSEC_DNSKEY dnskey;
    SocketDNSSEC_DS ds;
  } data;
  struct SocketDNSSEC_TrustAnchor *next;
} SocketDNSSEC_TrustAnchor;


typedef struct SocketDNSSEC_Validator *SocketDNSSEC_Validator_T;


extern SocketDNSSEC_Validator_T SocketDNSSEC_validator_new (Arena_T arena);


extern void SocketDNSSEC_validator_free (SocketDNSSEC_Validator_T *validator);


extern int
SocketDNSSEC_validator_add_anchor (SocketDNSSEC_Validator_T validator,
                                   const SocketDNSSEC_TrustAnchor *anchor);


extern int
SocketDNSSEC_validator_load_anchors (SocketDNSSEC_Validator_T validator,
                                     const char *filename);


extern void SocketDNSSEC_name_canonicalize (char *name);


extern int
SocketDNSSEC_name_canonical_compare (const char *name1, const char *name2);


#endif
