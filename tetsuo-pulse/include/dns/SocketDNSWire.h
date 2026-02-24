/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#ifndef SOCKETDNSWIRE_INCLUDED
#define SOCKETDNSWIRE_INCLUDED


#include "core/Except.h"
#include "core/SocketUtil.h"
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>


#define DNS_HEADER_SIZE 12


typedef enum
{
  DNS_OPCODE_QUERY = 0,
  DNS_OPCODE_IQUERY = 1,
  DNS_OPCODE_STATUS = 2,
  DNS_OPCODE_NOTIFY = 4,
  DNS_OPCODE_UPDATE = 5
} SocketDNS_Opcode;


typedef enum
{
  DNS_RCODE_NOERROR = 0,
  DNS_RCODE_FORMERR = 1,
  DNS_RCODE_SERVFAIL = 2,
  DNS_RCODE_NXDOMAIN = 3,
  DNS_RCODE_NOTIMP = 4,
  DNS_RCODE_REFUSED = 5,
  DNS_RCODE_YXDOMAIN = 6,
  DNS_RCODE_YXRRSET = 7,
  DNS_RCODE_NXRRSET = 8,
  DNS_RCODE_NOTAUTH = 9,
  DNS_RCODE_NOTZONE = 10,
  DNS_RCODE_BADCOOKIE = 23
} SocketDNS_Rcode;


typedef struct
{
  uint16_t id;


  uint8_t qr;
  uint8_t opcode;
  uint8_t aa;
  uint8_t tc;
  uint8_t rd;
  uint8_t ra;
  uint8_t z;
  uint8_t rcode;


  uint16_t qdcount;
  uint16_t ancount;
  uint16_t nscount;
  uint16_t arcount;
} SocketDNS_Header;


extern const Except_T SocketDNS_WireError;


extern int SocketDNS_header_encode (const SocketDNS_Header *header,
                                    unsigned char *buf,
                                    size_t buflen);


extern int SocketDNS_header_decode (const unsigned char *data,
                                    size_t datalen,
                                    SocketDNS_Header *header);


extern void SocketDNS_header_init_query (SocketDNS_Header *header,
                                         uint16_t id,
                                         uint16_t qdcount);


#define DNS_MAX_LABEL_LEN 63


#define DNS_MAX_NAME_LEN 255


#define DNS_COMPRESSION_FLAG 0xC0


#define DNS_COMPRESSION_OFFSET_MASK 0x3FFF


#define DNS_MAX_POINTER_HOPS 16


extern int SocketDNS_name_encode (const char *name,
                                  unsigned char *buf,
                                  size_t buflen,
                                  size_t *written);


extern int SocketDNS_name_decode (const unsigned char *msg,
                                  size_t msglen,
                                  size_t offset,
                                  char *buf,
                                  size_t buflen,
                                  size_t *consumed);


extern int SocketDNS_name_equal (const char *name1, const char *name2);


extern int SocketDNS_name_valid (const char *name);


extern size_t SocketDNS_name_wire_length (const char *name);


#define DNS_QUESTION_FIXED_SIZE 4


typedef enum
{
  DNS_TYPE_A = 1,
  DNS_TYPE_NS = 2,
  DNS_TYPE_CNAME = 5,
  DNS_TYPE_SOA = 6,
  DNS_TYPE_PTR = 12,
  DNS_TYPE_MX = 15,
  DNS_TYPE_TXT = 16,
  DNS_TYPE_AAAA = 28,
  DNS_TYPE_SRV = 33,
  DNS_TYPE_OPT = 41,
  DNS_TYPE_DS = 43,
  DNS_TYPE_RRSIG = 46,
  DNS_TYPE_NSEC = 47,
  DNS_TYPE_DNSKEY = 48,
  DNS_TYPE_NSEC3 = 50,
  DNS_TYPE_NSEC3PARAM = 51,
  DNS_TYPE_ANY = 255
} SocketDNS_Type;


typedef enum
{
  DNS_CLASS_IN = 1,
  DNS_CLASS_CH = 3,
  DNS_CLASS_HS = 4,
  DNS_CLASS_ANY = 255
} SocketDNS_Class;


typedef struct
{
  char qname[DNS_MAX_NAME_LEN];
  uint16_t qtype;
  uint16_t qclass;
} SocketDNS_Question;


extern int SocketDNS_question_encode (const SocketDNS_Question *question,
                                      unsigned char *buf,
                                      size_t buflen,
                                      size_t *written);


extern int SocketDNS_question_decode (const unsigned char *msg,
                                      size_t msglen,
                                      size_t offset,
                                      SocketDNS_Question *question,
                                      size_t *consumed);


extern void SocketDNS_question_init (SocketDNS_Question *question,
                                     const char *name,
                                     uint16_t qtype);


#define DNS_MAX_RDATA_LEN 65535


typedef struct
{
  char name[DNS_MAX_NAME_LEN];
  uint16_t type;
  uint16_t rclass;
  uint32_t ttl;
  uint16_t rdlength;
  const unsigned char *rdata;
} SocketDNS_RR;


extern int SocketDNS_rr_decode (const unsigned char *msg,
                                size_t msglen,
                                size_t offset,
                                SocketDNS_RR *rr,
                                size_t *consumed);


extern int SocketDNS_rr_skip (const unsigned char *msg,
                              size_t msglen,
                              size_t offset,
                              size_t *consumed);


#define DNS_RDATA_A_SIZE 4


#define DNS_RDATA_AAAA_SIZE 16


extern int
SocketDNS_rdata_parse_a (const SocketDNS_RR *rr, struct in_addr *addr);


extern int
SocketDNS_rdata_parse_aaaa (const SocketDNS_RR *rr, struct in6_addr *addr);


extern int SocketDNS_rdata_parse_cname (const unsigned char *msg,
                                        size_t msglen,
                                        const SocketDNS_RR *rr,
                                        char *cname,
                                        size_t cnamelen);


#define DNS_SOA_FIXED_SIZE 20


typedef struct
{
  char mname[DNS_MAX_NAME_LEN];
  char rname[DNS_MAX_NAME_LEN];
  uint32_t serial;
  uint32_t refresh;
  uint32_t retry;
  uint32_t expire;
  uint32_t minimum;
} SocketDNS_SOA;


extern int SocketDNS_rdata_parse_soa (const unsigned char *msg,
                                      size_t msglen,
                                      const SocketDNS_RR *rr,
                                      SocketDNS_SOA *soa);


#define DNS_EDNS0_VERSION 0


#define DNS_UDP_PAYLOAD_OPTIMAL 4096


#define DNS_EDNS0_DEFAULT_UDPSIZE DNS_UDP_PAYLOAD_OPTIMAL


#define DNS_UDP_PAYLOAD_MIN 512


#define DNS_EDNS0_MIN_UDPSIZE DNS_UDP_PAYLOAD_MIN


#define DNS_OPT_FIXED_SIZE 11


typedef struct
{
  uint16_t udp_payload_size;
  uint8_t extended_rcode;
  uint8_t version;
  uint8_t do_bit;
  uint16_t z;
  uint16_t rdlength;
  const unsigned char *rdata;
} SocketDNS_OPT;


typedef struct
{
  uint8_t extended_rcode;
  uint8_t version;
  uint8_t do_bit;
  uint16_t z;
} SocketDNS_OPT_Flags;


typedef enum
{
  DNS_RCODE_EXT_BADVERS = 16,
  DNS_RCODE_EXT_BADSIG = 16,
  DNS_RCODE_EXT_BADKEY = 17,
  DNS_RCODE_EXT_BADTIME = 18,
  DNS_RCODE_EXT_BADMODE = 19,
  DNS_RCODE_EXT_BADNAME = 20,
  DNS_RCODE_EXT_BADALG = 21,
  DNS_RCODE_EXT_BADTRUNC = 22,
  DNS_RCODE_EXT_BADCOOKIE = 23
} SocketDNS_ExtendedRcode;


typedef enum
{
  DNS_OPT_VALID = 0,
  DNS_OPT_INVALID_NAME,
  DNS_OPT_INVALID_TYPE,
  DNS_OPT_MULTIPLE,
  DNS_OPT_TRUNCATED,
  DNS_OPT_MALFORMED_OPTION,
  DNS_OPT_INVALID_RDATA
} SocketDNS_OPT_ValidationResult;


extern void SocketDNS_opt_init (SocketDNS_OPT *opt, uint16_t udp_size);


extern int SocketDNS_opt_encode (const SocketDNS_OPT *opt,
                                 unsigned char *buf,
                                 size_t buflen);


extern int
SocketDNS_opt_decode (const unsigned char *buf, size_t len, SocketDNS_OPT *opt);


extern SocketDNS_OPT_ValidationResult
SocketDNS_opt_validate (const SocketDNS_OPT *opt, size_t rdata_len);


extern int SocketDNS_opt_is_valid_name (unsigned char name_byte);


extern int SocketDNS_response_count_opt (const unsigned char *msg,
                                         size_t msg_len,
                                         const SocketDNS_Header *hdr);


extern const char *
SocketDNS_opt_validation_str (SocketDNS_OPT_ValidationResult result);


extern uint16_t SocketDNS_opt_extended_rcode (const SocketDNS_Header *hdr,
                                              const SocketDNS_OPT *opt);


extern void SocketDNS_opt_ttl_decode (uint32_t ttl, SocketDNS_OPT_Flags *flags);


extern uint32_t SocketDNS_opt_ttl_encode (const SocketDNS_OPT_Flags *flags);


extern int SocketDNS_opt_get_version (const SocketDNS_OPT *opt);


extern int SocketDNS_opt_is_badvers (const SocketDNS_Header *hdr,
                                     const SocketDNS_OPT *opt);


#define DNS_EDNS_OPTION_HEADER_SIZE 4


typedef enum
{
  DNS_EDNS_OPT_RESERVED = 0,
  DNS_EDNS_OPT_NSID = 3,
  DNS_EDNS_OPT_CLIENT_SUBNET = 8,
  DNS_EDNS_OPT_COOKIE = 10,
  DNS_EDNS_OPT_TCP_KEEPALIVE = 11,
  DNS_EDNS_OPT_PADDING = 12,
  DNS_EDNS_OPT_EXTENDED_ERROR = 15,
  DNS_EDNS_OPT_LOCAL_MIN = 65001,
  DNS_EDNS_OPT_LOCAL_MAX = 65534,
  DNS_EDNS_OPT_RESERVED_MAX = 65535
} SocketDNS_EDNSOptionCode;


typedef struct
{
  uint16_t code;
  uint16_t length;
  const unsigned char *data;
} SocketDNS_EDNSOption;


typedef struct
{
  const unsigned char *pos;
  const unsigned char *end;
} SocketDNS_EDNSOptionIter;


extern int SocketDNS_edns_option_encode (const SocketDNS_EDNSOption *option,
                                         unsigned char *buf,
                                         size_t buflen);


extern void SocketDNS_edns_option_iter_init (SocketDNS_EDNSOptionIter *iter,
                                             const unsigned char *rdata,
                                             size_t rdlen);


extern int SocketDNS_edns_option_iter_next (SocketDNS_EDNSOptionIter *iter,
                                            SocketDNS_EDNSOption *option);


extern int SocketDNS_edns_option_find (const unsigned char *rdata,
                                       size_t rdlen,
                                       uint16_t code,
                                       SocketDNS_EDNSOption *option);


extern int SocketDNS_edns_options_encode (const SocketDNS_EDNSOption *options,
                                          size_t count,
                                          unsigned char *buf,
                                          size_t buflen);


#define DNS_PAYLOAD_INITIAL DNS_UDP_PAYLOAD_OPTIMAL


#define DNS_PAYLOAD_FALLBACK1 1400


#define DNS_PAYLOAD_FALLBACK2 DNS_UDP_PAYLOAD_MIN


#define DNS_PAYLOAD_RESET_TIMEOUT 300


typedef enum
{
  DNS_PAYLOAD_STATE_4096 = 0,
  DNS_PAYLOAD_STATE_1400,
  DNS_PAYLOAD_STATE_512,
  DNS_PAYLOAD_STATE_TCP
} SocketDNS_PayloadState;


typedef struct
{
  SocketDNS_PayloadState state;
  uint16_t last_working_size;
  uint64_t last_failure_time;
  uint64_t last_success_time;
  uint32_t failure_count;
} SocketDNS_PayloadTracker;


typedef struct
{
  uint16_t initial_size;
  uint16_t fallback1_size;
  uint16_t fallback2_size;
  uint32_t reset_timeout_sec;

} SocketDNS_PayloadConfig;


extern void SocketDNS_payload_init (SocketDNS_PayloadTracker *tracker);


extern void SocketDNS_payload_config_init (SocketDNS_PayloadConfig *config);


extern uint16_t
SocketDNS_payload_get_size (const SocketDNS_PayloadTracker *tracker,
                            const SocketDNS_PayloadConfig *config);


extern void
SocketDNS_payload_failed (SocketDNS_PayloadTracker *tracker, uint64_t now);


extern void SocketDNS_payload_succeeded (SocketDNS_PayloadTracker *tracker,
                                         uint16_t size,
                                         uint64_t now);


extern int
SocketDNS_payload_should_reset (const SocketDNS_PayloadTracker *tracker,
                                const SocketDNS_PayloadConfig *config,
                                uint64_t now);


extern void SocketDNS_payload_reset (SocketDNS_PayloadTracker *tracker);


extern int
SocketDNS_payload_needs_tcp (const SocketDNS_PayloadTracker *tracker);


extern const char *SocketDNS_payload_state_name (SocketDNS_PayloadState state);


extern int
SocketDNS_name_in_bailiwick (const char *record_name, const char *query_name);


#define DNS_NEGATIVE_TTL_DEFAULT 300


#define DNS_NEGATIVE_TTL_MAX 3600


extern uint32_t SocketDNS_extract_negative_ttl (const unsigned char *msg,
                                                size_t msglen,
                                                SocketDNS_SOA *soa_out);


#endif
