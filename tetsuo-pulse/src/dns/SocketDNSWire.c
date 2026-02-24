/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "dns/SocketDNSWire.h"

#include <string.h>

const Except_T SocketDNS_WireError
    = { &SocketDNS_WireError, "DNS wire format error" };


#define dns_unpack_be16(p) socket_util_unpack_be16 (p)
#define dns_pack_be16(p, v) socket_util_pack_be16 (p, v)
#define dns_unpack_be32(p) socket_util_unpack_be32 (p)
#define dns_pack_be32(p, v) socket_util_pack_be32 (p, v)


#define DNS_FLAG_QR_MASK 0x8000
#define DNS_FLAG_QR_SHIFT 15
#define DNS_FLAG_OPCODE_MASK 0x7800
#define DNS_FLAG_OPCODE_SHIFT 11
#define DNS_FLAG_AA_MASK 0x0400
#define DNS_FLAG_AA_SHIFT 10
#define DNS_FLAG_TC_MASK 0x0200
#define DNS_FLAG_TC_SHIFT 9
#define DNS_FLAG_RD_MASK 0x0100
#define DNS_FLAG_RD_SHIFT 8
#define DNS_FLAG_RA_MASK 0x0080
#define DNS_FLAG_RA_SHIFT 7
#define DNS_FLAG_Z_MASK 0x0070
#define DNS_FLAG_Z_SHIFT 4
#define DNS_FLAG_RCODE_MASK 0x000F
#define DNS_FLAG_RCODE_SHIFT 0

static inline uint16_t
dns_pack_flags (const SocketDNS_Header *h)
{
  uint16_t flags = 0;

  flags |= ((uint16_t)(h->qr & 0x01)) << DNS_FLAG_QR_SHIFT;
  flags |= ((uint16_t)(h->opcode & 0x0F)) << DNS_FLAG_OPCODE_SHIFT;
  flags |= ((uint16_t)(h->aa & 0x01)) << DNS_FLAG_AA_SHIFT;
  flags |= ((uint16_t)(h->tc & 0x01)) << DNS_FLAG_TC_SHIFT;
  flags |= ((uint16_t)(h->rd & 0x01)) << DNS_FLAG_RD_SHIFT;
  flags |= ((uint16_t)(h->ra & 0x01)) << DNS_FLAG_RA_SHIFT;
  flags |= ((uint16_t)(h->z & 0x07)) << DNS_FLAG_Z_SHIFT;
  flags |= ((uint16_t)(h->rcode & 0x0F)) << DNS_FLAG_RCODE_SHIFT;

  return flags;
}

static inline void
dns_unpack_flags (uint16_t flags, SocketDNS_Header *h)
{
  h->qr = (uint8_t)((flags & DNS_FLAG_QR_MASK) >> DNS_FLAG_QR_SHIFT);
  h->opcode
      = (uint8_t)((flags & DNS_FLAG_OPCODE_MASK) >> DNS_FLAG_OPCODE_SHIFT);
  h->aa = (uint8_t)((flags & DNS_FLAG_AA_MASK) >> DNS_FLAG_AA_SHIFT);
  h->tc = (uint8_t)((flags & DNS_FLAG_TC_MASK) >> DNS_FLAG_TC_SHIFT);
  h->rd = (uint8_t)((flags & DNS_FLAG_RD_MASK) >> DNS_FLAG_RD_SHIFT);
  h->ra = (uint8_t)((flags & DNS_FLAG_RA_MASK) >> DNS_FLAG_RA_SHIFT);
  h->z = (uint8_t)((flags & DNS_FLAG_Z_MASK) >> DNS_FLAG_Z_SHIFT);
  h->rcode = (uint8_t)((flags & DNS_FLAG_RCODE_MASK) >> DNS_FLAG_RCODE_SHIFT);
}

int
SocketDNS_header_encode (const SocketDNS_Header *header,
                         unsigned char *buf,
                         size_t buflen)
{
  uint16_t flags;

  if (!header || !buf)
    return -1;

  if (buflen < DNS_HEADER_SIZE)
    return -1;


  dns_pack_be16 (buf + 0, header->id);


  flags = dns_pack_flags (header);
  dns_pack_be16 (buf + 2, flags);


  dns_pack_be16 (buf + 4, header->qdcount);


  dns_pack_be16 (buf + 6, header->ancount);


  dns_pack_be16 (buf + 8, header->nscount);


  dns_pack_be16 (buf + 10, header->arcount);

  return 0;
}

int
SocketDNS_header_decode (const unsigned char *data,
                         size_t datalen,
                         SocketDNS_Header *header)
{
  uint16_t flags;

  if (!data || !header)
    return -1;

  if (datalen < DNS_HEADER_SIZE)
    return -1;


  header->id = dns_unpack_be16 (data + 0);


  flags = dns_unpack_be16 (data + 2);
  dns_unpack_flags (flags, header);


  header->qdcount = dns_unpack_be16 (data + 4);


  header->ancount = dns_unpack_be16 (data + 6);


  header->nscount = dns_unpack_be16 (data + 8);


  header->arcount = dns_unpack_be16 (data + 10);

  return 0;
}

void
SocketDNS_header_init_query (SocketDNS_Header *header,
                             uint16_t id,
                             uint16_t qdcount)
{
  if (!header)
    return;

  memset (header, 0, sizeof (*header));
  header->id = id;
  header->qr = 0;
  header->opcode = DNS_OPCODE_QUERY;
  header->rd = 1;
  header->qdcount = qdcount;
}


static inline int
dns_char_equal_ci (unsigned char a, unsigned char b)
{
  if (a >= 'A' && a <= 'Z')
    a = (unsigned char)(a + 32);
  if (b >= 'A' && b <= 'Z')
    b = (unsigned char)(b + 32);
  return a == b;
}

int
SocketDNS_name_valid (const char *name)
{
  size_t wire_len;
  size_t label_len;
  const char *p;

  if (!name)
    return 0;


  if (name[0] == '\0' || (name[0] == '.' && name[1] == '\0'))
    return 1;

  wire_len = 0;
  label_len = 0;
  p = name;

  while (*p)
    {
      if (*p == '.')
        {
          if (label_len == 0)
            return 0;

          if (label_len > DNS_MAX_LABEL_LEN)
            return 0;
          wire_len += 1 + label_len;
          label_len = 0;
        }
      else
        {
          label_len++;
        }
      p++;
    }


  if (label_len > 0)
    {
      if (label_len > DNS_MAX_LABEL_LEN)
        return 0;
      wire_len += 1 + label_len;
    }


  wire_len += 1;


  if (wire_len > DNS_MAX_NAME_LEN)
    return 0;

  return 1;
}

size_t
SocketDNS_name_wire_length (const char *name)
{
  size_t wire_len;
  size_t label_len;
  const char *p;

  if (!name)
    return 0;


  if (name[0] == '\0' || (name[0] == '.' && name[1] == '\0'))
    return 1;

  wire_len = 0;
  label_len = 0;
  p = name;

  while (*p)
    {
      if (*p == '.')
        {
          if (label_len == 0 || label_len > DNS_MAX_LABEL_LEN)
            return 0;
          wire_len += 1 + label_len;
          label_len = 0;
        }
      else
        {
          label_len++;
        }
      p++;
    }


  if (label_len > 0)
    {
      if (label_len > DNS_MAX_LABEL_LEN)
        return 0;
      wire_len += 1 + label_len;
    }


  wire_len += 1;

  if (wire_len > DNS_MAX_NAME_LEN)
    return 0;

  return wire_len;
}

int
SocketDNS_name_encode (const char *name,
                       unsigned char *buf,
                       size_t buflen,
                       size_t *written)
{
  const char *label_start;
  const char *p;
  size_t pos;
  size_t label_len;

  if (!name || !buf)
    return -1;


  if (!SocketDNS_name_valid (name))
    return -1;

  pos = 0;


  if (name[0] == '\0' || (name[0] == '.' && name[1] == '\0'))
    {
      if (buflen < 1)
        return -1;
      buf[0] = 0;
      if (written)
        *written = 1;
      return 0;
    }

  label_start = name;
  p = name;

  while (*p)
    {
      if (*p == '.')
        {
          label_len = (size_t)(p - label_start);


          if (pos + 1 + label_len > buflen)
            return -1;

          buf[pos++] = (unsigned char)label_len;
          memcpy (buf + pos, label_start, label_len);
          pos += label_len;

          label_start = p + 1;
        }
      p++;
    }


  label_len = (size_t)(p - label_start);
  if (label_len > 0)
    {
      if (pos + 1 + label_len > buflen)
        return -1;
      buf[pos++] = (unsigned char)label_len;
      memcpy (buf + pos, label_start, label_len);
      pos += label_len;
    }


  if (pos >= buflen)
    return -1;
  buf[pos++] = 0;

  if (written)
    *written = pos;

  return 0;
}


static int
decode_compression_pointer (const unsigned char *msg,
                            size_t msglen,
                            size_t *wire_pos,
                            uint16_t *visited,
                            int *visited_count,
                            int *hops,
                            size_t *first_end,
                            int *jumped)
{
  uint16_t ptr_offset;
  int i;
  unsigned char len_byte;


  if (*wire_pos + 1 >= msglen)
    return -1;

  len_byte = msg[*wire_pos];
  ptr_offset = ((uint16_t)(len_byte & 0x3F) << 8) | msg[*wire_pos + 1];


  if (ptr_offset >= msglen || ptr_offset >= *wire_pos)
    return -1;


  if (!*jumped)
    {
      *first_end = *wire_pos + 2;
      *jumped = 1;
    }


  for (i = 0; i < *visited_count; i++)
    {
      if (visited[i] == ptr_offset)
        return -1;
    }


  if (*visited_count < DNS_MAX_POINTER_HOPS)
    visited[(*visited_count)++] = (uint16_t)*wire_pos;


  if (++(*hops) > DNS_MAX_POINTER_HOPS)
    return -1;

  *wire_pos = ptr_offset;
  return 0;
}


static int
decode_label (const unsigned char *msg,
              size_t msglen,
              size_t *wire_pos,
              char *buf,
              size_t buflen,
              size_t *out_pos,
              unsigned char len_byte)
{
  if (len_byte > DNS_MAX_LABEL_LEN)
    return -1;


  if (*wire_pos + 1 + len_byte > msglen)
    return -1;


  if (*out_pos > 0)
    {
      if (*out_pos + 1 + len_byte >= buflen)
        return -1;
      buf[(*out_pos)++] = '.';
    }


  if (*out_pos + len_byte >= buflen)
    return -1;


  memcpy (buf + *out_pos, msg + *wire_pos + 1, len_byte);
  *out_pos += len_byte;
  *wire_pos += 1 + len_byte;

  return 0;
}

int
SocketDNS_name_decode (const unsigned char *msg,
                       size_t msglen,
                       size_t offset,
                       char *buf,
                       size_t buflen,
                       size_t *consumed)
{
  size_t out_pos;
  size_t wire_pos;
  size_t first_end;
  int hops;
  int jumped;
  uint16_t visited[DNS_MAX_POINTER_HOPS];
  int visited_count;

  if (!msg || !buf || buflen == 0)
    return -1;

  if (offset >= msglen)
    return -1;

  out_pos = 0;
  wire_pos = offset;
  first_end = 0;
  hops = 0;
  jumped = 0;
  visited_count = 0;

  while (1)
    {
      unsigned char len_byte;

      if (wire_pos >= msglen)
        return -1;

      len_byte = msg[wire_pos];


      if ((len_byte & DNS_COMPRESSION_FLAG) == DNS_COMPRESSION_FLAG)
        {
          if (decode_compression_pointer (msg,
                                          msglen,
                                          &wire_pos,
                                          visited,
                                          &visited_count,
                                          &hops,
                                          &first_end,
                                          &jumped)
              != 0)
            return -1;
          continue;
        }


      if ((len_byte & 0xC0) != 0)
        return -1;


      if (len_byte == 0)
        {
          if (!jumped)
            first_end = wire_pos + 1;
          break;
        }


      if (decode_label (msg, msglen, &wire_pos, buf, buflen, &out_pos, len_byte)
          != 0)
        return -1;
    }


  if (out_pos >= buflen)
    return -1;
  buf[out_pos] = '\0';

  if (consumed)
    *consumed = first_end - offset;

  return (int)out_pos;
}

int
SocketDNS_name_equal (const char *name1, const char *name2)
{
  const char *p1, *p2;

  if (!name1 || !name2)
    return 0;

  p1 = name1;
  p2 = name2;

  while (*p1 && *p2)
    {
      if (!dns_char_equal_ci ((unsigned char)*p1, (unsigned char)*p2))
        return 0;
      p1++;
      p2++;
    }


  while (*p1 == '.')
    p1++;
  while (*p2 == '.')
    p2++;

  return (*p1 == '\0' && *p2 == '\0');
}


int
SocketDNS_question_encode (const SocketDNS_Question *question,
                           unsigned char *buf,
                           size_t buflen,
                           size_t *written)
{
  size_t name_len;
  size_t pos;

  if (!question || !buf)
    return -1;


  if (SocketDNS_name_encode (question->qname, buf, buflen, &name_len) != 0)
    return -1;

  pos = name_len;


  if (pos + 4 > buflen)
    return -1;


  dns_pack_be16 (buf + pos, question->qtype);
  pos += 2;


  dns_pack_be16 (buf + pos, question->qclass);
  pos += 2;

  if (written)
    *written = pos;

  return 0;
}

int
SocketDNS_question_decode (const unsigned char *msg,
                           size_t msglen,
                           size_t offset,
                           SocketDNS_Question *question,
                           size_t *consumed)
{
  size_t name_consumed;
  int name_len;
  size_t pos;

  if (!msg || !question)
    return -1;

  if (offset >= msglen)
    return -1;


  name_len = SocketDNS_name_decode (msg,
                                    msglen,
                                    offset,
                                    question->qname,
                                    sizeof (question->qname),
                                    &name_consumed);
  if (name_len < 0)
    return -1;

  pos = offset + name_consumed;


  if (pos + 4 > msglen)
    return -1;


  question->qtype = dns_unpack_be16 (msg + pos);
  pos += 2;


  question->qclass = dns_unpack_be16 (msg + pos);
  pos += 2;

  if (consumed)
    *consumed = pos - offset;

  return 0;
}

void
SocketDNS_question_init (SocketDNS_Question *question,
                         const char *name,
                         uint16_t qtype)
{
  size_t name_len;

  if (!question)
    return;

  memset (question, 0, sizeof (*question));

  if (name)
    {
      name_len = strlen (name);
      if (name_len >= sizeof (question->qname))
        name_len = sizeof (question->qname) - 1;
      memcpy (question->qname, name, name_len);
      question->qname[name_len] = '\0';
    }

  question->qtype = qtype;
  question->qclass = DNS_CLASS_IN;
}


#define DNS_RR_FIXED_SIZE 10

int
SocketDNS_rr_decode (const unsigned char *msg,
                     size_t msglen,
                     size_t offset,
                     SocketDNS_RR *rr,
                     size_t *consumed)
{
  size_t name_consumed;
  int name_len;
  size_t pos;
  uint16_t rdlength;

  if (!msg || !rr)
    return -1;

  if (offset >= msglen)
    return -1;


  name_len = SocketDNS_name_decode (
      msg, msglen, offset, rr->name, sizeof (rr->name), &name_consumed);
  if (name_len < 0)
    return -1;

  pos = offset + name_consumed;


  if (pos + DNS_RR_FIXED_SIZE > msglen)
    return -1;


  rr->type = dns_unpack_be16 (msg + pos);
  pos += 2;


  rr->rclass = dns_unpack_be16 (msg + pos);
  pos += 2;


  rr->ttl = dns_unpack_be32 (msg + pos);
  pos += 4;


  rdlength = dns_unpack_be16 (msg + pos);
  pos += 2;


  if (rdlength > msglen)
    return -1;
  if (pos > msglen - rdlength)
    return -1;

  rr->rdlength = rdlength;
  rr->rdata = (rdlength > 0) ? (msg + pos) : NULL;

  if (consumed)
    *consumed = name_consumed + DNS_RR_FIXED_SIZE + rdlength;

  return 0;
}

int
SocketDNS_rr_skip (const unsigned char *msg,
                   size_t msglen,
                   size_t offset,
                   size_t *consumed)
{
  char name_buf[DNS_MAX_NAME_LEN];
  size_t name_consumed;
  int name_len;
  size_t pos;
  uint16_t rdlength;

  if (!msg)
    return -1;

  if (offset >= msglen)
    return -1;


  name_len = SocketDNS_name_decode (
      msg, msglen, offset, name_buf, sizeof (name_buf), &name_consumed);
  if (name_len < 0)
    return -1;

  pos = offset + name_consumed;


  if (pos + DNS_RR_FIXED_SIZE > msglen)
    return -1;


  rdlength = dns_unpack_be16 (msg + pos + 8);


  if (rdlength > msglen)
    return -1;
  if (pos + DNS_RR_FIXED_SIZE > msglen - rdlength)
    return -1;


  if (consumed)
    *consumed = name_consumed + DNS_RR_FIXED_SIZE + rdlength;

  return 0;
}


int
SocketDNS_rdata_parse_a (const SocketDNS_RR *rr, struct in_addr *addr)
{
  if (!rr || !addr)
    return -1;


  if (rr->type != DNS_TYPE_A)
    return -1;


  if (rr->rdlength != DNS_RDATA_A_SIZE)
    return -1;


  if (!rr->rdata)
    return -1;


  memcpy (&addr->s_addr, rr->rdata, DNS_RDATA_A_SIZE);

  return 0;
}

int
SocketDNS_rdata_parse_aaaa (const SocketDNS_RR *rr, struct in6_addr *addr)
{
  if (!rr || !addr)
    return -1;


  if (rr->type != DNS_TYPE_AAAA)
    return -1;


  if (rr->rdlength != DNS_RDATA_AAAA_SIZE)
    return -1;


  if (!rr->rdata)
    return -1;


  memcpy (addr->s6_addr, rr->rdata, DNS_RDATA_AAAA_SIZE);

  return 0;
}


int
SocketDNS_rdata_parse_cname (const unsigned char *msg,
                             size_t msglen,
                             const SocketDNS_RR *rr,
                             char *cname,
                             size_t cnamelen)
{
  size_t rdata_offset;

  if (!msg || !rr || !cname || cnamelen == 0)
    return -1;


  if (rr->type != DNS_TYPE_CNAME)
    return -1;


  if (!rr->rdata || rr->rdlength == 0)
    return -1;


  rdata_offset = (size_t)(rr->rdata - msg);


  if (rdata_offset >= msglen || rdata_offset + rr->rdlength > msglen)
    return -1;


  return SocketDNS_name_decode (
      msg, msglen, rdata_offset, cname, cnamelen, NULL);
}


static void
parse_soa_fixed_fields (const unsigned char *msg,
                        size_t offset,
                        SocketDNS_SOA *soa)
{
  soa->serial = dns_unpack_be32 (msg + offset);
  offset += 4;
  soa->refresh = dns_unpack_be32 (msg + offset);
  offset += 4;
  soa->retry = dns_unpack_be32 (msg + offset);
  offset += 4;
  soa->expire = dns_unpack_be32 (msg + offset);
  offset += 4;
  soa->minimum = dns_unpack_be32 (msg + offset);
}

int
SocketDNS_rdata_parse_soa (const unsigned char *msg,
                           size_t msglen,
                           const SocketDNS_RR *rr,
                           SocketDNS_SOA *soa)
{
  size_t rdata_offset;
  size_t offset;
  size_t consumed;
  int name_len;

  if (!msg || !rr || !soa)
    return -1;


  if (rr->type != DNS_TYPE_SOA)
    return -1;


  if (!rr->rdata || rr->rdlength == 0)
    return -1;


  rdata_offset = (size_t)(rr->rdata - msg);


  if (rdata_offset >= msglen || rdata_offset + rr->rdlength > msglen)
    return -1;

  offset = rdata_offset;


  name_len = SocketDNS_name_decode (
      msg, msglen, offset, soa->mname, sizeof (soa->mname), &consumed);
  if (name_len < 0)
    return -1;
  offset += consumed;


  name_len = SocketDNS_name_decode (
      msg, msglen, offset, soa->rname, sizeof (soa->rname), &consumed);
  if (name_len < 0)
    return -1;
  offset += consumed;


  if (offset + DNS_SOA_FIXED_SIZE > rdata_offset + rr->rdlength)
    return -1;


  if (offset + DNS_SOA_FIXED_SIZE > msglen)
    return -1;


  parse_soa_fixed_fields (msg, offset, soa);

  return 0;
}


void
SocketDNS_opt_init (SocketDNS_OPT *opt, uint16_t udp_size)
{
  if (!opt)
    return;

  memset (opt, 0, sizeof (*opt));


  opt->udp_payload_size
      = (udp_size < DNS_EDNS0_MIN_UDPSIZE) ? DNS_EDNS0_MIN_UDPSIZE : udp_size;
  opt->version = DNS_EDNS0_VERSION;
}

int
SocketDNS_opt_encode (const SocketDNS_OPT *opt,
                      unsigned char *buf,
                      size_t buflen)
{
  size_t total;
  uint32_t ttl;
  unsigned char *p;

  if (!opt || !buf)
    return -1;

  total = DNS_OPT_FIXED_SIZE + opt->rdlength;
  if (buflen < total)
    return -1;

  p = buf;


  *p++ = 0x00;


  dns_pack_be16 (p, DNS_TYPE_OPT);
  p += 2;


  dns_pack_be16 (p, opt->udp_payload_size);
  p += 2;


  ttl = ((uint32_t)opt->extended_rcode << 24) | ((uint32_t)opt->version << 16)
        | ((uint32_t)(opt->do_bit ? 0x8000 : 0))
        | ((uint32_t)(opt->z & 0x7FFF));
  dns_pack_be32 (p, ttl);
  p += 4;


  dns_pack_be16 (p, opt->rdlength);
  p += 2;


  if (opt->rdlength > 0 && opt->rdata != NULL)
    memcpy (p, opt->rdata, opt->rdlength);

  return (int)total;
}

int
SocketDNS_opt_decode (const unsigned char *buf, size_t len, SocketDNS_OPT *opt)
{
  const unsigned char *p;
  uint16_t type;
  uint32_t ttl;

  if (!buf || !opt)
    return -1;

  if (len < DNS_OPT_FIXED_SIZE)
    return -1;

  p = buf;


  if (*p++ != 0x00)
    return -1;


  type = dns_unpack_be16 (p);
  p += 2;
  if (type != DNS_TYPE_OPT)
    return -1;


  opt->udp_payload_size = dns_unpack_be16 (p);
  p += 2;


  ttl = dns_unpack_be32 (p);
  p += 4;

  opt->extended_rcode = (uint8_t)((ttl >> 24) & 0xFF);
  opt->version = (uint8_t)((ttl >> 16) & 0xFF);
  opt->do_bit = (uint8_t)((ttl >> 15) & 0x01);
  opt->z = (uint16_t)(ttl & 0x7FFF);


  opt->rdlength = dns_unpack_be16 (p);
  p += 2;


  if (len < (size_t)DNS_OPT_FIXED_SIZE + opt->rdlength)
    return -1;


  opt->rdata = (opt->rdlength > 0) ? p : NULL;

  return DNS_OPT_FIXED_SIZE + (int)opt->rdlength;
}


int
SocketDNS_opt_is_valid_name (unsigned char name_byte)
{
  return (name_byte == 0x00) ? 1 : 0;
}

SocketDNS_OPT_ValidationResult
SocketDNS_opt_validate (const SocketDNS_OPT *opt, size_t rdata_len)
{
  SocketDNS_EDNSOptionIter iter;
  SocketDNS_EDNSOption option;

  if (!opt)
    return DNS_OPT_INVALID_RDATA;


  if (opt->rdlength > rdata_len)
    return DNS_OPT_TRUNCATED;


  if (opt->rdlength == 0)
    return DNS_OPT_VALID;


  if (opt->rdata == NULL && opt->rdlength > 0)
    return DNS_OPT_INVALID_RDATA;

  SocketDNS_edns_option_iter_init (&iter, opt->rdata, opt->rdlength);


  while (SocketDNS_edns_option_iter_next (&iter, &option))
    {
    }


  if (iter.pos != iter.end)
    return DNS_OPT_MALFORMED_OPTION;

  return DNS_OPT_VALID;
}

int
SocketDNS_response_count_opt (const unsigned char *msg,
                              size_t msg_len,
                              const SocketDNS_Header *hdr)
{
  size_t offset;
  int opt_count;
  uint16_t i;
  uint16_t qdcount, ancount, nscount, arcount;
  SocketDNS_Question q;
  SocketDNS_RR rr;
  size_t consumed;

  if (!msg || !hdr || msg_len < DNS_HEADER_SIZE)
    return -1;

  qdcount = hdr->qdcount;
  ancount = hdr->ancount;
  nscount = hdr->nscount;
  arcount = hdr->arcount;

  offset = DNS_HEADER_SIZE;


  for (i = 0; i < qdcount; i++)
    {
      if (SocketDNS_question_decode (msg, msg_len, offset, &q, &consumed) < 0)
        return -1;
      offset += consumed;
    }


  for (i = 0; i < ancount; i++)
    {
      if (SocketDNS_rr_decode (msg, msg_len, offset, &rr, &consumed) < 0)
        return -1;
      offset += consumed;
    }


  for (i = 0; i < nscount; i++)
    {
      if (SocketDNS_rr_decode (msg, msg_len, offset, &rr, &consumed) < 0)
        return -1;
      offset += consumed;
    }


  opt_count = 0;
  for (i = 0; i < arcount; i++)
    {
      if (SocketDNS_rr_decode (msg, msg_len, offset, &rr, &consumed) < 0)
        return -1;

      if (rr.type == DNS_TYPE_OPT)
        opt_count++;

      offset += consumed;
    }

  return opt_count;
}

const char *
SocketDNS_opt_validation_str (SocketDNS_OPT_ValidationResult result)
{
  switch (result)
    {
    case DNS_OPT_VALID:
      return "valid";
    case DNS_OPT_INVALID_NAME:
      return "invalid NAME (must be root)";
    case DNS_OPT_INVALID_TYPE:
      return "invalid TYPE (must be 41)";
    case DNS_OPT_MULTIPLE:
      return "multiple OPT records";
    case DNS_OPT_TRUNCATED:
      return "truncated RDATA";
    case DNS_OPT_MALFORMED_OPTION:
      return "malformed option in RDATA";
    case DNS_OPT_INVALID_RDATA:
      return "invalid RDATA";
    default:
      return "unknown error";
    }
}

uint16_t
SocketDNS_opt_extended_rcode (const SocketDNS_Header *hdr,
                              const SocketDNS_OPT *opt)
{
  uint16_t rcode;

  if (!hdr)
    return 0;


  rcode = (uint16_t)(hdr->rcode & 0x0F);


  if (opt != NULL)
    rcode |= ((uint16_t)opt->extended_rcode << 4);

  return rcode;
}


void
SocketDNS_opt_ttl_decode (uint32_t ttl, SocketDNS_OPT_Flags *flags)
{
  if (!flags)
    return;

  flags->extended_rcode = (uint8_t)((ttl >> 24) & 0xFF);
  flags->version = (uint8_t)((ttl >> 16) & 0xFF);
  flags->do_bit = (uint8_t)((ttl >> 15) & 0x01);
  flags->z = (uint16_t)(ttl & 0x7FFF);
}

uint32_t
SocketDNS_opt_ttl_encode (const SocketDNS_OPT_Flags *flags)
{
  if (!flags)
    return 0;

  return ((uint32_t)flags->extended_rcode << 24)
         | ((uint32_t)flags->version << 16)
         | ((uint32_t)(flags->do_bit ? 0x8000 : 0))
         | ((uint32_t)(flags->z & 0x7FFF));
}

int
SocketDNS_opt_get_version (const SocketDNS_OPT *opt)
{
  if (!opt)
    return -1;

  return (int)opt->version;
}

int
SocketDNS_opt_is_badvers (const SocketDNS_Header *hdr, const SocketDNS_OPT *opt)
{
  uint16_t ext_rcode;

  if (!hdr)
    return 0;

  ext_rcode = SocketDNS_opt_extended_rcode (hdr, opt);

  return (ext_rcode == DNS_RCODE_EXT_BADVERS) ? 1 : 0;
}


int
SocketDNS_edns_option_encode (const SocketDNS_EDNSOption *option,
                              unsigned char *buf,
                              size_t buflen)
{
  size_t total;

  if (!option || !buf)
    return -1;


  total = DNS_EDNS_OPTION_HEADER_SIZE + option->length;

  if (buflen < total)
    return -1;


  dns_pack_be16 (buf, option->code);


  dns_pack_be16 (buf + 2, option->length);


  if (option->length > 0)
    {
      if (!option->data)
        return -1;
      memcpy (buf + 4, option->data, option->length);
    }

  return (int)total;
}

void
SocketDNS_edns_option_iter_init (SocketDNS_EDNSOptionIter *iter,
                                 const unsigned char *rdata,
                                 size_t rdlen)
{
  if (!iter)
    return;

  if (rdata && rdlen > 0)
    {
      iter->pos = rdata;
      iter->end = rdata + rdlen;
    }
  else
    {
      iter->pos = NULL;
      iter->end = NULL;
    }
}

int
SocketDNS_edns_option_iter_next (SocketDNS_EDNSOptionIter *iter,
                                 SocketDNS_EDNSOption *option)
{
  uint16_t code;
  uint16_t length;
  size_t remaining;

  if (!iter || !option)
    return 0;


  if (!iter->pos || !iter->end || iter->pos >= iter->end)
    return 0;

  remaining = (size_t)(iter->end - iter->pos);


  if (remaining < DNS_EDNS_OPTION_HEADER_SIZE)
    return 0;


  code = dns_unpack_be16 (iter->pos);


  length = dns_unpack_be16 (iter->pos + 2);


  if (remaining < (size_t)DNS_EDNS_OPTION_HEADER_SIZE + (size_t)length)
    return 0;


  option->code = code;
  option->length = length;
  option->data = (length > 0) ? (iter->pos + 4) : NULL;


  iter->pos += (size_t)DNS_EDNS_OPTION_HEADER_SIZE + (size_t)length;

  return 1;
}

int
SocketDNS_edns_option_find (const unsigned char *rdata,
                            size_t rdlen,
                            uint16_t code,
                            SocketDNS_EDNSOption *option)
{
  SocketDNS_EDNSOptionIter iter;
  SocketDNS_EDNSOption opt;

  if (!option)
    return 0;


  SocketDNS_edns_option_iter_init (&iter, rdata, rdlen);


  while (SocketDNS_edns_option_iter_next (&iter, &opt))
    {
      if (opt.code == code)
        {
          *option = opt;
          return 1;
        }
    }

  return 0;
}

int
SocketDNS_edns_options_encode (const SocketDNS_EDNSOption *options,
                               size_t count,
                               unsigned char *buf,
                               size_t buflen)
{
  size_t pos;
  size_t i;
  int encoded;

  if (!buf)
    return -1;


  if (!options || count == 0)
    return 0;

  pos = 0;

  for (i = 0; i < count; i++)
    {
      encoded
          = SocketDNS_edns_option_encode (&options[i], buf + pos, buflen - pos);
      if (encoded < 0)
        return -1;

      pos += (size_t)encoded;
    }

  return (int)pos;
}


void
SocketDNS_payload_init (SocketDNS_PayloadTracker *tracker)
{
  if (!tracker)
    return;

  tracker->state = DNS_PAYLOAD_STATE_4096;
  tracker->last_working_size = 0;
  tracker->last_failure_time = 0;
  tracker->last_success_time = 0;
  tracker->failure_count = 0;
}

void
SocketDNS_payload_config_init (SocketDNS_PayloadConfig *config)
{
  if (!config)
    return;

  config->initial_size = DNS_PAYLOAD_INITIAL;
  config->fallback1_size = DNS_PAYLOAD_FALLBACK1;
  config->fallback2_size = DNS_PAYLOAD_FALLBACK2;
  config->reset_timeout_sec = DNS_PAYLOAD_RESET_TIMEOUT;
}

uint16_t
SocketDNS_payload_get_size (const SocketDNS_PayloadTracker *tracker,
                            const SocketDNS_PayloadConfig *config)
{
  SocketDNS_PayloadConfig defaults;
  const SocketDNS_PayloadConfig *cfg;
  uint16_t size;

  if (!tracker)
    return DNS_PAYLOAD_INITIAL;


  if (config)
    {
      cfg = config;
    }
  else
    {
      SocketDNS_payload_config_init (&defaults);
      cfg = &defaults;
    }


  if (tracker->last_working_size > 0)
    {
      size = tracker->last_working_size;
      if (size < DNS_EDNS0_MIN_UDPSIZE)
        size = DNS_EDNS0_MIN_UDPSIZE;
      return size;
    }


  switch (tracker->state)
    {
    case DNS_PAYLOAD_STATE_4096:
      size = cfg->initial_size;
      break;
    case DNS_PAYLOAD_STATE_1400:
      size = cfg->fallback1_size;
      break;
    case DNS_PAYLOAD_STATE_512:
      size = cfg->fallback2_size;
      break;
    case DNS_PAYLOAD_STATE_TCP:
      return 0;
    default:
      size = cfg->initial_size;
      break;
    }


  if (size < DNS_EDNS0_MIN_UDPSIZE)
    size = DNS_EDNS0_MIN_UDPSIZE;

  return size;
}

void
SocketDNS_payload_failed (SocketDNS_PayloadTracker *tracker, uint64_t now)
{
  if (!tracker)
    return;

  tracker->last_failure_time = now;
  tracker->failure_count++;


  tracker->last_working_size = 0;


  switch (tracker->state)
    {
    case DNS_PAYLOAD_STATE_4096:
      tracker->state = DNS_PAYLOAD_STATE_1400;
      tracker->failure_count = 0;
      break;
    case DNS_PAYLOAD_STATE_1400:
      tracker->state = DNS_PAYLOAD_STATE_512;
      tracker->failure_count = 0;
      break;
    case DNS_PAYLOAD_STATE_512:
      tracker->state = DNS_PAYLOAD_STATE_TCP;
      tracker->failure_count = 0;
      break;
    case DNS_PAYLOAD_STATE_TCP:

      break;
    }
}

void
SocketDNS_payload_succeeded (SocketDNS_PayloadTracker *tracker,
                             uint16_t size,
                             uint64_t now)
{
  if (!tracker)
    return;

  tracker->last_success_time = now;
  tracker->failure_count = 0;


  if (size < DNS_EDNS0_MIN_UDPSIZE)
    size = DNS_EDNS0_MIN_UDPSIZE;
  tracker->last_working_size = size;
}

int
SocketDNS_payload_should_reset (const SocketDNS_PayloadTracker *tracker,
                                const SocketDNS_PayloadConfig *config,
                                uint64_t now)
{
  SocketDNS_PayloadConfig defaults;
  const SocketDNS_PayloadConfig *cfg;
  uint64_t elapsed;

  if (!tracker)
    return 0;


  if (tracker->state == DNS_PAYLOAD_STATE_4096
      && tracker->last_working_size == 0)
    return 0;


  if (config)
    {
      cfg = config;
    }
  else
    {
      SocketDNS_payload_config_init (&defaults);
      cfg = &defaults;
    }


  if (tracker->last_success_time > 0)
    {
      elapsed = now - tracker->last_success_time;
      if (elapsed >= cfg->reset_timeout_sec)
        return 1;
    }


  if (tracker->last_failure_time > 0
      && tracker->state != DNS_PAYLOAD_STATE_4096)
    {
      elapsed = now - tracker->last_failure_time;
      if (elapsed >= cfg->reset_timeout_sec)
        return 1;
    }

  return 0;
}

void
SocketDNS_payload_reset (SocketDNS_PayloadTracker *tracker)
{
  if (!tracker)
    return;

  tracker->state = DNS_PAYLOAD_STATE_4096;
  tracker->last_working_size = 0;
  tracker->failure_count = 0;
}

int
SocketDNS_payload_needs_tcp (const SocketDNS_PayloadTracker *tracker)
{
  if (!tracker)
    return 0;

  return (tracker->state == DNS_PAYLOAD_STATE_TCP) ? 1 : 0;
}

const char *
SocketDNS_payload_state_name (SocketDNS_PayloadState state)
{
  switch (state)
    {
    case DNS_PAYLOAD_STATE_4096:
      return "4096";
    case DNS_PAYLOAD_STATE_1400:
      return "1400";
    case DNS_PAYLOAD_STATE_512:
      return "512";
    case DNS_PAYLOAD_STATE_TCP:
      return "TCP";
    default:
      return "unknown";
    }
}


int
SocketDNS_name_in_bailiwick (const char *record_name, const char *query_name)
{
  size_t rec_len, qry_len;

  if (!record_name || !query_name)
    return 0;


  if (SocketDNS_name_equal (record_name, query_name))
    return 1;

  rec_len = strlen (record_name);
  qry_len = strlen (query_name);


  while (rec_len > 0 && record_name[rec_len - 1] == '.')
    rec_len--;
  while (qry_len > 0 && query_name[qry_len - 1] == '.')
    qry_len--;


  if (rec_len <= qry_len)
    return 0;


  if (record_name[rec_len - qry_len - 1] != '.')
    return 0;


  const char *suffix = record_name + (rec_len - qry_len);
  for (size_t i = 0; i < qry_len; i++)
    {
      if (!dns_char_equal_ci ((unsigned char)suffix[i],
                              (unsigned char)query_name[i]))
        return 0;
    }

  return 1;
}


static int
skip_dns_section (const unsigned char *msg,
                  size_t msglen,
                  size_t *offset,
                  uint16_t count,
                  int skip_questions)
{
  uint16_t i;
  size_t consumed;

  for (i = 0; i < count; i++)
    {
      if (skip_questions)
        {
          SocketDNS_Question question;
          if (SocketDNS_question_decode (
                  msg, msglen, *offset, &question, &consumed)
              != 0)
            return -1;
        }
      else
        {
          if (SocketDNS_rr_skip (msg, msglen, *offset, &consumed) != 0)
            return -1;
        }
      *offset += consumed;
    }

  return 0;
}


uint32_t
SocketDNS_extract_negative_ttl (const unsigned char *msg,
                                size_t msglen,
                                SocketDNS_SOA *soa_out)
{
  SocketDNS_Header header;
  SocketDNS_RR rr;
  SocketDNS_SOA soa;
  size_t offset;
  size_t consumed;
  uint16_t i;
  uint32_t neg_ttl;

  if (!msg || msglen < DNS_HEADER_SIZE)
    return DNS_NEGATIVE_TTL_DEFAULT;


  if (SocketDNS_header_decode (msg, msglen, &header) != 0)
    return DNS_NEGATIVE_TTL_DEFAULT;


  offset = DNS_HEADER_SIZE;
  if (skip_dns_section (msg, msglen, &offset, header.qdcount, 1) != 0)
    return DNS_NEGATIVE_TTL_DEFAULT;
  if (skip_dns_section (msg, msglen, &offset, header.ancount, 0) != 0)
    return DNS_NEGATIVE_TTL_DEFAULT;


  for (i = 0; i < header.nscount; i++)
    {
      if (SocketDNS_rr_decode (msg, msglen, offset, &rr, &consumed) != 0)
        return DNS_NEGATIVE_TTL_DEFAULT;

      if (rr.type == DNS_TYPE_SOA)
        {
          if (SocketDNS_rdata_parse_soa (msg, msglen, &rr, &soa) != 0)
            {
              offset += consumed;
              continue;
            }


          if (soa_out)
            *soa_out = soa;


          neg_ttl = (rr.ttl < soa.minimum) ? rr.ttl : soa.minimum;


          if (neg_ttl > DNS_NEGATIVE_TTL_MAX)
            neg_ttl = DNS_NEGATIVE_TTL_MAX;

          return neg_ttl;
        }

      offset += consumed;
    }


  return DNS_NEGATIVE_TTL_DEFAULT;
}
