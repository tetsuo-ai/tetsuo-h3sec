/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include "dns/SocketDNSError.h"
#include "dns/SocketDNSWire.h"
#include "core/SocketUTF8.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>


static const char *ede_code_names[] = { "Other Error",
                                        "Unsupported DNSKEY Algorithm",
                                        "Unsupported DS Digest Type",
                                        "Stale Answer",
                                        "Forged Answer",
                                        "DNSSEC Indeterminate",
                                        "DNSSEC Bogus",
                                        "Signature Expired",
                                        "Signature Not Yet Valid",
                                        "DNSKEY Missing",
                                        "RRSIGs Missing",
                                        "No Zone Key Bit Set",
                                        "NSEC Missing",
                                        "Cached Error",
                                        "Not Ready",
                                        "Blocked",
                                        "Censored",
                                        "Filtered",
                                        "Prohibited",
                                        "Stale NXDOMAIN Answer",
                                        "Not Authoritative",
                                        "Not Supported",
                                        "No Reachable Authority",
                                        "Network Error",
                                        "Invalid Data" };

_Static_assert (sizeof (ede_code_names) / sizeof (ede_code_names[0])
                    == DNS_EDE_MAX_DEFINED + 1,
                "ede_code_names array size must match DNS_EDE_MAX_DEFINED + 1");


static const char *ede_code_descriptions[]
    = { "Catchall for errors not matching other defined codes",
        "DNSKEY algorithm not supported by the validator",
        "DS digest type not supported by the validator",
        "Answer served from stale cache due to timeout",
        "Answer was forged or modified by policy",
        "DNSSEC validation state could not be determined",
        "DNSSEC validation failed (signature invalid, chain broken, etc.)",
        "RRSIG validity period has expired",
        "RRSIG inception time is in the future",
        "No matching DNSKEY found for RRSIG verification",
        "No RRSIGs found for the RRset requiring validation",
        "DNSKEY record has no zone flag set (bit 7)",
        "NSEC/NSEC3 record missing for denial of existence proof",
        "Previous SERVFAIL response cached and returned",
        "Server is not ready to serve queries",
        "Query blocked by server operator policy",
        "Answer censored due to external requirement",
        "Answer filtered per client-requested policy",
        "Client is not authorized for this query",
        "Stale NXDOMAIN answer served from cache",
        "Server is not authoritative and recursion is disabled",
        "Requested query type or operation not supported",
        "Cannot reach any authoritative nameservers",
        "Network error communicating with remote server",
        "Zone data is too old or has expired" };

_Static_assert (sizeof (ede_code_descriptions)
                        / sizeof (ede_code_descriptions[0])
                    == DNS_EDE_MAX_DEFINED + 1,
                "ede_code_descriptions array size must match "
                "DNS_EDE_MAX_DEFINED + 1");


static const char *ede_category_names[]
    = { "General",       "DNSSEC",       "Stale Cache",
        "Policy/Filter", "Server State", "Network" };

_Static_assert (sizeof (ede_category_names) / sizeof (ede_category_names[0])
                    == DNS_EDE_CATEGORY_NETWORK + 1,
                "ede_category_names array size must match "
                "DNS_EDE_CATEGORY_NETWORK + 1");


static const SocketDNS_EDECategory ede_code_to_category[]
    = { [DNS_EDE_OTHER] = DNS_EDE_CATEGORY_GENERAL,
        [DNS_EDE_UNSUPPORTED_DNSKEY_ALGORITHM] = DNS_EDE_CATEGORY_DNSSEC,
        [DNS_EDE_UNSUPPORTED_DS_DIGEST_TYPE] = DNS_EDE_CATEGORY_DNSSEC,
        [DNS_EDE_STALE_ANSWER] = DNS_EDE_CATEGORY_STALE,
        [DNS_EDE_FORGED_ANSWER] = DNS_EDE_CATEGORY_POLICY,
        [DNS_EDE_DNSSEC_INDETERMINATE] = DNS_EDE_CATEGORY_DNSSEC,
        [DNS_EDE_DNSSEC_BOGUS] = DNS_EDE_CATEGORY_DNSSEC,
        [DNS_EDE_SIGNATURE_EXPIRED] = DNS_EDE_CATEGORY_DNSSEC,
        [DNS_EDE_SIGNATURE_NOT_YET_VALID] = DNS_EDE_CATEGORY_DNSSEC,
        [DNS_EDE_DNSKEY_MISSING] = DNS_EDE_CATEGORY_DNSSEC,
        [DNS_EDE_RRSIGS_MISSING] = DNS_EDE_CATEGORY_DNSSEC,
        [DNS_EDE_NO_ZONE_KEY_BIT_SET] = DNS_EDE_CATEGORY_DNSSEC,
        [DNS_EDE_NSEC_MISSING] = DNS_EDE_CATEGORY_DNSSEC,
        [DNS_EDE_CACHED_ERROR] = DNS_EDE_CATEGORY_SERVER,
        [DNS_EDE_NOT_READY] = DNS_EDE_CATEGORY_SERVER,
        [DNS_EDE_BLOCKED] = DNS_EDE_CATEGORY_POLICY,
        [DNS_EDE_CENSORED] = DNS_EDE_CATEGORY_POLICY,
        [DNS_EDE_FILTERED] = DNS_EDE_CATEGORY_POLICY,
        [DNS_EDE_PROHIBITED] = DNS_EDE_CATEGORY_POLICY,
        [DNS_EDE_STALE_NXDOMAIN_ANSWER] = DNS_EDE_CATEGORY_STALE,
        [DNS_EDE_NOT_AUTHORITATIVE] = DNS_EDE_CATEGORY_SERVER,
        [DNS_EDE_NOT_SUPPORTED] = DNS_EDE_CATEGORY_SERVER,
        [DNS_EDE_NO_REACHABLE_AUTHORITY] = DNS_EDE_CATEGORY_NETWORK,
        [DNS_EDE_NETWORK_ERROR] = DNS_EDE_CATEGORY_NETWORK,
        [DNS_EDE_INVALID_DATA] = DNS_EDE_CATEGORY_NETWORK };

void
SocketDNS_ede_init (SocketDNS_ExtendedError *ede)
{
  if (ede == NULL)
    return;

  ede->info_code = 0;
  ede->present = false;
  ede->extra_text_len = 0;
  ede->extra_text[0] = '\0';
}

int
SocketDNS_ede_parse (const unsigned char *data,
                     size_t len,
                     SocketDNS_ExtendedError *ede)
{
  if (data == NULL || ede == NULL)
    return -1;


  if (len < DNS_EDE_MIN_SIZE)
    return -1;

  SocketDNS_ede_init (ede);


  ede->info_code = ((uint16_t)data[0] << 8) | data[1];
  ede->present = true;


  if (len > DNS_EDE_MIN_SIZE)
    {
      size_t text_len = len - DNS_EDE_MIN_SIZE;
      const unsigned char *text_data = data + DNS_EDE_MIN_SIZE;


      if (SocketUTF8_validate (text_data, text_len) != UTF8_VALID)
        {
          ede->extra_text_len = 0;
          ede->extra_text[0] = '\0';
        }
      else
        {
          if (text_len > DNS_EDE_MAX_EXTRA_TEXT)
            text_len = DNS_EDE_MAX_EXTRA_TEXT;

          memcpy (ede->extra_text, text_data, text_len);
          ede->extra_text[text_len] = '\0';
          ede->extra_text_len = text_len;
        }
    }

  return 0;
}

int
SocketDNS_ede_encode (const SocketDNS_ExtendedError *ede,
                      unsigned char *buf,
                      size_t buflen)
{
  if (ede == NULL || buf == NULL)
    return -1;


  if (ede->extra_text_len > DNS_EDE_MAX_EXTRA_TEXT)
    return -1;


  if (ede->extra_text_len > SIZE_MAX - DNS_EDE_MIN_SIZE)
    return -1;

  size_t required = DNS_EDE_MIN_SIZE + ede->extra_text_len;


  if (required > UINT16_MAX)
    return -1;

  if (buflen < required)
    return -1;


  buf[0] = (ede->info_code >> 8) & 0xFF;
  buf[1] = ede->info_code & 0xFF;


  if (ede->extra_text_len > 0)
    memcpy (buf + DNS_EDE_MIN_SIZE, ede->extra_text, ede->extra_text_len);

  return (int)required;
}

const char *
SocketDNS_ede_code_name (uint16_t code)
{
  if (code <= DNS_EDE_MAX_DEFINED)
    return ede_code_names[code];
  return "Unknown Error";
}

const char *
SocketDNS_ede_code_description (uint16_t code)
{
  if (code <= DNS_EDE_MAX_DEFINED)
    return ede_code_descriptions[code];
  return "Unknown extended DNS error code";
}

SocketDNS_EDECategory
SocketDNS_ede_category (uint16_t code)
{
  if (code <= DNS_EDE_MAX_DEFINED)
    return ede_code_to_category[code];
  return DNS_EDE_CATEGORY_GENERAL;
}

const char *
SocketDNS_ede_category_name (SocketDNS_EDECategory category)
{
  if (category <= DNS_EDE_CATEGORY_NETWORK)
    return ede_category_names[category];
  return "Unknown";
}

bool
SocketDNS_ede_is_dnssec_error (uint16_t code)
{
  switch (code)
    {
    case DNS_EDE_UNSUPPORTED_DNSKEY_ALGORITHM:
    case DNS_EDE_UNSUPPORTED_DS_DIGEST_TYPE:
    case DNS_EDE_DNSSEC_INDETERMINATE:
    case DNS_EDE_DNSSEC_BOGUS:
    case DNS_EDE_SIGNATURE_EXPIRED:
    case DNS_EDE_SIGNATURE_NOT_YET_VALID:
    case DNS_EDE_DNSKEY_MISSING:
    case DNS_EDE_RRSIGS_MISSING:
    case DNS_EDE_NO_ZONE_KEY_BIT_SET:
    case DNS_EDE_NSEC_MISSING:
      return true;
    default:
      return false;
    }
}

bool
SocketDNS_ede_is_stale (uint16_t code)
{
  return code == DNS_EDE_STALE_ANSWER || code == DNS_EDE_STALE_NXDOMAIN_ANSWER;
}

bool
SocketDNS_ede_is_filtered (uint16_t code)
{
  switch (code)
    {
    case DNS_EDE_FORGED_ANSWER:
    case DNS_EDE_BLOCKED:
    case DNS_EDE_CENSORED:
    case DNS_EDE_FILTERED:
    case DNS_EDE_PROHIBITED:
      return true;
    default:
      return false;
    }
}

bool
SocketDNS_ede_is_retriable (uint16_t code)
{
  switch (code)
    {
    case DNS_EDE_NOT_READY:
    case DNS_EDE_NO_REACHABLE_AUTHORITY:
    case DNS_EDE_NETWORK_ERROR:
    case DNS_EDE_CACHED_ERROR:
      return true;


    case DNS_EDE_STALE_ANSWER:
    case DNS_EDE_STALE_NXDOMAIN_ANSWER:
      return true;


    case DNS_EDE_SIGNATURE_NOT_YET_VALID:
      return true;


    default:
      return false;
    }
}

int
SocketDNS_ede_format (const SocketDNS_ExtendedError *ede,
                      char *buf,
                      size_t buflen)
{
  if (ede == NULL || buf == NULL || buflen == 0)
    return -1;

  if (!ede->present)
    {
      int ret = snprintf (buf, buflen, "(no extended error)");
      return SOCKET_SNPRINTF_CHECK (ret, buflen);
    }

  const char *name = SocketDNS_ede_code_name (ede->info_code);
  int ret;

  if (ede->extra_text_len > 0)
    ret = snprintf (
        buf, buflen, "%s (%u): %s", name, ede->info_code, ede->extra_text);
  else
    ret = snprintf (buf, buflen, "%s (%u)", name, ede->info_code);

  return SOCKET_SNPRINTF_CHECK (ret, buflen);
}

int
SocketDNS_ede_parse_all (const unsigned char *rdata,
                         size_t rdlen,
                         SocketDNS_ExtendedError *ede_array,
                         size_t max_count)
{
  if (rdata == NULL || ede_array == NULL || max_count == 0)
    return -1;

  SocketDNS_EDNSOptionIter iter;
  SocketDNS_EDNSOption opt;
  int count = 0;

  SocketDNS_edns_option_iter_init (&iter, rdata, rdlen);

  while (SocketDNS_edns_option_iter_next (&iter, &opt))
    {
      if (opt.code == DNS_EDE_OPTION_CODE)
        {
          if ((size_t)count >= max_count)
            break;

          if (SocketDNS_ede_parse (opt.data, opt.length, &ede_array[count])
              == 0)
            count++;
        }
    }

  return count;
}

int
SocketDNS_ede_to_edns_option (const SocketDNS_ExtendedError *ede,
                              void *opt,
                              unsigned char *opt_data,
                              size_t data_len)
{
  if (ede == NULL || opt == NULL || opt_data == NULL)
    return -1;


  int encoded_len = SocketDNS_ede_encode (ede, opt_data, data_len);
  if (encoded_len < 0)
    return -1;


  SocketDNS_EDNSOption *edns_opt = (SocketDNS_EDNSOption *)opt;
  edns_opt->code = DNS_EDE_OPTION_CODE;
  edns_opt->length = (uint16_t)encoded_len;
  edns_opt->data = opt_data;

  return 0;
}
