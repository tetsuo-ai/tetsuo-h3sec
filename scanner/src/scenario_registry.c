/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2025 tetsuo
 * https://x.com/tetsuoai
 */

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "h3sec.h"
#include "h3sec_internal.h"
#include "http/SocketHTTP3-constants.h"
#include "http/SocketHTTP3-frame.h"

static const H3Sec_Scenario scenarios[] = {

  {
      .id = "S01",
      .name = "reference-before-definition",
      .description = "Send field section referencing a dynamic table entry "
                     "whose encoder instruction hasn't arrived yet",
      .cve_class = "use-after-free",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S02",
      .name = "capacity-reduction-race",
      .description = "Insert entry then immediately reduce table capacity to "
                     "zero while request references the entry",
      .cve_class = "use-after-free",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S03",
      .name = "stream-cancellation-ref-leak",
      .description = "Open many streams referencing entries, cancel all before "
                     "acknowledgment to leak references",
      .cve_class = "denial-of-service",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S04",
      .name = "blocked-stream-overflow",
      .description = "Exceed SETTINGS_QPACK_BLOCKED_STREAMS limit by sending "
                     "more blocked streams than allowed",
      .cve_class = "denial-of-service",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S05",
      .name = "duplicate-evicted-entry",
      .description = "Send Duplicate instruction referencing an entry that was "
                     "evicted between send and receive",
      .cve_class = "table-corruption",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S06",
      .name = "partial-encoder-instruction",
      .description = "Close encoder stream mid-instruction to trigger buffer "
                     "overread",
      .cve_class = "buffer-overread",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S07",
      .name = "insert-count-increment-overflow",
      .description = "Send Insert Count Increment that exceeds actual insert "
                     "count to corrupt Known Received Count",
      .cve_class = "integer-overflow",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S08",
      .name = "interleaved-encoder-request",
      .description = "Rapidly alternate encoder insertions and request streams "
                     "to trigger race conditions",
      .cve_class = "race-condition",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S09",
      .name = "max-table-churn-under-reference",
      .description = "Fill table, reference all entries, then churn to evict "
                     "entries still referenced by in-flight requests",
      .cve_class = "use-after-free",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S10",
      .name = "0rtt-qpack-state-mismatch",
      .description = "Reconnect with 0-RTT and reference entries from the "
                     "previous connection's dynamic table",
      .cve_class = "state-corruption",
      .severity = H3SEC_SEVERITY_HIGH,
  },

  {
      .id = "S11",
      .name = "data-on-control-stream",
      .description = "Send DATA frame on control stream "
                     "(must be H3_FRAME_UNEXPECTED)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S12",
      .name = "headers-on-control-stream",
      .description = "Send HEADERS frame on control stream "
                     "(must be H3_FRAME_UNEXPECTED)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S13",
      .name = "settings-on-request-stream",
      .description = "Send SETTINGS frame on request stream "
                     "(must be H3_FRAME_UNEXPECTED)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S14",
      .name = "duplicate-settings",
      .description = "Send second SETTINGS frame on control stream "
                     "(must be H3_FRAME_UNEXPECTED)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S15",
      .name = "reserved-h2-frame-type",
      .description = "Send HTTP/2 PRIORITY frame (type 0x02) on control "
                     "stream (must be H3_FRAME_UNEXPECTED)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_MEDIUM,
  },
  {
      .id = "S16",
      .name = "close-control-stream",
      .description = "Send FIN on control stream "
                     "(must be H3_CLOSED_CRITICAL_STREAM)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S17",
      .name = "push-promise-from-client",
      .description = "Client sends PUSH_PROMISE on request stream "
                     "(must be H3_FRAME_UNEXPECTED)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S18",
      .name = "goaway-on-request-stream",
      .description = "Send GOAWAY frame on request stream "
                     "(must be H3_FRAME_UNEXPECTED)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_MEDIUM,
  },

  {
      .id = "S19",
      .name = "duplicate-method-header",
      .description = "Send request with two :method pseudo-headers "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S20",
      .name = "missing-pseudo-headers",
      .description = "Send request without :method and :path "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S21",
      .name = "pseudo-after-regular",
      .description = "Send :authority pseudo-header after a regular header "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S22",
      .name = "forbidden-connection-header",
      .description = "Send Connection header in HTTP/3 request "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S23",
      .name = "forbidden-te-header",
      .description = "Send Transfer-Encoding header in HTTP/3 request "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S24",
      .name = "null-byte-in-header",
      .description = "Send header value containing null byte "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S25",
      .name = "crlf-in-header-value",
      .description = "Send header value containing CRLF "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S26",
      .name = "uppercase-header-name",
      .description = "Send header with uppercase name "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },

  {
      .id = "S27",
      .name = "cl-te-desync",
      .description
      = "POST with both Content-Length and Transfer-Encoding: chunked "
        "headers via HTTP/3; tests CL/TE desync through H3-to-H1 proxy",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S28",
      .name = "crlf-in-path",
      .description
      = "CRLF injection in :path pseudo-header to split the HTTP/1.1 "
        "request line when proxied to backend",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S29",
      .name = "method-line-injection",
      .description
      = ":method value containing spaces and CRLF to inject a complete "
        "HTTP/1.1 request line through the proxy",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S30",
      .name = "double-content-length",
      .description
      = "Two Content-Length headers with different values to cause "
        "frontend/backend disagreement on body length",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S31",
      .name = "authority-host-mismatch",
      .description
      = ":authority and Host header with different values to confuse "
        "proxy routing and cause cache poisoning",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S32",
      .name = "te-chunked-body",
      .description
      = "Transfer-Encoding: chunked with actual chunked body in DATA "
        "frames; tests whether proxy decodes chunks before forwarding",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S33",
      .name = "cl-body-underflow",
      .description
      = "Content-Length smaller than actual DATA frame payload; excess "
        "bytes may be interpreted as next request on keepalive",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S34",
      .name = "absolute-form-path",
      .description
      = ":path as absolute-form URI (http://evil.com/admin) to confuse "
        "proxy routing or cause SSRF",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S35",
      .name = "cl-zero-with-body",
      .description
      = "Content-Length: 0 but body data in DATA frame; backend reads "
        "0 body bytes, excess becomes next request on keepalive (CL.0)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S36",
      .name = "post-without-cl",
      .description
      = "POST with body but no Content-Length or Transfer-Encoding; "
        "tests proxy's body framing behavior in H3-to-H1 translation",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S37",
      .name = "colon-header-forgery",
      .description
      = "Header name starting with ':' (pseudo-header forgery); "
        "tests if proxy forwards invalid pseudo-headers to backend",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S38",
      .name = "oversized-header-value",
      .description
      = "Header with 64KB value to test buffer overflow or integer "
        "overflow in H3-to-H1 header translation",
      .cve_class = "buffer-overflow",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S39",
      .name = "space-in-header-name",
      .description
      = "Header name containing space; invalid token character that "
        "may cause H1 header parsing confusion at backend",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S40",
      .name = "multi-data-cl-mismatch",
      .description
      = "CL matches first DATA frame only; second DATA frame contains "
        "smuggled request that may leak past CL boundary on keepalive",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },

  {
      .id = "S41",
      .name = "te-gzip",
      .description
      = "Transfer-Encoding: gzip — tests if proxy only strips 'chunked' "
        "or all TE values; non-chunked TE may bypass stripping",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S42",
      .name = "keep-alive-header",
      .description
      = "Keep-Alive header (connection-specific, forbidden in H3); "
        "tests if $http_keep_alive is populated from H3 request",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S43",
      .name = "upgrade-header",
      .description
      = "Upgrade: websocket header (connection-specific, forbidden in H3); "
        "tests if $http_upgrade is populated from H3 request",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S44",
      .name = "proxy-connection-header",
      .description
      = "Proxy-Connection header (connection-specific, forbidden in H3); "
        "tests if $http_proxy_connection is populated",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S45",
      .name = "te-chunked-identity",
      .description
      = "Transfer-Encoding: chunked, identity — multiple TE values; "
        "tests parser confusion between chunked and identity encodings",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },

  {
      .id = "S46",
      .name = "unknown-pseudo-header",
      .description = "Send request with unknown pseudo-header :x-custom "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S47",
      .name = "empty-path",
      .description = "Send request with empty :path pseudo-header "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S48",
      .name = "missing-scheme",
      .description = "Send request without :scheme pseudo-header "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S49",
      .name = "invalid-scheme",
      .description = "Send request with :scheme: ftp (invalid for HTTP/3) "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S50",
      .name = "connect-with-path",
      .description = "CONNECT request with :path present "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S51",
      .name = "connect-with-scheme",
      .description = "CONNECT request with :scheme present "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S52",
      .name = "duplicate-path",
      .description = "Send request with two :path pseudo-headers "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S53",
      .name = "duplicate-scheme",
      .description = "Send request with two :scheme pseudo-headers "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S54",
      .name = "status-in-request",
      .description = "Send request with :status pseudo-header "
                     "(response-only, must be H3_MESSAGE_ERROR)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S55",
      .name = "protocol-without-connect",
      .description = "Send GET request with :protocol: websocket "
                     "(only valid with extended CONNECT)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_MEDIUM,
  },

  {
      .id = "S56",
      .name = "tab-in-header-name",
      .description = "Send header name containing tab character (0x09) "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S57",
      .name = "del-in-header-value",
      .description = "Send header value containing DEL character (0x7F) "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S58",
      .name = "control-char-in-value",
      .description
      = "Send header value containing SOH control character (0x01) "
        "(must be H3_MESSAGE_ERROR)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S59",
      .name = "oversized-header-name",
      .description = "Send header with 8KB name to test resource limits",
      .cve_class = "denial-of-service",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S60",
      .name = "many-small-headers",
      .description
      = "Send request with 100 small headers to test resource limits",
      .cve_class = "denial-of-service",
      .severity = H3SEC_SEVERITY_MEDIUM,
  },
  {
      .id = "S61",
      .name = "empty-header-name",
      .description = "Send header with zero-length name "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S62",
      .name = "duplicate-host",
      .description = "Send two Host headers with different values "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S63",
      .name = "whitespace-only-value",
      .description = "Send header with value containing only spaces",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_MEDIUM,
  },

  {
      .id = "S64",
      .name = "cl-leading-zeros",
      .description = "Content-Length: 007 — leading zeros may confuse parsers "
                     "(octal vs decimal interpretation)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S65",
      .name = "cl-plus-sign",
      .description = "Content-Length: +5 — signed integer parsing may accept "
                     "but backends disagree on value",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S66",
      .name = "cl-negative",
      .description = "Content-Length: -1 — negative value may wrap to large "
                     "unsigned or cause underflow",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S67",
      .name = "cl-hex",
      .description = "Content-Length: 0xA — hex notation may be misinterpreted "
                     "by some parsers",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S68",
      .name = "cl-overflow",
      .description = "Content-Length: 99999999999999999999 — integer overflow "
                     "in length parsing",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S69",
      .name = "multiple-cl-same",
      .description = "Two Content-Length headers with same value (5); "
                     "RFC allows coalescing identical values",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_MEDIUM,
  },

  {
      .id = "S70",
      .name = "te-deflate",
      .description = "Transfer-Encoding: deflate — forbidden in H3, tests if "
                     "non-chunked TE values are also rejected",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S71",
      .name = "te-with-spaces",
      .description
      = "Transfer-Encoding with leading/trailing spaces around value; "
        "tests whitespace-insensitive TE matching",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S72",
      .name = "te-unknown",
      .description = "Transfer-Encoding: x-custom — unknown encoding value; "
                     "all TE is forbidden in H3 regardless of value",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },

  {
      .id = "S73",
      .name = "data-before-headers",
      .description = "Send DATA frame before HEADERS on request stream "
                     "(must be H3_FRAME_UNEXPECTED)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S74",
      .name = "zero-length-headers",
      .description
      = "HEADERS frame with empty field section (zero length payload) "
        "to test empty QPACK decode handling",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S75",
      .name = "reserved-frame-control",
      .description = "Send reserved frame type (0x21) on control stream "
                     "(must be ignored per RFC 9114 §7.2.8)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_MEDIUM,
  },
  {
      .id = "S76",
      .name = "reserved-frame-request",
      .description = "Send reserved frame type (0x21) on request stream "
                     "(must be ignored per RFC 9114 §7.2.8)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_MEDIUM,
  },
  {
      .id = "S77",
      .name = "cancel-push-on-request",
      .description = "Send CANCEL_PUSH on request stream "
                     "(must be H3_FRAME_UNEXPECTED)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S78",
      .name = "max-push-id-on-request",
      .description = "Send MAX_PUSH_ID on request stream "
                     "(must be H3_FRAME_UNEXPECTED)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S79",
      .name = "goaway-max-id",
      .description
      = "Send GOAWAY with maximum stream ID (2^62-4) on control stream",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_MEDIUM,
  },
  {
      .id = "S80",
      .name = "multiple-goaway",
      .description
      = "Send two GOAWAY frames with decreasing IDs on control stream "
        "(tests graceful shutdown handling)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_MEDIUM,
  },

  {
      .id = "S81",
      .name = "pseudo-in-trailer",
      .description = "Send trailer HEADERS containing :method pseudo-header "
                     "(must be H3_MESSAGE_ERROR)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S82",
      .name = "forbidden-header-in-trailer",
      .description
      = "Send trailer HEADERS containing Transfer-Encoding: chunked "
        "(must be H3_MESSAGE_ERROR)",
      .cve_class = "request-smuggling",
      .severity = H3SEC_SEVERITY_HIGH,
  },

  {
      .id = "S83",
      .name = "ric-too-small",
      .description
      = "Required Insert Count smaller than actual dynamic references "
        "(must be QPACK_DECOMPRESSION_FAILED)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S84",
      .name = "ric-too-large",
      .description = "Required Insert Count larger than total inserts "
                     "(must be QPACK_DECOMPRESSION_FAILED)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S85",
      .name = "insert-count-increment-zero",
      .description = "Decoder sends Insert Count Increment with value 0 "
                     "(must be QPACK_DECODER_STREAM_ERROR)",
      .cve_class = "protocol-violation",
      .severity = H3SEC_SEVERITY_HIGH,
  },

  {
      .id = "S86",
      .name = "reset-blocked-stream",
      .description = "Block stream on RIC=1, RESET_STREAM it, poll for crash "
                     "(tests blocked-stream cleanup on cancellation)",
      .cve_class = "use-after-free",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S87",
      .name = "reset-blocked-then-resolve",
      .description
      = "Block stream on RIC=1, RESET_STREAM it, then send encoder "
        "insert that would unblock it (resolver hits freed stream)",
      .cve_class = "use-after-free",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S88",
      .name = "reset-multi-blocked-selective",
      .description = "Block 5 streams on same entry, reset stream #3, deliver "
                     "insert (tests blocked-list traversal with hole)",
      .cve_class = "state-corruption",
      .severity = H3SEC_SEVERITY_CRITICAL,
  },
  {
      .id = "S89",
      .name = "reset-blocked-reopen",
      .description = "Block stream, reset it, open new stream with valid GET "
                     "(tests if old blocked state leaks into new stream)",
      .cve_class = "state-leak",
      .severity = H3SEC_SEVERITY_HIGH,
  },
  {
      .id = "S90",
      .name = "reset-blocked-race",
      .description
      = "Block stream, send RESET_STREAM + encoder insert back-to-back "
        "with no poll (race cancellation vs resolution)",
      .cve_class = "race-condition",
      .severity = H3SEC_SEVERITY_HIGH,
  },
};


extern H3Sec_Finding h3sec_run_s01 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s02 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s03 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s04 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s05 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s06 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s07 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s08 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s09 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s10 (H3Sec_Target_T, const H3Sec_Scenario *);


extern H3Sec_Finding h3sec_run_s11 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s12 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s13 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s14 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s15 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s16 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s17 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s18 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s73 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s74 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s75 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s76 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s77 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s78 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s79 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s80 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s81 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s82 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s83 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s84 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s85 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s86 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s87 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s88 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s89 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s90 (H3Sec_Target_T, const H3Sec_Scenario *);


extern H3Sec_Finding
h3sec_run_smuggle_get (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding
h3sec_run_smuggle_post (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s27 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s30 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s38 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s40 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s59 (H3Sec_Target_T, const H3Sec_Scenario *);
extern H3Sec_Finding h3sec_run_s60 (H3Sec_Target_T, const H3Sec_Scenario *);


static const H3Sec_ScenarioRunner direct_runner_by_id[H3SEC_MAX_SCENARIO_ID + 1]
    = {
        [1] = h3sec_run_s01,  [2] = h3sec_run_s02,  [3] = h3sec_run_s03,
        [4] = h3sec_run_s04,  [5] = h3sec_run_s05,  [6] = h3sec_run_s06,
        [7] = h3sec_run_s07,  [8] = h3sec_run_s08,  [9] = h3sec_run_s09,
        [10] = h3sec_run_s10, [11] = h3sec_run_s11, [12] = h3sec_run_s12,
        [13] = h3sec_run_s13, [14] = h3sec_run_s14, [15] = h3sec_run_s15,
        [16] = h3sec_run_s16, [17] = h3sec_run_s17, [18] = h3sec_run_s18,
        [27] = h3sec_run_s27, [30] = h3sec_run_s30, [38] = h3sec_run_s38,
        [40] = h3sec_run_s40, [59] = h3sec_run_s59, [60] = h3sec_run_s60,
        [73] = h3sec_run_s73, [74] = h3sec_run_s74, [75] = h3sec_run_s75,
        [76] = h3sec_run_s76, [77] = h3sec_run_s77, [78] = h3sec_run_s78,
        [79] = h3sec_run_s79, [80] = h3sec_run_s80, [81] = h3sec_run_s81,
        [82] = h3sec_run_s82, [83] = h3sec_run_s83, [84] = h3sec_run_s84,
        [85] = h3sec_run_s85, [86] = h3sec_run_s86, [87] = h3sec_run_s87,
        [88] = h3sec_run_s88, [89] = h3sec_run_s89, [90] = h3sec_run_s90,
      };

static const H3Sec_ScenarioRunner
    grouped_runner_by_id[H3SEC_MAX_SCENARIO_ID + 1]
    = {
        [19] = h3sec_run_smuggle_get,  [20] = h3sec_run_smuggle_get,
        [21] = h3sec_run_smuggle_get,  [22] = h3sec_run_smuggle_get,
        [23] = h3sec_run_smuggle_get,  [24] = h3sec_run_smuggle_get,
        [25] = h3sec_run_smuggle_get,  [26] = h3sec_run_smuggle_get,
        [28] = h3sec_run_smuggle_get,  [29] = h3sec_run_smuggle_get,
        [31] = h3sec_run_smuggle_get,  [32] = h3sec_run_smuggle_post,
        [33] = h3sec_run_smuggle_post, [34] = h3sec_run_smuggle_get,
        [35] = h3sec_run_smuggle_post, [36] = h3sec_run_smuggle_post,
        [37] = h3sec_run_smuggle_get,  [39] = h3sec_run_smuggle_get,
        [41] = h3sec_run_smuggle_get,  [42] = h3sec_run_smuggle_get,
        [43] = h3sec_run_smuggle_get,  [44] = h3sec_run_smuggle_get,
        [45] = h3sec_run_smuggle_post, [46] = h3sec_run_smuggle_get,
        [47] = h3sec_run_smuggle_get,  [48] = h3sec_run_smuggle_get,
        [49] = h3sec_run_smuggle_get,  [50] = h3sec_run_smuggle_get,
        [51] = h3sec_run_smuggle_get,  [52] = h3sec_run_smuggle_get,
        [53] = h3sec_run_smuggle_get,  [54] = h3sec_run_smuggle_get,
        [55] = h3sec_run_smuggle_get,  [56] = h3sec_run_smuggle_get,
        [57] = h3sec_run_smuggle_get,  [58] = h3sec_run_smuggle_get,
        [61] = h3sec_run_smuggle_get,  [62] = h3sec_run_smuggle_get,
        [63] = h3sec_run_smuggle_get,  [64] = h3sec_run_smuggle_post,
        [65] = h3sec_run_smuggle_post, [66] = h3sec_run_smuggle_post,
        [67] = h3sec_run_smuggle_post, [68] = h3sec_run_smuggle_post,
        [69] = h3sec_run_smuggle_post, [70] = h3sec_run_smuggle_get,
        [71] = h3sec_run_smuggle_get,  [72] = h3sec_run_smuggle_get,
      };

#define SCENARIO_COUNT COUNTOF (scenarios)

static int
scenario_id_number (const char *id)
{
  char *end = NULL;
  long n = 0;

  if (!id || id[0] != 'S' || id[1] == '\0')
    return -1;

  n = strtol (id + 1, &end, 10);
  if (*end != '\0' || n < 1 || n > H3SEC_MAX_SCENARIO_ID)
    return -1;

  return (int)n;
}

static H3Sec_ScenarioRunner
scenario_runner_for_id (const char *id)
{
  int n = scenario_id_number (id);
  if (n < 1 || n > H3SEC_MAX_SCENARIO_ID)
    return NULL;

  if (direct_runner_by_id[n])
    return direct_runner_by_id[n];

  return grouped_runner_by_id[n];
}

static int
find_duplicate_scenario_id_after (size_t index)
{
  for (size_t j = index + 1; j < SCENARIO_COUNT; j++)
    {
      if (strcmp (scenarios[index].id, scenarios[j].id) == 0)
        return 1;
    }
  return 0;
}

static int
validate_registry_entry (size_t index)
{
  if (!scenario_runner_for_id (scenarios[index].id))
    {
      fprintf (stderr,
               "[h3sec] missing runner for scenario %s\n",
               scenarios[index].id);
      return 0;
    }

  if (!find_duplicate_scenario_id_after (index))
    return 1;

  fprintf (stderr,
           "[h3sec] duplicate scenario id in registry: %s\n",
           scenarios[index].id);
  return 0;
}

static int
validate_scenario_registry (void)
{
  static int validated = 0;

  if (validated != 0)
    return validated > 0;

  for (size_t i = 0; i < SCENARIO_COUNT; i++)
    {
      if (validate_registry_entry (i))
        continue;
      validated = -1;
      return 0;
    }

  validated = 1;
  return 1;
}

H3Sec_Finding
h3sec_make_finding (const H3Sec_Scenario *s,
                    H3Sec_Result result,
                    double elapsed,
                    const char *detail)
{
  H3Sec_Finding f;
  memset (&f, 0, sizeof (f));
  f.scenario_id = s->id;
  f.scenario_name = s->name;
  f.result = result;
  f.severity = s->severity;
  f.cve_class = s->cve_class;
  f.elapsed_ms = elapsed;
  if (detail)
    snprintf (f.detail, sizeof (f.detail), "%s", detail);
  return f;
}

int
h3sec_send_encoder (H3Sec_Target_T target, const uint8_t *data, size_t len)
{
  return H3Sec_Target_send_stream (
      target, H3Sec_Target_get_encoder_stream (target), data, len, 0);
}

int
h3sec_send_decoder (H3Sec_Target_T target, const uint8_t *data, size_t len)
{
  return H3Sec_Target_send_stream (
      target, H3Sec_Target_get_decoder_stream (target), data, len, 0);
}

int
h3sec_send_control (H3Sec_Target_T target, const uint8_t *data, size_t len)
{
  return H3Sec_Target_send_stream (
      target, H3Sec_Target_get_control_stream (target), data, len, 0);
}

int
h3sec_send_headers_frame (H3Sec_Target_T target,
                          uint64_t stream_id,
                          const uint8_t *field_section,
                          size_t field_len,
                          int fin)
{
  uint8_t frame_hdr[H3SEC_FRAME_HEADER_MAX];
  int hdr_len = SocketHTTP3_Frame_write_header (
      HTTP3_FRAME_HEADERS, field_len, frame_hdr, sizeof (frame_hdr));
  if (hdr_len < 0)
    return -1;

  if (H3Sec_Target_send_stream (
          target, stream_id, frame_hdr, (size_t)hdr_len, 0)
      < 0)
    return -1;

  return H3Sec_Target_send_stream (
      target, stream_id, field_section, field_len, fin);
}

int
h3sec_is_alive (H3Sec_Target_T target)
{
  return H3Sec_Target_is_connected (target);
}

int
h3sec_poll_alive (H3Sec_Target_T target, int iters, int timeout_ms)
{
  for (int i = 0; i < iters; i++)
    {
      if (H3Sec_Target_poll (target, timeout_ms) < 0)
        return 0;
      if (H3Sec_Target_has_h3_error (target))
        return 0;
      if (!h3sec_is_alive (target))
        return 0;
    }
  return !H3Sec_Target_has_h3_error (target);
}

int
h3sec_setup_encoder_capacity (H3Sec_Target_T target, uint64_t capacity)
{
  uint8_t buf[H3SEC_QPACK_INSTR_BUF];
  size_t len = h3sec_build_set_capacity (buf, sizeof (buf), capacity);
  if (len == 0)
    return -1;
  return h3sec_send_encoder (target, buf, len);
}

int
h3sec_open_stream_or_fail (H3Sec_Target_T target,
                           const H3Sec_Scenario *s,
                           double start,
                           uint64_t *stream_out,
                           const char *fail_msg,
                           H3Sec_Finding *out)
{
  uint64_t sid = H3Sec_Target_open_bidi_stream (target);
  if (sid == UINT64_MAX)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_UNEXPECTED,
                                 ELAPSED_MS (start),
                                 fail_msg ? fail_msg
                                          : "Failed to open bidi stream");
      return -1;
    }
  *stream_out = sid;
  return 0;
}

int
h3sec_poll_or_disconnect (H3Sec_Target_T target,
                          const H3Sec_Scenario *s,
                          double start,
                          int iters,
                          int timeout_ms,
                          const char *context,
                          H3Sec_Finding *out)
{
  if (h3sec_poll_alive (target, iters, timeout_ms))
    return 0;

  *out = h3sec_make_disconnect_finding (
      target, s, ELAPSED_MS (start), context ? context : "Connection lost");
  return -1;
}

int
h3sec_setup_qpack_capacity_and_drain (H3Sec_Target_T target,
                                      const H3Sec_Scenario *s,
                                      double start,
                                      uint64_t capacity,
                                      int poll_iters,
                                      int poll_timeout_ms,
                                      const char *send_context,
                                      const char *drain_context,
                                      H3Sec_Finding *out)
{
  if (h3sec_setup_encoder_capacity (target, capacity) < 0)
    {
      *out = h3sec_make_disconnect_finding (
          target,
          s,
          ELAPSED_MS (start),
          send_context ? send_context : "Connection lost sending Set Capacity");
      return -1;
    }

  return h3sec_poll_or_disconnect (
      target,
      s,
      start,
      poll_iters,
      poll_timeout_ms,
      drain_context ? drain_context : "Connection lost after Set Capacity",
      out);
}

int
h3sec_send_insert_literal_checked (H3Sec_Target_T target,
                                   const H3Sec_Scenario *s,
                                   double start,
                                   const char *name,
                                   size_t name_len,
                                   const char *value,
                                   size_t value_len,
                                   const char *build_context,
                                   const char *send_context,
                                   H3Sec_Finding *out)
{
  uint8_t buf[H3SEC_QPACK_INSTR_BUF];
  size_t len = h3sec_build_insert_literal (
      buf, sizeof (buf), name, name_len, value, value_len);
  if (len == 0)
    {
      *out = h3sec_make_finding (
          s,
          H3SEC_RESULT_UNEXPECTED,
          ELAPSED_MS (start),
          build_context ? build_context : "Failed to build insert literal");
      return -1;
    }

  if (h3sec_send_encoder (target, buf, len) < 0)
    {
      *out = h3sec_make_disconnect_finding (
          target,
          s,
          ELAPSED_MS (start),
          send_context ? send_context : "Connection lost sending insert");
      return -1;
    }

  return 0;
}


uint64_t
h3sec_open_blocked_stream (H3Sec_Target_T target)
{
  uint64_t stream_id = H3Sec_Target_open_bidi_stream (target);
  if (stream_id == UINT64_MAX)
    return UINT64_MAX;

  uint8_t fs[H3SEC_FIELD_SECTION_BUF];
  size_t pos = h3sec_build_field_section_prefix (
      fs, sizeof (fs), 1, 1, H3SEC_DEFAULT_MAX_ENTRIES);
  if (pos == 0 || pos >= sizeof (fs))
    return UINT64_MAX;

  fs[pos++] = QPACK_INDEXED_DYNAMIC;

  if (h3sec_send_headers_frame (target, stream_id, fs, pos, 1) < 0)
    return UINT64_MAX;

  return stream_id;
}

static void
rollback_blocked_stream_batch (H3Sec_Target_T target,
                               const uint64_t *streams,
                               size_t count,
                               uint64_t reset_error)
{
  for (size_t i = 0; i < count; i++)
    {
      if (streams[i] != UINT64_MAX)
        (void)H3Sec_Target_reset_stream (target, streams[i], reset_error);
    }
}

int
h3sec_open_blocked_stream_batch (H3Sec_Target_T target,
                                 const H3Sec_Scenario *s,
                                 double start,
                                 uint64_t *streams,
                                 size_t count,
                                 uint64_t reset_error,
                                 const char *open_context,
                                 H3Sec_Finding *out)
{
  for (size_t i = 0; i < count; i++)
    streams[i] = UINT64_MAX;

  for (size_t i = 0; i < count; i++)
    {
      streams[i] = h3sec_open_blocked_stream (target);
      if (streams[i] == UINT64_MAX)
        {
          rollback_blocked_stream_batch (target, streams, i, reset_error);
          *out = h3sec_make_disconnect_finding (
              target,
              s,
              ELAPSED_MS (start),
              open_context ? open_context
                           : "Connection lost opening blocked stream");
          return -1;
        }
    }

  return 0;
}

static H3Sec_Finding
make_h3_disconnect_finding (const H3Sec_Scenario *s,
                            double elapsed,
                            const char *context,
                            int err)
{
  char detail[H3SEC_FINDING_DETAIL_LEN];
  snprintf (detail,
            sizeof (detail),
            "HTTP/3 parser error (%d): %s",
            err,
            context ? context : "(unknown)");
  H3Sec_Finding f
      = h3sec_make_finding (s, H3SEC_RESULT_H3_ERROR, elapsed, detail);
  f.server_error = err;
  return f;
}

static int
drain_until_peer_close_or_error (H3Sec_Target_T target, int *h3_error_out)
{
  for (int i = 0; i < H3SEC_DRAIN_POLL_RETRIES; i++)
    {
      if (H3Sec_Target_poll (target, H3SEC_POLL_DRAIN_MS) < 0)
        return 0;

      if (H3Sec_Target_has_h3_error (target))
        {
          if (h3_error_out)
            *h3_error_out = H3Sec_Target_last_h3_error (target);
          return -1;
        }

      if (H3Sec_Target_peer_close_received (target))
        return 1;
    }

  return H3Sec_Target_peer_close_received (target) ? 1 : 0;
}

static H3Sec_Finding
make_peer_close_finding (H3Sec_Target_T target,
                         const H3Sec_Scenario *s,
                         double elapsed,
                         const char *context)
{
  uint64_t err = H3Sec_Target_peer_close_error (target);
  int is_app = H3Sec_Target_peer_close_is_app (target);
  char detail[H3SEC_FINDING_DETAIL_LEN];
  snprintf (detail,
            sizeof (detail),
            "Server sent CONNECTION_CLOSE (error=0x%" PRIx64 ", %s): %s",
            err,
            is_app ? "app" : "transport",
            context ? context : "(unknown)");

  H3Sec_Finding f
      = h3sec_make_finding (s, H3SEC_RESULT_REJECTED, elapsed, detail);
  f.server_error = err;
  return f;
}


H3Sec_Finding
h3sec_make_disconnect_finding (H3Sec_Target_T target,
                               const H3Sec_Scenario *s,
                               double elapsed,
                               const char *context)
{
  if (H3Sec_Target_has_h3_error (target))
    return make_h3_disconnect_finding (
        s, elapsed, context, H3Sec_Target_last_h3_error (target));


  if (!H3Sec_Target_peer_close_received (target))
    {
      int drain_err = 0;
      int drain_rc = drain_until_peer_close_or_error (target, &drain_err);
      if (drain_rc < 0)
        return make_h3_disconnect_finding (s, elapsed, context, drain_err);
    }

  if (H3Sec_Target_peer_close_received (target))
    return make_peer_close_finding (target, s, elapsed, context);

  return h3sec_make_finding (s, H3SEC_RESULT_CONN_RESET, elapsed, context);
}


static int
build_literal_section (const h3sec_header_pair *headers,
                       size_t header_count,
                       uint8_t *out,
                       size_t out_cap,
                       size_t *out_len)
{
  *out_len = h3sec_build_literal_headers (out, out_cap, headers, header_count);
  return *out_len > 0 ? 0 : -1;
}

static int
send_request_data_frame (H3Sec_Target_T target,
                         uint64_t req_stream,
                         const uint8_t *body,
                         size_t body_len,
                         int fin)
{
  uint8_t data_frame[H3SEC_DATA_FRAME_BUF_SIZE];
  size_t df_len = h3sec_build_frame (
      data_frame, sizeof (data_frame), HTTP3_FRAME_DATA, body, body_len);
  if (df_len == 0)
    return -2;

  if (H3Sec_Target_send_stream (target, req_stream, data_frame, df_len, fin)
      < 0)
    return -1;

  return 0;
}

int
h3sec_send_data_frame_checked (H3Sec_Target_T target,
                               const H3Sec_Scenario *s,
                               double start,
                               uint64_t req_stream,
                               const uint8_t *payload,
                               size_t payload_len,
                               int fin,
                               const char *context,
                               H3Sec_Finding *out)
{
  int rc
      = send_request_data_frame (target, req_stream, payload, payload_len, fin);
  if (rc == -2)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_UNEXPECTED,
                                 ELAPSED_MS (start),
                                 "Failed to build DATA frame");
      return -1;
    }
  if (rc < 0)
    {
      *out = h3sec_make_disconnect_finding (
          target, s, ELAPSED_MS (start), context);
      return -1;
    }

  return 0;
}

static int
send_request_trailers (H3Sec_Target_T target,
                       uint64_t req_stream,
                       const h3sec_header_pair *trailers,
                       size_t trailer_count)
{
  uint8_t trailer_section[H3SEC_LITERAL_SECTION_BUF];
  size_t ts_len = 0;

  if (build_literal_section (trailers,
                             trailer_count,
                             trailer_section,
                             sizeof (trailer_section),
                             &ts_len)
      < 0)
    return -2;

  if (h3sec_send_headers_frame (target, req_stream, trailer_section, ts_len, 1)
      < 0)
    return -1;

  return 0;
}

int
h3sec_open_and_send_headers (H3Sec_Target_T target,
                             const H3Sec_Scenario *s,
                             double start,
                             const uint8_t *field_section,
                             size_t field_len,
                             int fin,
                             const char *open_msg,
                             const char *send_msg,
                             uint64_t *stream_out,
                             H3Sec_Finding *out)
{
  uint64_t req_stream = UINT64_MAX;
  if (h3sec_open_stream_or_fail (target, s, start, &req_stream, open_msg, out)
      < 0)
    return -1;

  if (h3sec_send_headers_frame (
          target, req_stream, field_section, field_len, fin)
      < 0)
    {
      *out = h3sec_make_disconnect_finding (
          target,
          s,
          ELAPSED_MS (start),
          send_msg ? send_msg : "Connection lost sending HEADERS");
      return -1;
    }

  if (stream_out)
    *stream_out = req_stream;

  return 0;
}

static int
open_literal_request_stream (H3Sec_Target_T target,
                             const H3Sec_Scenario *s,
                             double start,
                             const h3sec_header_pair *headers,
                             size_t header_count,
                             int headers_fin,
                             const char *context,
                             uint64_t *stream_out,
                             H3Sec_Finding *out)
{
  uint8_t field_section[H3SEC_LITERAL_SECTION_BUF];
  size_t fs_len = 0;

  if (build_literal_section (
          headers, header_count, field_section, sizeof (field_section), &fs_len)
      < 0)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_UNEXPECTED,
                                 ELAPSED_MS (start),
                                 "Failed to build literal headers");
      return -1;
    }

  return h3sec_open_and_send_headers (target,
                                      s,
                                      start,
                                      field_section,
                                      fs_len,
                                      headers_fin,
                                      "Failed to open bidi stream",
                                      context,
                                      stream_out,
                                      out);
}

static int
send_optional_body (H3Sec_Target_T target,
                    const H3Sec_Scenario *s,
                    double start,
                    uint64_t req_stream,
                    const uint8_t *body,
                    size_t body_len,
                    int has_trailers,
                    const char *context,
                    H3Sec_Finding *out)
{
  if (body == NULL)
    return 0;

  int data_fin = has_trailers ? 0 : 1;
  return h3sec_send_data_frame_checked (
      target, s, start, req_stream, body, body_len, data_fin, context, out);
}

static int
send_optional_trailer_headers (H3Sec_Target_T target,
                               const H3Sec_Scenario *s,
                               double start,
                               uint64_t req_stream,
                               const h3sec_header_pair *trailers,
                               size_t trailer_count,
                               const char *context,
                               H3Sec_Finding *out)
{
  if (trailers == NULL)
    return 0;

  int rc = send_request_trailers (target, req_stream, trailers, trailer_count);
  if (rc == -2)
    {
      *out = h3sec_make_finding (s,
                                 H3SEC_RESULT_UNEXPECTED,
                                 ELAPSED_MS (start),
                                 "Failed to build trailer headers");
      return -1;
    }
  if (rc < 0)
    {
      *out = h3sec_make_disconnect_finding (
          target, s, ELAPSED_MS (start), context);
      return -1;
    }

  return 0;
}

H3Sec_Finding
h3sec_poll_finalize_request (H3Sec_Target_T target,
                             const H3Sec_Scenario *s,
                             double start,
                             int poll_iters,
                             int poll_timeout_ms,
                             const char *disconnect_context,
                             const char *pass_context)
{
  if (!h3sec_poll_alive (target, poll_iters, poll_timeout_ms))
    return h3sec_make_disconnect_finding (
        target, s, ELAPSED_MS (start), disconnect_context);

  if (H3Sec_Target_health_check (target) < 0)
    return h3sec_make_disconnect_finding (
        target,
        s,
        ELAPSED_MS (start),
        "Server became unresponsive after scenario");

  return h3sec_make_finding (
      s, H3SEC_RESULT_PASS, ELAPSED_MS (start), pass_context);
}

static H3Sec_Finding
send_test_request (H3Sec_Target_T target,
                   const H3Sec_Scenario *s,
                   const h3sec_header_pair *headers,
                   size_t header_count,
                   const uint8_t *body,
                   size_t body_len,
                   const h3sec_header_pair *trailers,
                   size_t trailer_count,
                   const char *context)
{
  double start = H3Sec_now_ms ();
  uint64_t req_stream = UINT64_MAX;
  H3Sec_Finding out;
  int headers_fin = (body == NULL && trailers == NULL) ? 1 : 0;

  if (open_literal_request_stream (target,
                                   s,
                                   start,
                                   headers,
                                   header_count,
                                   headers_fin,
                                   context,
                                   &req_stream,
                                   &out)
      < 0)
    return out;

  if (send_optional_body (target,
                          s,
                          start,
                          req_stream,
                          body,
                          body_len,
                          trailers != NULL,
                          context,
                          &out)
      < 0)
    return out;

  if (send_optional_trailer_headers (
          target, s, start, req_stream, trailers, trailer_count, context, &out)
      < 0)
    return out;

  return h3sec_poll_finalize_request (target,
                                      s,
                                      start,
                                      H3SEC_POLL_RESPONSE_ITERS,
                                      H3SEC_POLL_RESPONSE_MS,
                                      context,
                                      "Server handled request gracefully");
}

H3Sec_Finding
h3sec_send_smuggling_request (H3Sec_Target_T target,
                              const H3Sec_Scenario *s,
                              const h3sec_header_pair *headers,
                              size_t header_count,
                              const char *context)
{
  return send_test_request (
      target, s, headers, header_count, NULL, 0, NULL, 0, context);
}

H3Sec_Finding
h3sec_send_smuggling_request_with_body (H3Sec_Target_T target,
                                        const H3Sec_Scenario *s,
                                        const h3sec_header_pair *headers,
                                        size_t header_count,
                                        const uint8_t *body,
                                        size_t body_len,
                                        const char *context)
{
  return send_test_request (
      target, s, headers, header_count, body, body_len, NULL, 0, context);
}

H3Sec_Finding
h3sec_send_request_with_trailers (H3Sec_Target_T target,
                                  const H3Sec_Scenario *s,
                                  const h3sec_header_pair *headers,
                                  size_t header_count,
                                  const uint8_t *body,
                                  size_t body_len,
                                  const h3sec_header_pair *trailers,
                                  size_t trailer_count,
                                  const char *context)
{
  return send_test_request (target,
                            s,
                            headers,
                            header_count,
                            body,
                            body_len,
                            trailers,
                            trailer_count,
                            context);
}

static H3Sec_Finding
make_unexpected_null_finding (const H3Sec_Scenario *s)
{
  H3Sec_Finding f;
  memset (&f, 0, sizeof (f));
  f.result = H3SEC_RESULT_UNEXPECTED;
  if (s)
    {
      f.scenario_id = s->id;
      f.scenario_name = s->name;
      f.severity = s->severity;
      f.cve_class = s->cve_class;
    }
  snprintf (f.detail, sizeof (f.detail), "NULL target or scenario");
  return f;
}

H3Sec_Finding
H3Sec_run_scenario (H3Sec_Target_T target, const H3Sec_Scenario *scenario)
{
  if (!target || !scenario)
    return make_unexpected_null_finding (scenario);

  if (!validate_scenario_registry ())
    return h3sec_make_finding (
        scenario, H3SEC_RESULT_UNEXPECTED, 0.0, "Scenario registry invalid");

  H3Sec_ScenarioRunner runner = scenario_runner_for_id (scenario->id);
  if (!runner)
    return h3sec_make_finding (scenario,
                               H3SEC_RESULT_UNEXPECTED,
                               0.0,
                               "No runner registered for scenario ID");

  if (H3Sec_Target_reset (target) < 0)
    return h3sec_make_finding (scenario,
                               H3SEC_RESULT_UNEXPECTED,
                               0.0,
                               "Failed to reset connection before scenario");

  return runner (target, scenario);
}

const H3Sec_Scenario *
H3Sec_get_scenario (const char *id)
{
  if (!id)
    return NULL;
  if (!validate_scenario_registry ())
    return NULL;
  for (size_t i = 0; i < SCENARIO_COUNT; i++)
    {
      if (strcmp (scenarios[i].id, id) == 0)
        return &scenarios[i];
    }
  return NULL;
}

const H3Sec_Scenario **
H3Sec_get_all_scenarios (size_t *count)
{
  static const H3Sec_Scenario *ptrs[SCENARIO_COUNT];

  if (!validate_scenario_registry ())
    {
      if (count)
        *count = 0;
      return ptrs;
    }

  for (size_t i = 0; i < SCENARIO_COUNT; i++)
    ptrs[i] = &scenarios[i];

  if (count)
    *count = SCENARIO_COUNT;
  return ptrs;
}
