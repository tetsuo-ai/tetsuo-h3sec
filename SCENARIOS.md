# Scenario Reference

90 attack scenarios organized by category. Run `h3sec --list` for a quick summary.

## QPACK Synchronization (S01-S10)

Exploit the three-stream coordination contract in RFC 9204. These target the dynamic table — insert/evict/reference timing, stream cancellation cleanup, and 0-RTT state carry-over.

| ID | Name | Bug Class | Severity |
|----|------|-----------|----------|
| S01 | reference-before-definition | use-after-free | CRITICAL |
| S02 | capacity-reduction-race | use-after-free | CRITICAL |
| S03 | stream-cancellation-ref-leak | denial-of-service | HIGH |
| S04 | blocked-stream-overflow | denial-of-service | HIGH |
| S05 | duplicate-evicted-entry | table-corruption | CRITICAL |
| S06 | partial-encoder-instruction | buffer-overread | CRITICAL |
| S07 | insert-count-increment-overflow | integer-overflow | HIGH |
| S08 | interleaved-encoder-request | race-condition | HIGH |
| S09 | max-table-churn-under-reference | use-after-free | CRITICAL |
| S10 | 0rtt-qpack-state-mismatch | state-corruption | HIGH |

## H3 Framing Violations (S11-S18)

Send frames on wrong stream types and test critical stream handling per RFC 9114.

| ID | Name | Bug Class | Severity |
|----|------|-----------|----------|
| S11 | data-on-control-stream | protocol-violation | HIGH |
| S12 | headers-on-control-stream | protocol-violation | HIGH |
| S13 | settings-on-request-stream | protocol-violation | HIGH |
| S14 | duplicate-settings | protocol-violation | HIGH |
| S15 | reserved-h2-frame-type | protocol-violation | MEDIUM |
| S16 | close-control-stream | protocol-violation | HIGH |
| S17 | push-promise-from-client | protocol-violation | HIGH |
| S18 | goaway-on-request-stream | protocol-violation | MEDIUM |

## Request Smuggling (S19-S72)

Header manipulation attacks targeting H3-to-H1 proxy translation, pseudo-header validation, forbidden headers, content-length parsing, and transfer-encoding handling.

### Pseudo-Header Attacks (S19-S26)

| ID | Name | Bug Class | Severity |
|----|------|-----------|----------|
| S19 | duplicate-method-header | request-smuggling | CRITICAL |
| S20 | missing-pseudo-headers | request-smuggling | CRITICAL |
| S21 | pseudo-after-regular | request-smuggling | HIGH |
| S22 | forbidden-connection-header | request-smuggling | CRITICAL |
| S23 | forbidden-te-header | request-smuggling | CRITICAL |
| S24 | null-byte-in-header | request-smuggling | CRITICAL |
| S25 | crlf-in-header-value | request-smuggling | CRITICAL |
| S26 | uppercase-header-name | request-smuggling | HIGH |

### H3-to-H1 Proxy Smuggling (S27-S34)

| ID | Name | Bug Class | Severity |
|----|------|-----------|----------|
| S27 | cl-te-desync | request-smuggling | CRITICAL |
| S28 | crlf-in-path | request-smuggling | CRITICAL |
| S29 | method-line-injection | request-smuggling | CRITICAL |
| S30 | double-content-length | request-smuggling | CRITICAL |
| S31 | authority-host-mismatch | request-smuggling | HIGH |
| S32 | te-chunked-body | request-smuggling | CRITICAL |
| S33 | cl-body-underflow | request-smuggling | CRITICAL |
| S34 | absolute-form-path | request-smuggling | HIGH |

### Body Framing Attacks (S35-S40)

| ID | Name | Bug Class | Severity |
|----|------|-----------|----------|
| S35 | cl-zero-with-body | request-smuggling | CRITICAL |
| S36 | post-without-cl | request-smuggling | HIGH |
| S37 | colon-header-forgery | request-smuggling | HIGH |
| S38 | oversized-header-value | buffer-overflow | CRITICAL |
| S39 | space-in-header-name | request-smuggling | HIGH |
| S40 | multi-data-cl-mismatch | request-smuggling | CRITICAL |

### Forbidden Header Variations (S41-S45)

| ID | Name | Bug Class | Severity |
|----|------|-----------|----------|
| S41 | te-gzip | request-smuggling | HIGH |
| S42 | keep-alive-header | request-smuggling | HIGH |
| S43 | upgrade-header | request-smuggling | HIGH |
| S44 | proxy-connection-header | request-smuggling | HIGH |
| S45 | te-chunked-identity | request-smuggling | CRITICAL |

### Pseudo-Header Edge Cases (S46-S55)

| ID | Name | Bug Class | Severity |
|----|------|-----------|----------|
| S46 | unknown-pseudo-header | protocol-violation | HIGH |
| S47 | empty-path | protocol-violation | HIGH |
| S48 | missing-scheme | protocol-violation | CRITICAL |
| S49 | invalid-scheme | protocol-violation | HIGH |
| S50 | connect-with-path | protocol-violation | HIGH |
| S51 | connect-with-scheme | protocol-violation | HIGH |
| S52 | duplicate-path | protocol-violation | CRITICAL |
| S53 | duplicate-scheme | protocol-violation | CRITICAL |
| S54 | status-in-request | protocol-violation | HIGH |
| S55 | protocol-without-connect | protocol-violation | MEDIUM |

### Header Value Injection (S56-S63)

| ID | Name | Bug Class | Severity |
|----|------|-----------|----------|
| S56 | tab-in-header-name | request-smuggling | HIGH |
| S57 | del-in-header-value | request-smuggling | HIGH |
| S58 | control-char-in-value | request-smuggling | CRITICAL |
| S59 | oversized-header-name | denial-of-service | HIGH |
| S60 | many-small-headers | denial-of-service | MEDIUM |
| S61 | empty-header-name | request-smuggling | CRITICAL |
| S62 | duplicate-host | request-smuggling | HIGH |
| S63 | whitespace-only-value | request-smuggling | MEDIUM |

### Content-Length Manipulation (S64-S69)

| ID | Name | Bug Class | Severity |
|----|------|-----------|----------|
| S64 | cl-leading-zeros | request-smuggling | HIGH |
| S65 | cl-plus-sign | request-smuggling | HIGH |
| S66 | cl-negative | request-smuggling | CRITICAL |
| S67 | cl-hex | request-smuggling | HIGH |
| S68 | cl-overflow | request-smuggling | CRITICAL |
| S69 | multiple-cl-same | request-smuggling | MEDIUM |

### Transfer-Encoding Variations (S70-S72)

| ID | Name | Bug Class | Severity |
|----|------|-----------|----------|
| S70 | te-deflate | request-smuggling | HIGH |
| S71 | te-with-spaces | request-smuggling | HIGH |
| S72 | te-unknown | request-smuggling | HIGH |

## Framing Extensions & Trailers (S73-S90)

Extended framing tests, trailer attacks, QPACK edge cases, and RESET_STREAM during blocked state.

### Framing Extensions (S73-S80)

| ID | Name | Bug Class | Severity |
|----|------|-----------|----------|
| S73 | data-before-headers | protocol-violation | HIGH |
| S74 | zero-length-headers | protocol-violation | CRITICAL |
| S75 | reserved-frame-control | protocol-violation | MEDIUM |
| S76 | reserved-frame-request | protocol-violation | MEDIUM |
| S77 | cancel-push-on-request | protocol-violation | HIGH |
| S78 | max-push-id-on-request | protocol-violation | HIGH |
| S79 | goaway-max-id | protocol-violation | MEDIUM |
| S80 | multiple-goaway | protocol-violation | MEDIUM |

### Trailer Attacks (S81-S82)

| ID | Name | Bug Class | Severity |
|----|------|-----------|----------|
| S81 | pseudo-in-trailer | protocol-violation | HIGH |
| S82 | forbidden-header-in-trailer | request-smuggling | HIGH |

### QPACK Edge Cases (S83-S85)

| ID | Name | Bug Class | Severity |
|----|------|-----------|----------|
| S83 | ric-too-small | protocol-violation | HIGH |
| S84 | ric-too-large | protocol-violation | HIGH |
| S85 | insert-count-increment-zero | protocol-violation | HIGH |

### RESET_STREAM During Blocked State (S86-S90)

| ID | Name | Bug Class | Severity |
|----|------|-----------|----------|
| S86 | reset-blocked-stream | use-after-free | CRITICAL |
| S87 | reset-blocked-then-resolve | use-after-free | CRITICAL |
| S88 | reset-multi-blocked-selective | state-corruption | CRITICAL |
| S89 | reset-blocked-reopen | state-leak | HIGH |
| S90 | reset-blocked-race | race-condition | HIGH |
