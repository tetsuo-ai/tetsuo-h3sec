# h3sec — QPACK Synchronization Security Scanner

Private tool for finding memory corruption and denial-of-service vulnerabilities
in HTTP/3 implementations through QPACK inter-stream synchronization attacks.

## Why This Exists

QPACK (RFC 9204) decouples header compression state across three independent
stream types: encoder stream, decoder stream, and request streams. This
decoupling is designed to avoid head-of-line blocking, but it creates a
synchronization contract that every HTTP/3 implementation must get right
independently.

No existing security scanner tests this synchronization layer. Every public
tool treats QPACK as a single encode/decode operation. None of them model
the inter-stream timing and ordering that real HTTP/3 connections depend on.

The bugs that live here are severe: use-after-free, deadlock, unbounded memory
growth, and cross-request information leakage.

## Target Surface

Every production HTTP/3 deployment:

- Cloudflare (quiche — Rust)
- Google (Chromium/Envoy — C++)
- Meta (mvfst/Proxygen — C++)
- Apple (Network.framework — likely Swift/C++)
- Akamai (proprietary)
- nginx (quic branch)
- LiteSpeed (LSQUIC — C)
- HAProxy (experimental H3)
- Caddy (quic-go — Go)
- curl (ngtcp2 + nghttp3)

All have responsible disclosure channels.

## Attack Scenarios

### 1. Reference Before Definition
Send a field section that references a dynamic table entry whose encoder
instruction hasn't arrived yet. The decoder must block. Test:
- Does it actually block or does it read uninitialized memory?
- What happens if the encoder instruction *never* arrives?
- What happens if the encoder stream closes before the instruction arrives?

### 2. Capacity Reduction Race
Encoder sends Insert (entry goes into table), then immediately sends
Set Dynamic Table Capacity to 0 (evicts everything). A concurrent request
stream references the entry by index.
- Does the decoder resolve the reference before or after eviction?
- Is the evicted entry freed while still referenced?
- Use-after-free if the implementation doesn't coordinate.

### 3. Stream Cancellation Ref Leak
Encoder references entries on stream S. Stream S is canceled (RST_STREAM)
before the decoder sends Section Acknowledgment. The encoder never learns
that stream S's references can be released.
- Do referenced entries stay pinned in the dynamic table forever?
- Memory grows monotonically until OOM.
- Amplification: open N streams, reference entries, cancel all N.

### 4. Blocked Stream Overflow
SETTINGS_QPACK_BLOCKED_STREAMS limits how many request streams can be
blocked waiting for encoder instructions. Exceed this limit.
- Does the peer enforce it or silently accept more?
- If enforced, what error? H3_CLOSED_CRITICAL_STREAM?
- If not enforced, memory grows with each blocked stream.

### 5. Duplicate of Evicted Entry
Send Duplicate instruction referencing an entry that existed when the
instruction was created but was evicted by the time it arrives.
- Table corruption if implementation doesn't validate existence.
- Potential index confusion — wrong header resolved for a request.

### 6. Partial Encoder Instruction
Close the encoder stream mid-instruction (e.g., after writing the
opcode byte but before the value).
- Buffer overread parsing the incomplete instruction?
- Does the decoder properly detect truncation vs. waiting for more data?

### 7. Insert Count Increment Overflow
Send Insert Count Increment with a value that would push Known Received
Count past the actual number of insertions.
- Integer overflow in KRC tracking?
- Encoder makes incorrect eviction decisions based on inflated KRC.
- Entries evicted while still needed by in-flight request streams.

### 8. Interleaved Encoder/Request Timing
Rapidly alternate between encoder instructions and request streams that
reference the newly inserted entries.
- Race conditions in table updates vs. lookups.
- Thread safety issues if encoder stream and request streams are
  processed on different threads (common in async implementations).

### 9. Max Table Utilization + Churn
Fill the dynamic table to maximum capacity, then for each new insertion
that triggers eviction, have an in-flight request referencing the
entry being evicted.
- Sustained pressure on the eviction/reference coordination.
- Probabilistic use-after-free under load.

### 10. 0-RTT QPACK State Mismatch
Resume a connection with 0-RTT. The encoder assumes the dynamic table
from the previous connection. If the server rejected 0-RTT or has a
different table state:
- Field sections reference entries that don't exist in the new table.
- Decoder processes garbage indices.

## Architecture

Built on top of tetsuo-pulse's protocol stack:

```
h3sec scanner
    |
    +-- QPACK encoder stream control (SocketQPACK_EncoderStream_T)
    +-- QPACK decoder stream control (SocketQPACK_DecoderStream_T)
    +-- QPACK synchronization state  (SocketQPACK_DecoderSync_T)
    +-- QPACK ack tracking           (SocketQPACK_AckState_T)
    +-- HTTP/3 framing               (SocketHTTP3-frame)
    +-- HTTP/3 stream mapping        (SocketHTTP3-stream)
    +-- HTTP/3 connection lifecycle  (SocketHTTP3-connection)
    +-- QUIC transport               (SocketQUIC*)
    +-- TLS 1.3                      (SocketTLS)
    +-- Async I/O                    (SocketPoll + io_uring)
```

The key advantage: every layer from QUIC packet construction through QPACK
instruction serialization is under our control. We can inject malformed
state at any point in the stack without being blocked by a library that
enforces correctness.

## Operational Security

- This tool is private. Do not publish, share, or reference publicly.
- Only test targets with explicit authorization.
- Report findings through official disclosure channels.
