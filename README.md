# h3sec

HTTP/3 security scanner that finds memory corruption and denial-of-service vulnerabilities in QPACK implementations. It has already been used to discover multiple 0-day vulnerabilities in production HTTP/3 stacks.

**Private repository.**

By [@tetsuoai](https://x.com/tetsuoai)

<details>
<summary>Table of Contents</summary>

- [The Problem](#the-problem)
- [Quick Start](#quick-start)
- [What a Scan Looks Like](#what-a-scan-looks-like)
- [Scenarios](#scenarios)
- [CLI Reference](#cli-reference)
- [Output](#output)
- [Architecture](#architecture)
- [Test Server](#test-server)
- [Operational Security](#operational-security)

</details>

## The Problem

Every HTTP/3 implementation must coordinate three QUIC stream types (encoder, decoder, and request) to implement QPACK header compression (RFC 9204). The synchronization contract between these streams is complex: encoder instructions must arrive before references, table evictions must not invalidate in-flight requests, stream cancellations must clean up blocked state, and 0-RTT reconnections must not carry stale table entries.

Getting any of this wrong leads to use-after-free, buffer overread, table corruption, and state confusion bugs. These are not hypothetical. They exist in production HTTP/3 stacks, and h3sec has already found them.

h3sec tests this attack surface by controlling every protocol layer from QUIC packets through QPACK instructions, constructing intentionally malformed state that higher-level HTTP/3 libraries cannot produce. It runs 90 scenarios covering QPACK synchronization, H3 framing violations, request smuggling, and RESET_STREAM race conditions.

Built on [tetsuo-pulse](https://github.com/7etsuo/tetsuo-pulse), which provides the full QUIC/HTTP/3/QPACK protocol stack.

## Quick Start

```bash
# Build tetsuo-pulse (required dependency)
cmake -S tetsuo-pulse -B tetsuo-pulse/build -DENABLE_TLS=ON
cmake --build tetsuo-pulse/build -j$(nproc)

# Build the scanner
cmake -S scanner -B scanner/build
cmake --build scanner/build -j$(nproc)

# Generate a self-signed cert and start the local test server
openssl req -x509 -newkey rsa:2048 -keyout server.key -out server.crt \
  -days 365 -nodes -subj '/CN=localhost'
python3 server.py &

# Run all 90 scenarios
./scanner/build/h3sec --target 127.0.0.1:4433 --insecure
```

Build with sanitizers for development:

```bash
cmake -S scanner -B scanner/build -DENABLE_SANITIZERS=ON
cmake --build scanner/build -j$(nproc)
```

The scanner links against quictls at runtime. Set `LD_LIBRARY_PATH` to your quictls `lib64` directory if needed.

## What a Scan Looks Like

```
[h3sec] target: 127.0.0.1:4433
[h3sec] connecting...
[h3sec] quic handshake: OK
[h3sec] http/3 settings: OK (qpack_max_table: 4096, blocked_streams: 100)
[h3sec] health check: OK

[S01 ] reference-before-definition               REJECTED   (12ms)
           Server sent CONNECTION_CLOSE (error=0x200, app): ...
[S02 ] capacity-reduction-race                    PASS       (45ms)
[S03 ] stream-cancellation-ref-leak               CONN_RESET (8ms) [REPRODUCIBLE_RESET]
[S04 ] blocked-stream-overflow                    REJECTED   (15ms) [error=0x200]
[S05 ] duplicate-evicted-entry                    PASS       (38ms)
...
[S88 ] reset-multi-blocked-selective              PASS       (52ms)
[S89 ] reset-blocked-reopen                       PASS       (41ms)
[S90 ] reset-blocked-race                         PASS       (39ms)

Summary: 1 CONN_RESET  24 REJECTED  65 PASS
```

`CONN_RESET` is the most interesting result. It means the connection dropped without a CLOSE frame, which looks like a crash. The scanner automatically re-runs these (default: 3 retries) and marks them `[REPRODUCIBLE_RESET]` if they reproduce consistently.

## Scenarios

90 scenarios across four attack categories:

| Category | Scenarios | What It Tests |
|----------|-----------|---------------|
| **QPACK Synchronization** | S01-S10 | Dynamic table timing: reference-before-insert, capacity races, eviction under reference, 0-RTT state mismatch |
| **H3 Framing Violations** | S11-S18 | Frames on wrong stream types, duplicate SETTINGS, control stream closure, reserved H2 frames |
| **Request Smuggling** | S19-S72 | Pseudo-header manipulation, H3-to-H1 proxy desync (CL/TE, CRLF injection), forbidden headers, CL parsing edge cases |
| **Framing Extensions & RESET_STREAM** | S73-S90 | Trailer attacks, QPACK edge cases (RIC mismatch), RESET_STREAM during blocked decoder state |

See [SCENARIOS.md](SCENARIOS.md) for the full reference with IDs, names, bug classes, and severity levels. Or run `h3sec --list` for a quick summary.

## CLI Reference

```
h3sec --target <host:port> [options]
```

| Flag | Description | Default |
|------|-------------|---------|
| `-t, --target <host:port>` | Target HTTP/3 server (required) | |
| `-s, --scenario <id\|all>` | Scenario to run | `all` |
| `-T, --timeout <ms>` | Per-scenario timeout | `5000` |
| `-r, --retries <n>` | Crash confirmation retries (0-10) | `3` |
| `-o, --output <dir>` | Output directory for JSON report | |
| `-c, --ca <file>` | Custom CA certificate file | system CAs |
| `-k, --insecure` | Skip TLS certificate verification | off |
| `-v, --verbose` | Verbose output, enables memory growth probing | off |
| `-l, --list` | List all scenarios and exit | |
| `-h, --help` | Show usage and exit | |

```bash
# Single scenario
h3sec --target 127.0.0.1:4433 --scenario S01 --insecure

# JSON report
h3sec --target example.com:443 --output results/ --verbose

# IPv6
h3sec --target [::1]:4433 --insecure
```

## Output

### Result Codes

| Result | Meaning |
|--------|---------|
| `PASS` | Server handled the malformed input gracefully |
| `REJECTED` | Server sent CONNECTION_CLOSE with an error code (proper rejection) |
| `H3_ERROR` | HTTP/3 error frame received |
| `QUIC_ERROR` | QUIC-level CONNECTION_CLOSE with error |
| `CONN_RESET` | Connection dropped without CLOSE frame (crash-like) |
| `CONN_DROP` | Connection dropped, but target recovered after crash probe |
| `TIMEOUT` | No response within the per-scenario timeout |
| `SKIP` | Scenario skipped (server doesn't support required feature) |
| `UNEXPECTED` | Internal error, scenario couldn't execute |

### JSON Report

With `--output <dir>`, writes `report.json`:

```json
{
  "target": "example.com",
  "scan_time": "2026-02-23T12:00:00Z",
  "findings": [
    {
      "scenario": "S01",
      "name": "reference-before-definition",
      "result": "REJECTED",
      "severity": "CRITICAL",
      "cve_class": "use-after-free",
      "elapsed_ms": 12.0,
      "reproducible": false,
      "server_error": 512,
      "detail": "Server sent CONNECTION_CLOSE (error=0x200, app): ..."
    }
  ]
}
```

## Architecture

```
scanner/
├── src/
│   ├── main.c               # CLI, argument parsing, scan loop
│   ├── target.c              # QUIC connection + HTTP/3 session management
│   ├── scenario_registry.c   # Scenario table, dispatch, shared helpers
│   ├── scenario_qpack.c      # S01-S10: QPACK synchronization attacks
│   ├── scenario_framing.c    # S11-S18, S73-S90: framing, trailers, RESET_STREAM
│   ├── scenario_smuggling.c  # S19-S72: request smuggling (table-driven + individual)
│   ├── detect.c              # Crash detection, memory growth probing
│   ├── report.c              # Console + JSON output
│   ├── qpack_builder.c       # Malformed QPACK instruction builders
│   └── h3_builder.c          # HTTP/3 frame builders + literal header encoder
├── include/
│   ├── h3sec.h               # Public API
│   └── h3sec_internal.h      # Shared encoders, macros, helper declarations
└── CMakeLists.txt
```

Each scan connects via QUIC, completes the HTTP/3 handshake (SETTINGS exchange, critical stream setup), runs a health check, then executes scenarios sequentially. Each scenario gets a fresh connection via `H3Sec_Target_reset()` to prevent state leaks between tests.

Smuggling scenarios (S19-S72) are table-driven: compile-time lookup tables map scenario IDs to header pairs, and generic runners dispatch by ID. QPACK scenarios (S01-S10) each have individual runners because their dynamic table manipulation logic is unique.

The QPACK and frame builders in `qpack_builder.c` and `h3_builder.c` intentionally bypass tetsuo-pulse's validation to construct wire-format instructions that a conforming stack would refuse to produce.

## Test Server

`server.py` is a minimal [aioquic](https://github.com/aioquic/aioquic)-based HTTP/3 server for local testing. It responds to every request with a configurable status and body, and logs all received headers and data.

```bash
pip install aioquic
python3 server.py
```

All settings are configurable via CLI arguments or environment variables:

| Argument | Env Variable | Default |
|----------|-------------|---------|
| `--bind` | `H3SEC_BIND` | `0.0.0.0` |
| `--port` | `H3SEC_PORT` | `4433` |
| `--cert` | `H3SEC_CERT` | `server.crt` |
| `--key` | `H3SEC_KEY` | `server.key` |
| `--status` | `H3SEC_STATUS` | `200` |
| `--response-body` | `H3SEC_RESPONSE_BODY` | `OK` |

## Operational Security

- Only test targets with explicit authorization (bug bounty scope, your own infrastructure)
- Document every test session: target, time, scenarios run, findings
- Report findings through official disclosure channels
- Wait for patches before testing the same bug class on other targets
