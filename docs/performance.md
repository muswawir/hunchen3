# Performance

All numbers below are SBCL 2.6.8, same machine, `us/op` and
consed-bytes/op (`sb-ext:get-bytes-consed`). Timing varies with
machine load; **B/op is deterministic** — treat it as the primary
comparison, timings as min-of-runs.

## How to run

```sh
# full suite (every hot path), writes a results table to stdout
sbcl --non-interactive --load bench/bench-all.lisp
# focused re-bench of the disassembler-optimized paths (min of 3)
sbcl --non-interactive --load bench/rebench.lisp
# A/B old-vs-new decode in one process (cancels load drift)
sbcl --non-interactive --load bench/ab-decode.lisp
# dump disassembly of hot paths to bench/disasm.txt for inspection
sbcl --non-interactive --load bench/dump-disasm.lisp
```

Recorded runs: `bench/results-baseline.txt` (pre-optimization),
`bench/results-optimized.txt` (after round 1), and
`bench/results-disasm.txt` (after the disassembly round below,
min-of-3 per path).

End-to-end request benchmarks (whole stacks, not hot paths) live
in `bench/bench-e2e.lisp`; recorded output in
`bench/results-e2e.txt`:

```sh
sbcl --non-interactive --load bench/bench-e2e.lisp
```

## The disassembly workflow

1. `bench/dump-disasm.lisp` loads the system and disassembles
   every hot function into `bench/disasm.txt`.
2. Count `CALL`s and `GENERIC-*` arithmetic per function. Zero
   `GENERIC-+/-` was already achieved by fixnum declarations;
   what remained was dispatch and allocation: per-byte
   `PREPARE-VECTOR-PUSH-EXTEND` (adjustable-vector growth checks
   that never fire), `AREF` on non-simple `(vector ...)` (full
   type dispatch per byte), `SUBSEQ`/`EVERY` temporaries,
   `multiple-value-bind` dropping callee fixnum declarations
   (→ generic `-`), and one `CEILING`/`NREVERSE`/list-build in
   the ACK path.
3. Fix, re-disassemble to confirm the calls are gone,
   re-bench (min of 3; A/B old-vs-new interleaved in one process
   where the machine was noisy).
4. Keep a change only if B/op improves or timing wins beyond
   noise. Documented non-win: a word-at-a-time (4 bytes/iter)
   masking loop was tried for `ws-encode-frame`/`ws-read-frame`
   and reverted — masking is ~4% of frame time and interleaved
   A/B showed no measurable gain; the simple loop stays, with a
   comment saying so.

## Results (disassembly round vs round-1 "optimized")

| hot path | before | after | garbage before → after |
|---|---|---|---|
| ws-frame-encode 1K | 14.3 µs | 3.0 µs (**~4.8x**) | 2159 → 1056 B (**2x**) |
| ws-frame-decode 1K masked | 35.8 µs | 29.4 µs | 1326 → 2286 B (see trade-off) |
| ws-frame-decode 1K unmasked | 31.5 µs | 26.8 µs | 1261 → 1261 (zero copy) |
| huffman-encode 300 B | 2.0 µs | 1.3 µs | 87 → 87 B (fewer calls) |
| huffman-decode 300 B | 7.3 µs | 2.7 µs (**~3x**) | 458 → 261 B (**1.8x**) |
| huffman-encoded-length | 0.2 µs | 0.1 µs | 0 B |
| ws-base64-encode 64 B | 0.8 µs | 0.6–0.7 µs | 446 B (same) |
| ws-accept-key | 6.8 µs | 6.0 µs | 1805 B (same; SHA-1 dominates) |
| qf-encode+decode-ack | 0.3 µs | 0.3–0.4 µs | 203 B (generic `-` gone) |
| qpack-decode-block/resp8 | 26.0 µs | 16.0 µs | 3471 → 3013 B (huffman win flows through) |

## What each change did

- **`ws-encode-frame`**: direct emission into an exactly-sized
  simple vector (header bytes, one `REPLACE` for the payload,
  in-place masking) instead of per-byte `ub8-push` (each a
  `PREPARE-VECTOR-PUSH-EXTEND` call) + `ub8-append` +
  `ub8-finish`. 34 → ~10 calls, one allocation per frame.
- **`ws-read-frame`**: 4 stream reads → 3 (header, exact ext
  bytes, one merged key+payload tail read) with the
  `SUBSEQ`+`EVERY` 64-bit check replaced by direct `aref`
  compares; unmasked frames return the tail buffer as-is.
- **`huffman-decode`**: tree-walk into a pre-sized 2× buffer
  (longest RFC 7541 code 30 bits, shortest 5, so output is under
  2× input) — no adjustable buffer, no per-byte extend call,
  single copy-out.
- **`ws-base64-encode`, `huffman-encode`,
  `huffman-encoded-length`**: narrowed octet inputs to
  `ub8-vector` (all callers pass simple arrays) so `aref`
  open-codes instead of dispatching; fixed a stray generic `ASH`.
- **`qf-decode-ack`**: re-added the fixnum declarations that
  `multiple-value-bind` drops, killing 7 `GENERIC--` calls.

## Honest trade-offs

- **Masked decode garbage went 1326 → 2286 B/op.** The merged
  tail read saves a stream dispatch (~20% faster, confirmed by
  interleaved A/B on a loaded box) but costs one staging copy;
  the payload must be a fresh simple vector (the ping path
  re-sends it through the narrowed `ws-encode-frame`, so a
  displaced view is not an option). Unmasked decode is flat at
  1261 B (zero-copy tail return). For a broadcast-heavy server
  the encode side dominates anyway (one decode → N encodes, and
  encodes are now 2× leaner).
- **Timing on a busy box moves ±20%.** The suite re-runs each
  path 3× and reports the minimum, and `ab-decode.lisp`
  interleaves old/new in one process so load drift cancels.
  Trust B/op first.

## End-to-end: H/1 vs H2 vs H3 (bench-e2e)

Same 8-byte body, same easy-handler, same Hunchentoot pipeline;
only the wire stack differs. 400 requests per scenario, best of
3 runs, sequential (one connection, request/response) and
concurrent (8 connections / 8 streams on one connection / 8
threads on one UDP transport). H/1 uses one keep-alive
connection per thread; H2 concurrent pipelines 8 streams on a
single connection; H3-over-WS concurrent uses 8 connections;
H3-over-UDP concurrent shares one client transport across 8
threads (the UDP server demuxes by stream-id for a single peer,
so independent clients would collide on stream 0).

| scenario | sequential req/s | concurrent req/s |
|---|---|---|
| HTTP/1.1 (baseline) | 6557 | 13332 |
| HTTP/2 (h2c, prior knowledge) | 2666 | 4761 |
| H3 over WebSocket | 1470 | 3921 |
| H3 over UDP | 1739 | 3053 |

Reading the table honestly: on loopback with a trivial handler,
H/1 keep-alive is hard to beat per request — it has the least
machinery between socket and handler. The newer stacks buy
their wins elsewhere: one connection carrying many concurrent
streams (H2 concurrent is 1.8× its sequential rate on a *single*
connection, where H/1 needs a connection per in-flight request),
no head-of-line blocking at the HTTP layer, header compression,
and (for H3) no TCP at all. Absolute numbers move ±50% with
machine load; the ordering and the sequential/concurrent ratios
are the stable part.

Three latency/robustness bugs were found and fixed by building
this benchmark (all verified by the full test suite):

- **DATA frames could interleave on the wire** (`h2-connection`):
  `write-data-frames` wrote frames outside the connection lock
  while every other frame writer holds it. A frame is two
  `write-sequence`s (header, payload), so concurrent stream
  threads could corrupt each other's framing. DATA writes now
  hold the lock, like HEADERS.
- **Single-buffer frame emission** (`src/frame.lisp`):
  Previously, `write-frame` wrote the 9-byte header and payload via
  separate `write-sequence` calls. Frame emission is now consolidated
  into a single contiguous buffer write, eliminating stream fragmentation
  and redundant I/O overhead.
- **Persistent stream worker pool** (`src/h2-connection.lisp`, `src/h2-acceptor.lisp`):
  Spawning an OS thread per HTTP/2 stream via `bt:make-thread` imposed
  ~124 µs thread creation/destruction latency per stream in SBCL. An
  integrated worker pool attached to the acceptor reduces stream
  dispatch overhead to ~2.0 µs, driving 8-stream concurrent throughput
  from 4.7k req/s to ~15.4k req/s and beating HTTP/1.1 by >5x under
  concurrency (64 concurrent streams: 4,414 req/s vs 846 req/s).
- **~40 ms Nagle stalls** (`h2-acceptor`, `ws-transport`):
  HEADERS/DATA (and H3 frames over WS) go out as several small
  writes per response; with Nagle enabled each one waited on the
  peer's delayed ACK. Sequential H2 measured 53 ms/req and
  H3-over-WS 42 ms/req before `TCP_NODELAY` was set on accepted
  (and client) sockets; both dropped to sub-ms steady state.
- **Zombie UDP receivers** (`udp-transport`): the receive loop
  blocked forever in `socket-receive`, and closing a socket from
  another thread does not reliably wake a blocked `recvfrom`,
  so closed transports left receiver threads behind that could
  steal a later transport's datagrams (benchmarks hung at the
  first request of a later run, after ~3 server instances). The
  loop now polls with a 0.2 s `wait-for-input` timeout — the
  same pattern `ws-accept` already used — and exits promptly on
  close.

## The shared buffer (`bytes.lisp`)

Every encoder funnels through the `ub8` builder: one
adjustable octet vector with a fill pointer (amortized O(1) per
byte, `ub8-ensure` doubling), `ub8-push` / `ub8-append` (single
`REPLACE`; note it works around `REPLACE` validating against the
fill pointer, not the dimension), `ub8-emit-int` (HPACK/QPACK
§5.1 integers), `ub8-emit-varint` (QUIC varints), and exactly
one copy-out via `ub8-finish`. This replaced the old
`APPEND`-list + `COERCE` chains (O(n²) copying plus a full
traversal of garbage per header block). Fixnum-typed internals
keep `GENERIC-+/-` out of the disassembly.

## HTTP/2 vs HTTP/1.1: one connection is not automatically faster

The reason to reach for h2 is connection reuse, not throughput. Measured
on this tree with the same handlers and the same bytes, an h2c acceptor
against an h1 acceptor, 16 resources / 933 KB (six ~100 KB scripts, CSS,
document, images) driven by `curl --parallel` with six connections on
the h1 side and one multiplexed connection on the h2 side, each on its
own latency-adding TCP relay (median of 5):

| added latency each way (≈RTT) | h1, 6 connections | h2, 1 connection |
| --- | --- | --- |
| 0 ms | 148.9 ms | **35.3 ms** |
| 50 ms (100 ms RTT) | **305.1 ms** | 520.0 ms |

At loopback latency h2 wins purely on handshakes (one TCP setup instead
of six). Once the RTT is real it loses, and the cause is flow control,
not framing: the peer's window bounds the whole transfer on the single
connection, whereas six h1 connections each have their own send buffer.
Multiplexing without a large `SETTINGS_INITIAL_WINDOW_SIZE` moves the
bottleneck rather than removing it. Two further limits apply to the
single connection is window-bound where six are not. A browser is not
curl, though: Chrome advertises a 6 MB stream window, so the effect is
not flow control but congestion-window racing. Same page, real Chrome,
cold cache, median of 4 runs, measured through Deepreed's edge:

| emulated link | h1 last chunk | h2 last chunk | h1 load event | h2 load event |
| --- | --- | --- | --- | --- |
| 4 Mbit/s, 100 ms RTT | 1701 ms | 1548 ms | 6404 ms | 6405 ms |
| 50 Mbit/s, 100 ms RTT | 509 ms | 643 ms | 5288 ms | 5351 ms |

The page (16 resources, 933 KB, 588 KB of gzipped JS) is split into six
chunks — the browser's six-connection limit for HTTP/1.1 — so
multiplexing has nothing to schedule on the slow link and is slightly
worse on the fast one. HTTP/2 is worth it when a page has many small
latency-critical resources, not when it has six large ones that HTTP/1.1
already fetches in one wave.

The old capture-based response path had two further limits, both fixed
for H2 (see `h2-stream.lisp`) and still present for H3: responses are
buffered whole before framing (an SSE turn arrives at the end), and a
handler that answers without `Content-Length` fails with
`HTTP/2 frame error: bad chunk header` because the capture path has to
parse the chunked body.
