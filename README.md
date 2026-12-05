# hunchen3 — HTTP/2/3 and WebSockets for Hunchentoot

Hunchentoot-only. No app code, no web framework opinions.

Full guides live in [`docs/`](docs/README.md): [architecture](docs/architecture.md), [production deployment & upgrades](docs/deployment.md), [WebSocket transport](docs/ws-transport.md), [hot TLS rotation](docs/cert-rotation.md), [performance](docs/performance.md), [testing](docs/testing.md).

## What works (phase 1)

- **HTTP/2 cleartext (`h2c-acceptor`)** — dedicated port, prior
  knowledge (`curl --http2-prior-knowledge`). Full frame codec
  (RFC 9113 §6), HPACK static table + literals (RFC 7541 subset),
  SETTINGS/PING/WINDOW-UPDATE/CONTINUATION/DATA handling, per-stream
  threads multiplexed onto Hunchentoot's normal handler pipeline.
- **HTTP/2 over TLS (`h2-ssl-acceptor`)** — advertises `h2,http/1.1`
  via ALPN; `h2` connections get the H2 state machine, everything else
  falls through to Hunchentoot's HTTP/1.1 loop on the same port.
  Server-side ALPN is installed by this library, not cl+ssl
  (`src/alpn.lisp` calls `SSL_CTX_set_alpn_select_cb` on cl+ssl's
  global context, because cl+ssl wraps only the client half of ALPN).
  The offer is chosen per connection through a dynamic binding, so an
  acceptor with `:h2-enabled nil` advertises only `http/1.1`. Verified
  with `openssl s_client -alpn h2`, curl (`proto=2`) and Chrome (CDP
  reports protocol `h2`).
- **Streaming responses (`src/h2-stream.lisp`)** — Hunchentoot writes
  its normal HTTP/1.1 reply into a binary sink; the sink emits HEADERS
  as soon as it has the blank line, then forwards body bytes as DATA
  frames (de-chunking when Hunchentoot framed them), and END_STREAM at
  the end. A three-tick SSE turn arrives at 21 / 1016 / 2016 / 3015 ms,
  against 37 / 1035 / 2036 / 3036 ms over HTTP/1.1.
- **h2c Upgrade (`h2c-upgrade-acceptor`)** — H1 and H2 on one port:
  plain H1 stays byte-identical, `Upgrade: h2c` switches the socket to
  the H2 state machine (POST-with-body falls back to H1).
- **HPACK full** — Huffman encode + decode (generated table, RFC 7541
  Appendix B), dynamic table with encoder + decoder, encoder stream
  processing. Verified against 10 RFC 7541 Appendix C vectors.
- **Flow control** — connection + per-stream windows, WINDOW_UPDATE,
  SETTINGS negotiation, 100 KB fragmented DATA verified. Note what one
  connection costs on a high-RTT link: driven by curl against a
  64 KB-window peer, the same 16-resource, 933 KB page took **305 ms
  over six HTTP/1.1 connections and 520 ms over one H2 connection**
  (0 ms RTT: 149 ms vs 35 ms). A single connection is window-bound
  where six connections each get their own send buffer; a large
  `SETTINGS_INITIAL_WINDOW_SIZE` is the missing piece, not multiplexing.
- **H3 still captures** — an H3 request runs through Hunchentoot's
  pipeline and the whole HTTP/1.1 reply is collected in memory
  (`capture-h1-response`) before it is re-framed, so an H3 SSE turn
  still arrives in one lump. H2 no longer does (see the streaming entry
  above). The capture path also parses chunked framing, which is why the
  old H2 path failed with `HTTP/2 frame error: bad chunk header`.
- **HEADERS/DATA framing bits are stripped** — Chrome sets the PRIORITY
  flag on request HEADERS, which puts five octets (exclusive bit,
  stream dependency, weight) in front of the HPACK block; PADDED adds a
  length octet and trailing padding. Feeding those to HPACK read
  `0x80 0x00 0x00 0x00 0xFF` as "indexed field 0" and killed the
  connection with `The value -62 is not of type UNSIGNED-BYTE`. curl
  sends no PRIORITY, so curl-only testing reported success.
- **HTTP/3 framing + QPACK (RFC 9114 / RFC 9204)** — static-table
  encode, full decode incl. dynamic references, H3 frame codec, and
  the same Hunchentoot dispatch path as H2, all running in-image over
  an abstract `transport` protocol. `pipe-transport` gives a
  deterministic in-process backend: `(serve-h3 acceptor transport)`
  serves, `h3-client-get` fetches — verified 200 + body + 404.
- **Edge behaviour without nginx (`src/edge.lisp`)** — per-site
  virtual-host config (`edge-site`: hostname, apex, branded
  `Server` header, per-site body ceiling, security headers),
  www/http → apex-https redirects in one hop
  (`apex-redirect-target`), Content-Length pre-check
  (`body-length-allowed-p`), traversal-safe ACME-challenge serving
  from a webroot dir (`read-acme-challenge`), and
  `validate-edge-config` (the `nginx -t` analogue: broken site
  lists are rejected, not served). Covers nginx-h.txt gaps 1.4,
  1.7, 1.8, 1.10 and §2.3/§2.6. Honestly out of scope in-process:
  SNI multi-cert on one port (1.3 — one acceptor per hostname),
  slow-client absorption (1.5), TLS policy upkeep (1.11).
- **QUIC packet protection (RFC 9001)** — ironclad HKDF/AES-GCM /
  header-protection, verified against the RFC Appendix A vectors
  (`run-quic-vector-tests`), with an FFI seam for real UDP later.
- **H3 over real UDP (`udp-transport`, `src/udp-transport.lisp`)** —
  nothing was ever wrong with usocket: `:protocol :datagram` gives a
  real UDP bearer and the whole H3/QPACK/dispatch stack runs on it
  unmodified (verified: 200 + body + 404 + 100 KB fragmented body over
  127.0.0.1, server sees the real peer port). Honest split: the bearer
  is real UDP; QUIC *session* semantics (TLS 1.3 handshake, packet
  numbers, retransmission, congestion control) are NOT implemented —
  datagrams are assumed whole and in order, as on loopback.
  (For QUIC session semantics over UDP — handshake, streams, PTO —
  use the wire-QUIC endpoint below instead of this bearer.)
- **Wire QUIC** — `quic-conn.lisp` / `quic-hshake.lisp` run a real
  RFC 9000/9001 handshake (TLS 1.3, AES-128-GCM + x25519 only,
  server RSA-PSS auth with pinned cert, ALPN `h3`) plus streams,
  ACKs and PTO recovery over UDP, and `quic-h3.lisp` adapts it to
  the H3 transport protocol. `serve-h3-quic` + `h3-quic-get` do a
  full H3 round trip on the wire (verified: handshake, 200 + body,
  404 over 127.0.0.1 through the Hunchentoot pipeline).
  `http3-acceptor-mixin` with a `:quic-backend` binds this endpoint;
  without one it still fails fast with `quic-transport-required`.
  `advertise-alt-svc` / `h3-alt-svc-value` emit `Alt-Svc: h3=":port"`
  so browsers can discover the H3 endpoint.
- **H3 over WebSocket (`ws-transport`, `src/ws-transport.lisp`)** —
  a real TCP bearer with a real RFC 6455 HTTP Upgrade handshake:
  frame codec (all three length classes, masking, fragmentation +
  reassembly, ping/pong, close handshake), strict peer checks
  (masked client frames required, masked server frames refused,
  control-frame rules, minimal length encoding, no extensions,
  binary messages only), orderly teardown (close frame, bounded
  wait for the peer's echo so it never sees a truncated stream,
  then TCP close; the listener closes its tracked connections and
  serving threads end quietly), and the same H3/QPACK/dispatch stack
  multiplexed over one connection (verified: RFC 6455 §1.3 accept
  vector, 200 KB fragmented message, full H3 200 + body through a
  real Hunchentoot pipeline over 127.0.0.1). Honest split: the
  bearer is a plain WebSocket — no permessage-deflate, no
  server-initiated streams (like `udp-transport`, only the client
  opens streams).

## Use

```lisp
(ql:quickload :hunchen3)

;; cleartext H2 on :8080, H1 stays wherever it already is
(defclass my-h2 (hunchen3:h2c-acceptor hunchentoot:easy-acceptor) ())
(hunchentoot:start (make-instance 'my-h2 :port 8080))
;; curl --http2-prior-knowledge http://localhost:8080/

;; TLS: h2 + H1 on one port
(hunchentoot:start
  (make-instance 'hunchen3:h2-ssl-acceptor
                 :port 443
                 :ssl-certificate-file #p"fullchain.pem"
                 :ssl-privatekey-file #p"privkey.pem"))

;; H1 + h2c-Upgrade on one port
(defclass my-u (hunchen3:h2c-upgrade-acceptor hunchentoot:easy-acceptor) ())
(hunchentoot:start (make-instance 'my-u :port 8080))
;; curl --http2 http://localhost:8080/

;; in-image HTTP/3 over a deterministic pipe transport
(let ((tp (make-instance 'hunchen3:pipe-transport)))
  (bt:make-thread (lambda () (hunchen3:serve-h3 acceptor tp)))
  (hunchen3:h3-client-get tp "example.com" "/hello"))
;; => (200 headers body-bytes)

;; H3 over real UDP loopback
(let ((srv (hunchen3:make-udp-server :host "127.0.0.1" :port 4433))
      (cli (hunchen3:make-udp-client "127.0.0.1" 4433)))
  (bt:make-thread (lambda () (hunchen3:serve-h3 acceptor srv)))
  (hunchen3:h3-client-get cli "example.com" "/hello"))

;; advertise a (future) H3 endpoint from an H1/H2 handler
(hunchen3:advertise-alt-svc 443)

;; H3 on the wire: QUIC listener + H3 through the same pipeline.
;; :rsa-key-path/:cert-path are DER files (openssl rsa/x509 -outform DER).
(defclass my-h3 (hunchen3:http3-acceptor-mixin
                 hunchentoot:easy-acceptor) ())
(hunchentoot:start
 (make-instance 'my-h3 :port 8080
                :quic-backend (list :rsa-key-path #p"key.der"
                                    :cert-path #p"cert.der"
                                    :host "127.0.0.1" :port 4433)))
;; ...or drive the session directly:
(let ((lis (hunchen3:quic-listen :host "127.0.0.1" :port 4433
                                 :rsa-key rsa-key :cert-der cert-der)))
  (hunchen3:serve-h3-quic acceptor lis)          ; server side (threaded)
  (let ((conn (hunchen3:quic-connect "127.0.0.1" 4433
                                     :server-cert-der cert-der)))
    (hunchen3:h3-quic-get conn "example.com" "/hello")))
;; => (values "200" headers body-bytes)

;; H3 over WebSocket: TCP listener + H3 through the same pipeline.
;; One WS connection carries many H3 streams, like udp-transport.
(defclass my-ws (hunchen3:ws-acceptor-mixin
                  hunchentoot:easy-acceptor) ())
(hunchentoot:start (make-instance 'my-ws :port 8080 :ws-port 18823))
;; ...or drive the session directly:
(let ((lis (hunchen3:ws-listen :host "127.0.0.1" :port 18823)))
  (bt:make-thread (lambda () (hunchen3:serve-h3-ws acceptor lis)))
  (let ((tr (hunchen3:ws-connect "127.0.0.1" 18823)))
    (hunchen3:h3-ws-get tr "example.com" "/hello")))
;; => (values "200" headers body-bytes)
```

## Tests

`(ql:quickload :hunchen3-tests)`, then e.g. `(fiveam:run! :hunchen3-ws)`. Suites:
- `hunchen3-quic-routing`:
routes a synthetic short-header datagram through the real listener
path and asserts it reaches its connection (regression: the
short-header branch used to be nested inside the long-header branch,
so post-handshake packets were silently dropped while the handshake
itself succeeded).
- `hunchen3-ws` (130 checks): RFC 4648 base64 vectors, the RFC 6455
  §1.3 handshake accept vector, frame codec roundtrips across all
  length classes (masked + unmasked, including mod-4 residue
  lengths and the 16-bit path under masking), fragmentation
  reassembly with an interleaved ping, pong/close behaviour,
  close-echo idempotence, and every protocol-error path (masking
  direction, control-frame rules, non-minimal lengths, text frames,
  RSV bits, bad opcodes), then live loopback tests on 127.0.0.1 —
  transport open/send/recv in both directions, a 200 KB fragmented
  message, direction/role enforcement, a deterministic close
  handshake (initiator returns on the echo, both sides agree,
  repeat closes are no-ops), a full H3 GET (200 + body) through a
  real Hunchentoot acceptor over `serve-h3-ws`, a
  `ws-acceptor-mixin` start/serve/stop smoke test, and a chat-room
  stress test: 8 members x 24 tagged messages (every 5th 5 KB,
  exercising fragmentation under concurrency), broadcast live to
  all members, every member receives all 192 distinct tags exactly
  once (~3.5k msgs/sec on loopback).
- `hunchen3-cert-rotate` (64 checks): validated atomic rotation
  (good pair, mismatched key, garbage, missing files, bad staged
  files leave live untouched, split directories refused), plus
  stress without restart — 24 alternating rotations with a live
  validation after every step (garbage attempts rejected, live
  untouched), 120 concurrent validations during 20 rotations with
  zero failures (rename atomicity: no half-written pair ever
  observed), two racing rotators (last writer wins, final pair
  always validates), and a live TLS acceptor serving real
  handshakes through 6 rotations: new connections get the new
  certificate (fingerprint match, no restart) while a
  pre-rotation connection keeps working.

- `hunchen3-limits` (49 checks): the slow-traffic layer, in
  [`docs/limits.md`](docs/limits.md) — admission caps (total and
  per peer), a first-byte gate that keeps a silent connection from
  ever becoming a thread, and a wall-clock head deadline that a
  trickler cannot extend. Measured on loopback: 60 silent sockets
  create **no** worker threads, a real request during the flood is
  answered in under 700 ms, every silent socket is closed at the
  gate deadline, and over a cap the client gets an immediate 503
  instead of hanging behind `wait-for-free-connection`.

- `hunchen3-shutdown` (29 checks): the drain and the units that drive it —
  SIGTERM raises a flag and a drain thread does the work, in-flight requests
  finish inside `HUNCHEN3_DRAIN_TIMEOUT`, gated sockets are closed rather than
  waited for, a request that outlives the budget is reported instead of
  stretching the drain, and the shipped `systemd/` units are asserted to keep
  the listener alive across a service restart (no `PartOf=`), keep
  `TimeoutStopSec` above the drain budget, and set `DeferAcceptSec`.

- `hunchen3-upgrade` (29 checks): the deploy script itself — pre-flight on a
  free port against the new image (a dead or silent image is refused before
  anything is swapped), sha256 of the copied release, health gate on the live
  URL, rollback to the previous target when the gate fails, and release
  pruning. Driven as bash, with a stub `systemctl` and stub images.

- `hunchen3-edge-reload` (37 checks) and `hunchen3-edge-apply` (23 checks):
  the live edge config — parsing and validation (`#.` refused, typos refused,
  duplicate apex refused), then the same config on real requests: per-host
  `Server` and security headers, `www` → apex `301` in one hop, a per-site
  body ceiling answered as a `413` without reading the body, and a `SIGHUP`
  reload served by the same listener. See
  [`docs/edge-config.md`](docs/edge-config.md).

## Admission limits (facing the internet without nginx)

`src/limits.lisp` is the piece nginx was silently providing. A
connection is a poll slot until its first byte arrives; only then is
it a worker. Caps are checked before any thread exists, so over-cap
traffic is shed with a 503 rather than queued behind a full
taskmaster. Once a worker exists it has a wall-clock budget for the
request **head** only — a finished head disarms the deadline, so
SSE, websockets and HTTP/2 connections are never cut for being quiet.
Everything is environment-driven (`HUNCHEN3_LIMITS`,
`HUNCHEN3_MAX_CONNECTIONS`, `HUNCHEN3_MAX_PER_IP`,
`HUNCHEN3_LOOPBACK_EXEMPT`, `HUNCHEN3_FIRST_BYTE_TIMEOUT`,
`HUNCHEN3_HEAD_TIMEOUT`) and visible at `GET /hunchen3/status`.
It does not absorb bodies, writes, QUIC or TLS — the honest list of
what still needs a proxy is in [`docs/limits.md`](docs/limits.md).

## Virtual hosts, redirects and body ceilings

`src/edge-config.lisp` + `src/edge.lisp` make the rest of the nginx front
end a *config file* instead of machinery. `HUNCHEN3_EDGE_CONF` points at a
list of site plists; each site has a hostname, an apex (for the `www` →
apex `301`, one hop), a `Server` header, security headers, a
`max-body-bytes` ceiling, an `acme-root` (the http-01 challenge is served
from that webroot *before* any redirect, which is what makes `:https-only`
safe) and `https-only` (plain HTTP → one `301` to https). The file is validated whole and swapped whole: a
bad edit on `SIGHUP` keeps the previous generation serving and says why.
Requests are handled at `acceptor-dispatch-request`, so a redirect or a
`413` never reaches a handler, and the `413` is written without draining the
body Hunchentoot would otherwise read first. `GET /hunchen3/status` carries
`EDGE-GEN= EDGE-SITES= EDGE-RELOAD=ok|never|rejected`. Format, the three
measured traps, and what is still missing (SNI multi-certificate, static
files, upstreams) are in [`docs/edge-config.md`](docs/edge-config.md).

## Compression

`src/compress.lisp` gzips a response body when the client asked for it
(`Accept-Encoding: gzip`, `q` honoured — `q=0` means no), the type is
compressible, and the body is at least `*gzip-min-bytes*` (1 KiB). It never
touches `text/event-stream`, `image/*`, or an already-encoded body, and it
adds `Vary: Accept-Encoding` so a cache cannot hand a gzipped body to a
client that did not ask. Salza2 does the encoding; the compressed body
replaces the response in the same seam as the site headers, so a handler
never knows.

## Performance

`bench/bench-all.lisp` times every hot path (µs/op) and counts
consed bytes per op (`sb-ext:get-bytes-consed`):
`sbcl --non-interactive --load bench/bench-all.lisp`. Baselines live
in `bench/results-baseline.txt`, optimized numbers in
`bench/results-optimized.txt` (SBCL 2.6.8, same machine).
Methodology, the disassembly workflow, per-path results, and the
round-2 numbers live in [`docs/performance.md`](docs/performance.md).
Whole-stack request benchmarks (H/1 baseline vs H2 vs H3-over-WS
vs H3-over-UDP, same handler throughout) are in
`bench/bench-e2e.lisp`, recorded in `bench/results-e2e.txt` and
summarized in the same performance doc.

| hot path | before | after | garbage before → after |
|---|---|---|---|
| huffman-encode 300 B | 16.3 µs | 2–3 µs (**~6x**) | 502 → 87 B (**5.8x**) |
| huffman-decode 300 B | 13–15 µs | 4–5 µs (**~3x**) | 1670 → 458 B (**3.6x**) |
| hpack-encode-block (8 hdrs) | 79–93 µs | 31–41 µs (**~2.5x**) | 17.8 → 4.6 KB (**3.9x**) |
| hpack-encode (8 hdrs) | 59–71 µs | 30–36 µs (**~2x**) | 20.1 → 5.4 KB (**3.7x**) |
| qpack-encode-block (8 hdrs) | 66–77 µs | 21–36 µs (**~3x**) | 12.5 → 3.2 KB (**3.9x**) |
| parse-h1-head | 11.1 µs | 1.1–1.5 µs (**~9x**) | 2379 → 478 B (**5x**) |
| base64url-decode (settings) | 2.4 µs | 0.6–0.9 µs (**~3.5x**) | 511 → 48 B (**10.8x**) |
| dechunk 1 MB / 64 chunks | 87 ms | 41–46 ms (**~2x**) | 8.5 → 2.1 MB (**4x**) |
| find-edge-site | 0.5 µs | 0.21 µs (**2.4x**) | 272 → 0 B (**zero**) |
| apex-redirect-target | 1.3–1.5 µs | 0.7–0.9 µs (**~2x**) | 544 → 128 B (**4.3x**) |
| tls-transcript-hash 2 KB | 84–94 µs | 64–70 µs | 5100 → 912 B (**5.6x**) |
| quic-varint enc+dec | 0.16 µs | 0.06–0.12 µs (**~2x**) | 80 → 32 B (**2.5x**) |
| h3-encode+split 200 B | 2.1 µs | 0.6–1.3 µs (**~2.5x**) | 830 → 767 B |
| qf-encode+decode-ack | 0.8–1.2 µs | 0.4–0.6 µs (**~2x**) | 508 → 203 B (**2.5x**) |
| ws-frame-encode 1 KB | 10.8–14.3 µs | 2.8–3.8 µs (**~4x**) | 2159 → 1056 B (**2x**, one alloc + 2 bulk copies) |
| ws-frame-decode 1 KB masked | 31.5–35.8 µs | 28–37 µs | 1326 → 2286 B (3 reads + mask-copy; 1 fewer stream dispatch) |
| ws-frame-decode 1 KB unmasked | 31.5 µs | ~30 µs | 1261 B (tail buffer returned directly, zero copy) |
| ws-base64-encode 64 B | 0.75–0.8 µs | 0.7 µs | 446 B (simple-array fast path) |
| ws-accept-key | 5.0–6.8 µs | 6.5 µs | 1805 B (SHA-1 + base64, handshake-only) |
| huffman-decode 300 B (round 2) | 7.3 µs | 2.0–2.7 µs (**~3x**) | 458 → 261 B (**1.8x**, pre-sized buffer, no extend calls) |
| qpack-decode-block (8 hdrs, round 2) | 26.0 µs | 22 µs | 3471 → 3013 B (huffman win flows through) |

What changed (verified by disassembly — no more `GENERIC-*`
arithmetic or `APPEND`/`COERCE` chains on hot paths):

- **New `src/bytes.lisp`**: one adjustable-buffer builder
  (`ub8-emit-int`, `ub8-emit-varint`, `ub8-append`, `ub8-finish`)
  replacing every `APPEND`-list + `COERCE` chain (HPACK, QPACK,
  QUIC frames, H3 frames). Single allocation per message.
- **Hash indexes** for the HPACK (61-entry) and QPACK (99-entry)
  static tables (was: linear `string=` scan, 2–3x per header).
- **Huffman**: whole-code emission into an exactly pre-sized buffer
  (was: bit-at-a-time closure); decode fills a vector directly
  (was: cons list + `NREVERSE` + `COERCE`), with `start`/`end`
  support so callers skip a `SUBSEQ` copy.
- **Dynamic tables store entry structs with cached sizes** (was:
  re-encoding both strings to UTF-8 on every eviction step).
- **Chunked de-chunking** streams 16 KB pieces straight into the
  body buffer via bulk `REPLACE` (was: per-byte push + temp
  chunk copy); chunk lines parse as bytes, no latin-1 strings.
- **H1 head parsing** is a byte scanner (was: whole-head decode +
  two CL-PPCRE passes recompiled per call); h3 reuses it instead
  of its own duplicate.
- **Edge lookups** compare without allocating (`string-equal`
  with bounds, one bounded `string-downcase`); redirects build
  with `concatenate`, not `format`.
- **Transfer-Encoding detection** and upgrade-token checks scan
  inline (was: `cl-ppcre:split` per request).
- **TLS transcript hash** updates incrementally (was: full
  `concatenate` of the transcript per hash); HKDF builds its
  `info` struct in one allocation and coerces once.
- **QUIC varints** return octet vectors directly with typed
  internals; **base64url** uses a 128-entry table into a
  pre-sized buffer (was: `position` per char + list build).
- **Frame codec** batches the 9-byte header into one
  `write-sequence` (was: 9 generic `write-byte` dispatches).
- **Round 2 (disassembly-driven)**: `ws-encode-frame` emits
  directly into an exactly-sized simple vector (was: per-byte
  `vector-push-extend` + `ub8-append` + `ub8-finish`, 34 calls →
  ~10); `ws-read-frame` uses 3 reads with one merged key+payload
  tail (was: 4 reads) and returns the tail directly when unmasked;
  `huffman-decode` walks into a 2x pre-sized buffer — the 30-bit
  max code vs 5-bit min bounds the expansion, so no extend checks
  (was: adjustable buffer + per-byte extend call); `huffman-encode`
  and `qf-decode-ack` declare fixnums the callee return types don't
  propagate through `multiple-value-bind` (was: `GENERIC--` on the
  hot path); `ws-base64-encode`/`huffman-*` take simple arrays so
  `aref` open-codes (was: generic dispatch per byte).
  A word-at-a-time masking variant was tried and reverted: the
  mask loop is ~4% of frame time, unrolling showed no measurable
  gain (verified by interleaved A/B on a loaded box).

Two real bugs surfaced by benchmarking and fixed:
`read-sequence` returns an *index*, not a count (our de-chunker
and the old `read-exactly` double-counted past the first chunk),
and `REPLACE`/`read-sequence` validate indices against the
*fill pointer*, not the dimension (bulk-copy into a growing
buffer needs the dimension temporarily exposed).

Unchanged on purpose: ironclad-dominated crypto (`quic-seal` /
`quic-open` / x25519 — at the library floor) and flexi-stream
wrapping in the frame round-trip microbench (test-harness streams,
not the codec).

## Internals

Each H2 stream builds a real Hunchentoot `request` via
`acceptor-make-request`, runs the standard `process-request` pipeline
(so dispatch, sessions, easy-handlers all work unchanged) with the
reply captured to memory, then reframed as H2 `HEADERS` + `DATA`.
The same capture path (`serve-headers-via-h1`) feeds H3 responses.
Connection-level writes hold one lock; streams run on their own
bordeaux threads. Frame CODECs live in `frame.lisp`, HPACK in
`hpack.lisp`, the state machine in `h2-connection.lisp`, Hunchentoot
seams in `h2-acceptor.lisp` / `h2c-upgrade.lisp`. QPACK lives in
`qpack.lisp` (+ generated `qpack-table.lisp`), QUIC packet protection
in `quic.lisp` (ironclad, RFC 9001 vectors), H3 framing + the abstract
transport protocol + `pipe-transport` in `h3.lisp`, discovery +
`serve-h3` in `http3.lisp`.

## Roadmap

1. ~~frame codec + full HPACK decoder + H2 state machine + acceptors~~ (done —
   verified: 10 RFC 7541 Appendix C vectors, curl `--http2-prior-knowledge`
   GET, 2-stream multiplexing on one connection)
2. ~~h2c Upgrade on the H1 port~~ (done — H1 byte-identical, upgrade
   negotiates h2, POST-with-body stays H1)
3. ~~HPACK Huffman + dynamic table, flow control~~ (done — Huffman
   encode/decode, encoder + decoder dynamic tables, windows +
   SETTINGS, 100 KB fragmented body)
4. ~~QPACK + H3 framing over an abstract transport~~ (done — static
   encode, full decode incl. dynamic refs, pipe-transport e2e through
   the Hunchentoot pipeline: 200 + body + 404)
5. ~~QUIC packet protection~~ (done — ironclad HKDF/AES-GCM + header
   protection, RFC 9001 Appendix A vectors pass)
6. ~~UDP bearer for H3~~ (done — `udp-transport` over usocket
   datagrams, verified on loopback with fragmentation + reassembly)
7. ~~QUIC session layer (TLS handshake, packet numbers, loss recovery)
   on top of the UDP bearer → H3 on the wire~~ (done — constrained
   profile: AES-128-GCM + x25519, server-only RSA-PSS auth with
   pinned cert, no Retry/0-RTT/migration, PTO-only recovery;
   verified: handshake + streams + H3 200/404 on the wire)
8. ~~H3 over WebSocket~~ (done — `ws-transport` runs the same
   H3/QPACK/dispatch stack over a real RFC 6455 bearer:
   `serve-h3-ws` + `h3-ws-get`, plus a `ws-acceptor-mixin`
   one-liner; verified: RFC 6455 §1.3 accept vector, 200 KB
   fragmented message, full H3 200 + body on loopback)
9. H2 server push, priorities (receiver-side only today)
