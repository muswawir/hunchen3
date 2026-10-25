# WebSocket transport (`ws-transport.lisp`)

H3 over TCP without QUIC: one RFC 6455 WebSocket connection carries
many H3 streams, mirroring `udp-transport`'s contract (client opens
even-numbered streams; the server only accepts). Binary frames only,
no extensions, no per-message compression — the bearer stays
deliberately boring so the H3 layer above is identical on every
transport.

## Lifecycle

```lisp
;; server side
(let ((lis (hunchen3:ws-listen :host "127.0.0.1" :port 18823)))
  (bt:make-thread (lambda () (hunchen3:serve-h3-ws acceptor lis)))
;; :port 0 picks an ephemeral port; read it back with ws-listener-port

;; client side
(let ((tr (hunchen3:ws-connect "127.0.0.1" 18823)))
  (hunchen3:h3-ws-get tr "example.com" "/hello"))
;; => (values "200" headers body-bytes)
```

Or through a Hunchentoot acceptor in one line:

```lisp
(defclass my-ws (hunchen3:ws-acceptor-mixin hunchentoot:easy-acceptor) ())
(hunchentoot:start (make-instance 'my-ws :port 8080 :ws-port 18823))
```

`ws-connect` takes `&key path` (default `"/"`). `serve-h3-ws`
takes `&key count` to bound accepted connections (used by tests).

## Handshake

- Server: parses the HTTP Upgrade head (`ws-read-http-head`,
  capped at 16 KiB), checks method/target/version/upgrade key,
  answers `101` with the RFC 6455 §1.3 accept key
  (`ws-accept-key`), or a precise `400/426/505` otherwise.
- Client: sends a canned GET with a fresh 16-byte nonce and
  requires a matching `101` (`ws-client-handshake`).
- Base64 is hand-rolled (RFC 4648, strict: length multiple of 4,
  padding only at the end, non-zero trailing bits rejected).
  SHA-1 comes from ironclad; TCP from usocket; octet buffers are
  plain `(unsigned-byte 8)` vectors. No other dependencies.

## Framing and masking

`ws-encode-frame` / `ws-read-frame` cover all three length classes
(7-bit, 126, 127) with minimal-length enforcement, control-frame
rules (≤125 bytes, never fragmented), no RSV bits, and strict
masking direction (client frames MUST be masked; a masked server
frame or an unmasked client frame is a protocol error).

- Encode builds directly into an exactly-sized simple vector:
  header bytes, one `REPLACE` for the payload, in-place masking
  with a 4-byte key. One allocation per frame.
- Decode reads the 2-byte header, the exact ext-length bytes, then
  key + payload in a single tail read, masking in place; for
  unmasked frames the tail buffer is returned as-is (zero copy).
- Fragments reassemble in `ws-read-message`; a giant message is
  never held twice (the 200 KB test covers fragmentation, plus a
  ping interleaved mid-message).

## Multiplexing and direction

Each accepted connection owns a receiver thread
(`ws-start-receiver` → `ws-receive-loop`) that demuxes binary
messages by QUIC varint stream id + END flag bit and queues them
per stream (`ws-deliver-chunk`; first message on an unknown stream
wakes a pending `transport-accept`). `transport-send` takes
`:direction :c2s` or `:s2c` and `:end`; the wrong direction
signals `ws-error`. Each H3 stream runs on its own thread; writes
serialize on the connection lock.

## The close handshake

Teardown is a real RFC 6455 close handshake with a bounded echo
wait, so a peer never sees a truncated stream and listeners shut
down deterministically:

1. `ws-transport-close` marks the transport closed (waking every
   blocked reader/acceptor), sends the close frame *while the
   connection is still open* — `ws-conn-send-frame` refuses writes
   on a closed conn, so marking first would silently drop our own
   close frame and leave the peer staring at a bare TCP EOF
   (this ordering bug caused cross-suite "truncated ws frame"
   noise before the handshake work).
2. It then waits for the peer's close echo
   (`ws-await-peer-close`, deadline `*ws-close-wait*`, default
   2 s) on the connection's `close-cv`, which the receive loop
   notifies when `wsc-peer-closed` is set — or when the peer
   vanishes and `ws-note-peer-closed` runs instead, so waiters
   wake early instead of sleeping through the timeout.
3. Finally it closes the TCP socket. Everything is idempotent;
   calling close on the receiver thread itself (which would
   deadlock the wait) or on a transport that never started a
   receiver skips the wait.

`ws-note-peer-closed` (peer closed *or* vanished) ends every
stream with an empty final read and fails pending accepts, so
`transport-recv`/`transport-accept` return promptly instead of
hanging. Serving threads (`ws-serve-conn`) exit quietly on an
already-closed transport and only log genuine errors.

The accepted-connection set is tracked per listener
(`wsl-transports`, dead entries pruned on accept), so
`ws-listener-close` closes every tracked transport with the same
orderly handshake — no orphan conns, no noisy leftovers for the
next test or the next deployment.

## API reference

Handshake / listener:

- `ws-listen &key (host "127.0.0.1") (port 0)` → listener.
  Port 0 picks an ephemeral port.
- `ws-listener-port`, `ws-listener-host` — read back what
  `ws-listen` bound.
- `ws-accept` — block for the next TCP connection, run the server
  handshake, return a `:server` transport. Signals `ws-error`
  when the listener is closed (serve loops end quietly) or the
  handshake fails.
- `ws-connect host port &key (path "/")` — run the client
  handshake, return a `:client` transport.
- `ws-listener-closed-p`, `ws-listener-close` — predicate and
  orderly shutdown (closes tracked connections too).

Data path (the generic H3 transport protocol):

- `transport-open-stream` (client only), `transport-send`
  (`:end`, `:direction`), `transport-accept` (server only),
  `transport-recv` → `(values bytes end-p)`, `ws-transport-close`
  (`&optional (code 1000)`).
- `h3-ws-get transport authority path &key (scheme "http")` —
  one-shot H3 GET; `serve-h3-ws acceptor listener &key count`.

Errors are `ws-error` with `ws-error-message`. Protocol
violations (bad masking direction, non-minimal lengths,
fragmented/text/control-rule breaks, oversized frames over
`+ws-max-message+` = 16 MiB, fragmented-message cap
`+ws-frag-size+` = 64 KiB) all fail loudly at the exact layer
that detects them; orderly teardown is silent by design.
