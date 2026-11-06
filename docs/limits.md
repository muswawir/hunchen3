# Admission Limits: Facing the Internet Without nginx

A thread-per-connection server behind nginx is protected by two things nginx
does for free: it accepts connections in an event loop (so a million idle
clients cost a million poll slots, not a million threads) and it enforces
timeouts per request phase. hunchen3 previously had neither, which meant one
of two outcomes for any deployment without a proxy in front:

- 100 silent clients filled `*default-max-thread-count*` (100 workers,
  +120 KB RSS each) and a legitimate `GET /` then **timed out** instead of
  being served or refused, because Hunchentoot's own admission path
  (`wait-for-free-connection`) *waits* for a worker rather than shedding;
- a trickler sending one byte every two seconds held a worker forever:
  `:read-timeout` is `SO_RCVTIMEO`, a per-`read(2)` timeout, not a
  wall-clock budget for the request.

`src/limits.lisp` closes both gaps. It is deliberately narrow: it does not
parse HTTP, it does not buffer bodies, and it does not replace an event loop.
It only decides **which sockets deserve to become a worker**, and **for how
long**.

## The three stages

```
accept()  ──►  GATE  ──►  ADMISSION  ──►  worker (Hunchentoot)
                │              │
                │              └─ over cap → 503 Service Unavailable, closed at once
                └─ first byte arrives → handoff;  deadline passes → closed
```

1. **GATE** (`limits-gate-pump`). A freshly accepted socket is polled, never
   read, and never handed to Hunchentoot until it has sent something. TLS
   ClientHellos and h2c prefaces stay in the kernel buffer, so the gate is
   transparent to the protocol. The poll is at fd level (`%sock-first-byte-ready-p`):
   `usocket:wait-for-input` calls `listen` on the Lisp stream first, and on SBCL
   that pulls available bytes into the Lisp buffer — the TLS handshake reads the
   raw fd, so buffered bytes are lost to it and the handshake wedges (measured).
   A socket that never speaks is closed after
   `HUNCHEN3_FIRST_BYTE_TIMEOUT` seconds (default 10) and counted in
   `GATE-TIMEOUTS`. The systemd socket unit's `DeferAcceptSec=` covers the
   same case one layer lower, in the kernel.

2. **HEAD DEADLINE** (`limits-arm-head`, `limits-watchdog-tick`). Once the
   first byte is seen the socket is a worker, and a single watchdog thread
   gives it `HUNCHEN3_HEAD_TIMEOUT` seconds (default 15) of **wall clock** to
   finish sending its request head. `process-request :around` disarms it as
   soon as Hunchentoot has parsed the head, so a long-lived SSE stream, a
   websocket or an HTTP/2 connection is never cut for being quiet — only the
   head is timed. An expired entry is shut down (not closed) so its worker
   sees a clean EOF and its own unwind closes the stream; a test asserts that
   no `Bad file descriptor` ERROR reaches the journal.

3. **ADMISSION** (`limits-admit`). Two caps, both checked *before* a thread
   exists: `HUNCHEN3_MAX_CONNECTIONS` (default 400, gated and working
   together) and `HUNCHEN3_MAX_PER_IP` (default 32). Over a cap the client
   gets a small `503` with `Connection: close` written with 1 s socket
   timeouts, and the socket is dropped. It is never left hanging. Counters
   are kept per peer; a connection is counted under the peer it was admitted
   for, because a closed socket can no longer report one.

Every path releases its slot in an `unwind-protect` (`process-connection
:around`), so a worker killed by a deadline, a client disconnect and a clean
response all return the capacity.

The same layer is what makes shutdown predictable: SIGTERM stops the accept
loop and **closes every socket still behind the gate** instead of waiting for
sockets that have not spoken, so a restart drains requests rather than
strangers (see [deployment](deployment.md#what-sigterm-does)). The kernel half
of the gate is `DeferAcceptSec=5` in the socket unit, which stops the
connection reaching `accept(2)` at all until the client sends something.

Loopback is exempt from the per-IP cap by default (`HUNCHEN3_LOOPBACK_EXEMPT`,
`t`): health probes and the operator's own `curl` should not compete with
strangers for the same budget. `0` means *unlimited* for either cap.

## Configuration

All of it is environment, read once at boot by `limits-configure-from-env`:

| Variable | Default | Meaning |
| --- | --- | --- |
| `HUNCHEN3_LIMITS` | on | `off` disables gate, deadlines and caps entirely (`:BYPASS`) |
| `HUNCHEN3_MAX_CONNECTIONS` | 400 | live connections (gated + working); `0` = unlimited |
| `HUNCHEN3_MAX_PER_IP` | 32 | live connections per peer; `0` = unlimited |
| `HUNCHEN3_LOOPBACK_EXEMPT` | on | exempt `127.0.0.0/8` and `::1` from the per-IP cap *and* the rate bucket |
| `HUNCHEN3_FIRST_BYTE_TIMEOUT` | 10 | seconds a gated socket may stay silent |
| `HUNCHEN3_HEAD_TIMEOUT` | 15 | seconds, wall clock, to finish the request head |
| `HUNCHEN3_BODY_TIMEOUT` | 0 | seconds of *no progress* on a request body before a 408 (`0` = off) |
| `HUNCHEN3_RATE_LIMIT` | 0 | admitted connections/second per peer (float allowed); `0` = off |
| `HUNCHEN3_RATE_BURST` | 0 | bucket capacity per peer; `0` = off |

`GET /hunchen3/status` reports the layer next to the PID:

```
PID=1234 WORKERS=3 LIVE=5 SHED=12 GATE-TIMEOUTS=104 HEAD-TIMEOUTS=2 BODY-TIMEOUTS=0 ARCH=X86-64 LISP=SBCL
```

`LIVE` counts admitted-and-not-yet-released sockets, `WORKERS` the threads
Hunchentoot actually holds. A healthy box under a flood shows `LIVE` climbing
while `WORKERS` stays flat — that is the whole point of the gate.

The global cap is global: when it is reached, a status probe from loopback is
shed like anything else (measured: `503 The server is busy. Retry shortly.`
from `/hunchen3/status` at 10/10). `HUNCHEN3_LOOPBACK_EXEMPT` only exempts the
*per-peer* limb. If you need monitoring during a cap, poll from a peer the cap
exempts, or raise `HUNCHEN3_MAX_CONNECTIONS` — there is no reserved-slot
policy yet, on purpose.


## What this does *not* fix

Honest list, so nobody removes the proxy and assumes nginx's other jobs come
free:

- **Bodies past the deadline.** A client that sends a complete head and then
  stalls its body is cut with a `408` after `HUNCHEN3_BODY_TIMEOUT` seconds
  of no progress (see above); a slow-but-moving upload survives. What is
  still missing is body buffering to a temp file. A *ceiling* on the
  announced length also exists, per site, in the edge config
  ([edge-config](edge-config.md)): an over-size `Content-Length` is refused
  with a `413` in about a millisecond, without reading the body.
- **Write deadlines.** A client that stops reading a large response keeps the
  worker until the kernel send buffer fills and the socket write timeout
  (20 s default) fires; per-stream budgets for HTTP/2 are not implemented.
- **QUIC/HTTP/3.** The h3 acceptor binds its own UDP socket, so it is outside
  the TCP accept loop and outside these caps. A QUIC flood is not absorbed.
- **TLS.** No termination here. SNI certificate choice is done
  ([edge-config](edge-config.md#sni-several-certificates-one-port)); HSTS
  and version/cipher knobs exist but their wire half is still being proven;
  OCSP stapling is honestly absent (no OCSP API in cl+ssl).
- **Static files.** Served per site with ETag, conditional GET and ranges
  ([edge-config](edge-config.md#static-files-no-file-server-in-front)) —
  but still no `sendfile`: every byte goes through Lisp, because the reply
  path is buffered streams.
- **Upstream proxying / load balancing.** There is nothing to proxy to.
- **gzip/brotli**, access logs in nginx format,
  and fault isolation between virtual hosts.
- **Virtual hosts as data.** Per-host `Server` branding, security headers,
  `www` → apex redirects and per-site body ceilings are in the edge config
  ([edge-config](edge-config.md)); SNI multi-certificate, static files and
  proxying to upstreams are not.

What it *does* mean: a single hunchen3 process on a public address now
degrades by shedding (503) rather than by hanging, and a hostile client costs
~200 bytes of Lisp state and one poll slot per connection up to the caps.

## Rate limiting (`limit_req`, nodelay)

In addition to the three stages above — which keep their numbers — an
*opt-in* token bucket bounds the rate at which a peer may open connections,
nginx-`limit_req` style with `nodelay` semantics:

- Each admitted connection consumes one token for its peer key (`limits-peer-key`).
  The bucket refills at `HUNCHEN3_RATE_LIMIT` tokens/second (fractional rates
  allowed) up to `HUNCHEN3_RATE_BURST` tokens, computed from a timestamp — the
  hot path never sleeps. New peers start full, so the first `BURST` requests
  pass and then the rate binds.
- An empty bucket sheds the connection *at once* with a `503` and a
  `Retry-After` computed from the deficit (`(1 - tokens) / rate`, ceiling,
  minimum 1 second). There is deliberately no delay option, bounded or
  otherwise: a waiting peer would hold a worker, which is exactly what the
  gate exists to prevent.
- Rejection happens inside `limits-admit-key` *before* any counting, so a
  rate shed holds no watchdog slot and leaks no admission count — the socket
  is never armed, and `limits-release` has nothing to give back. The caps are
  checked first, so every rejection lands in exactly one counter: `:shed` for
  the caps, `:rate-limited` (in `limits-stats`, next to `:shed`) for the bucket.
- The bucket table is bounded: at most 4096 distinct peers
  (`*limits-rate-max-entries*`); inserting past that evicts the
  least-recently-updated bucket. A peer that never returns is therefore
  eventually forgotten, and memory stays O(bound) no matter how many peers
  arrive. `limits-stats` also reports `:rate-peers`, the current count.
- Default is **off**: both knobs are `0`, and unset means `0`. With the bucket
  off the layer behaves byte-for-byte as before — no 503s, no buckets, and
  the cap `503` keeps its historical `Retry-After: 1`.
- Loopback follows the same flag as the per-IP cap: with
  `HUNCHEN3_LOOPBACK_EXEMPT` on (the default), `127.0.0.0/8` and `::1` never
  touch the bucket, so health probes cannot spend the budget.

One token covers one admitted connection, which is one request for
`Connection: close` traffic; requests reusing a keep-alive connection share
that connection's token. The per-peer concurrency cap above is what bounds
simultaneous keep-alive abusers.

This is a **connection** limiter, not a request limiter, and the difference is
not cosmetic: an h2 client multiplexes every request over one connection, and
an h1 keep-alive client reuses one connection for a whole session, so both
spend a single token for arbitrarily many requests. It stops connection floods
and `Connection: close` clients; it does not stop a single h2 stream of abuse.
Per-request accounting belongs in the request path (after the head parses,
where the method and path are known), not at admit time, and is deliberately
not attempted here.

`tests/rate-test.lisp` (`:hunchen3-rate-limit`, 61 checks) pins the behaviour:
burst N then 503 with the correct `Retry-After`, refill against a measured
rate, peer independence, disabled-by-default, and a bounded table under 500
distinct peers.

## Request-body progress deadline (`client_body_timeout`)

The head deadline stops a trickler that never finishes its headers. A client
that sends a complete head and then dribbles the body one byte at a time is
the same attack one level down — and `SO_RCVTIMEO` cannot fix it for the
same reason it cannot fix the head (it bounds one `recv`, so a dribble
resets it forever). `HUNCHEN3_BODY_TIMEOUT` closes it with nginx
`client_body_timeout` semantics: once the head is parsed, a request with a
body gets that many seconds of **no progress** before the connection is cut
with a `408` and hung up.

Progress, not total time — that is the operator note that matters. Every
body byte moves the deadline the full window out, so a large slow upload on
a thin link survives as long as it keeps moving, while a stalled body is cut
at the deadline. A body that arrives completely inside the window is never
touched. Reply streams are never armed: the bound is taken only when a body
is actually expected (`Content-Length` positive, or chunked), so an SSE
reply with no request body can stream for minutes — a regression test pins
exactly that.

The kill reuses the machinery that already exists: the same single lock and
the same single watchdog thread, no timer per connection. At the deadline
the watchdog releases the slot, records the kill and shuts the read side of
the socket (the write side stays open), which wakes the blocked worker; the
body stream wrapper turns that wakeup into a `408` written the low-level
way — like the body ceiling in the edge config, a refusal that waited for
the body would not be a bound — and hangs up with `Connection: close`. A
socket whose worker never comes back to read (a handler streaming SSE while
a body sits unread) is closed outright by the same watchdog once a five
second grace passes, so a kill never parks a connection. Progress notes are
throttled to one lock acquisition per 4 KiB of body flow, so a fast upload
is not serialised on the lock while a dribble is still cut within
microseconds of its deadline.

Off by default (`0` = disabled, the same convention as the caps), because
an operator who never opts in gets byte-for-byte the old behaviour. Cuts
are counted (`BODY-TIMEOUTS` on `/hunchen3/status`, `:body-timeouts` in
`limits-stats`). `tests/body-deadline-test.lisp` (`:hunchen3-body-deadline`,
57 checks) pins it live over loopback: a stalled body takes ~the window, a
prompt one is instant, a slow-but-moving upload survives, and a stalled
chunked body is cut the same way — with timing asserts kept directional so
a loaded box cannot flake them.

## How this was measured (and how to re-measure)

`tests/limits-test.lisp` — 49 checks, `:hunchen3-limits` — is the artefact.
The numbers behind the design, from this box against stock Hunchentoot
v1.3.1:

- 0 silent clients → 3 threads / 106 MB.
- 100 silent clients → 103 threads / 117 MB, and a legitimate `GET /`
  **timed out after 4.0 s**.
- 140 silent clients → 122 threads / 125 MB. After close: back to 3 threads,
  no leak. ≈120 KB and one OS thread per connection.
- `:read-timeout 3`: a silent client is dropped at 3.0 s, but a client
  sending one byte every 2 s survives past 10 s indefinitely.

The suite reproduces the shape of that experiment (60 silent sockets, a real
request during the flood answered in <700 ms, every silent socket closed at
the deadline, `WORKERS` unchanged) instead of pinning wall-clock constants, so
it stays honest on a slower machine.

One measured trap worth remembering for anything similar: Hunchentoot's
`wait-for-free-connection` at the thread cap **blocks** the accept loop, so
`max-accept-count` does not turn into backpressure — it turns into a hang.
That is why admission happens before a worker exists here.
