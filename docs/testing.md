# Testing

```lisp
(ql:quickload :hunchen3-tests)
(fiveam:run! :hunchen3-ws)            ; one suite
(fiveam:run! :hunchen3-cert-rotate)   ; another suite
```

All suites, current counts: `:hunchen3-quic-routing` (4),
`:hunchen3-chunked` (28), `:hunchen3-edge` (39),
`:hunchen3-ws` (130), `:hunchen3-cert-rotate` (64),
`:hunchen3-rate-limit` (61), `:hunchen3-limits` (49),
`:hunchen3-static` (84), `:hunchen3-body-deadline` (57),
`:hunchen3-h3-listener` (30), `:hunchen3-sni` (16),
`:hunchen3-tls-policy` (14), `:hunchen3-tls-wire` (16),
`:hunchen3-tls-chain` (3), `:hunchen3-tls-close` (4),
`:hunchen3-shutdown` (29),
`:hunchen3-upgrade` (47), `:hunchen3-edge-reload` (37),
`:hunchen3-edge-apply` (28), `:hunchen3-compress` (28),
`:hunchen3-h3-stream` (15) — 780 checks, all green in one process,
in that order, zero cross-suite noise (no leaked threads, no stray
`*error-output*` chatter: teardown is orderly everywhere, see
[ws-transport](ws-transport.md)).

Cross-suite noise is a real failure mode, not cosmetic. Running all ten
suites in one image found four bugs that every suite passed alone, in
three cases because a helper leaked into process-wide state:

* `tests/upgrade-test.lisp` used `hunchentoot:define-easy-handler` for its
  stub `/hunchen3/status`. Easy handlers register in Hunchentoot's
  process-wide `*dispatch-table*`, so the stub shadowed the **real** status
  handler for every other acceptor: the limits suite then read
  `PID=1 WORKERS=0 LIVE=0 SHED=0` and failed on fields that were never
  written. The stub is a raw socket responder now.
* The same fixture bound a fixed port (4390) and the *second* fixture died
  with `ADDRESS-IN-USE`; a usocket server socket closed while another thread
  sits in `socket-accept` on it does not free the port in time. Each fixture
  now takes an OS-assigned port.
* `tests/shutdown-test.lisp` left `*shutdown-requested*` raised. The reload
  watcher used that flag as a stop condition, so every later `SIGHUP` was
  silently ignored. The watcher has its own flag, and the shutdown suite
  restores the flag it raises.
* Two reload watchers (one per suite) meant one `SIGHUP` loaded the config
  twice and the generation jumped by two. `start-reload-thread` is
  idempotent.

Unit tests prefer exact vectors and RFC worked examples (base64
§6 vectors, the RFC 6455 §1.3 `ws-accept-key` example, QUIC
packet-protection test vectors). Integration tests run on
`127.0.0.1` with fixed or ephemeral ports — never the real
network. Some suites define per-file `run-*-tests` helpers (e.g.
`run-ws-tests`, `run-cert-stress-tests`); they just `run!` the
whole suite.

## Admission limits (`tests/limits-test.lisp`)

`:hunchen3-limits` is the slow-traffic suite — see
[limits](limits.md) for what the layer is for. Unit
level: policy fields, both caps, per-peer accounting,
idempotent release, the `:BYPASS` path when the layer is
off. Live level, on a real acceptor over 127.0.0.1:

- 60 sockets that connect and never speak: **no worker
  thread is created**, thread count stays flat, a real
  request during the flood is answered in under 700 ms,
  and every silent socket is closed at the first-byte
  deadline (`GATE-TIMEOUTS` +60, `LIVE` back to 0).
- a trickler that gets one byte in and then sends a byte
  every 0.4 s is a worker for a moment and is cut at the
  wall-clock head deadline, not at a per-`read(2)` timeout.
- over the connection cap or the per-IP cap the client gets
  a `503` with `bad gateway`-style body in under 500 ms —
  never a hang waiting for a free worker.
- `/hunchen3/status` still starts with `PID=` and reports
  `LIVE`, `SHED`, `GATE-TIMEOUTS`, `HEAD-TIMEOUTS`.

The suite asserts shapes, not durations, so it does not
rot on slower machines. Both live suites leave no threads
behind: the watchdog stops by flag, never by
`destroy-thread`.

## Shutdown and the shipped units (`tests/shutdown-test.lisp`)

`:hunchen3-shutdown` covers the half of "zero dropped requests" that lives
outside the request path:

- **the files we ship**: `systemd/hunchen3.socket` must not carry
  `PartOf=hunchen3.service` (measured: 2 refused connections + 1 reset per
  `systemctl restart` with it, 0 without), must keep `ListenStream` and
  `Backlog`, and must set `DeferAcceptSec`; `hunchen3.service` must keep
  `KillSignal=SIGTERM`, require the socket, and leave at least 4 s between
  `HUNCHEN3_DRAIN_TIMEOUT` and `TimeoutStopSec`;
- **the handler contract**: `request-shutdown` is a flag write, no lock, no
  I/O, nothing that can block the thread that received the signal;
- **live drains** on a real acceptor: a one-second request already running
  when the drain starts still gets its 200 and its whole body; sockets still
  behind the first-byte gate are closed rather than waited for; a request that
  outlives the budget is reported and does not stretch the drain (a 1 s budget
  is a 1 s drain, not 20 s); the port is no longer served afterwards; and the
  drain thread starts on the flag alone.

`drain-and-exit` runs with `:exit nil` in the suite, so the image survives.
The `[PID n] ... halting accept loop` lines in the output are the code under
test reporting, not chatter.

### One known flake, measured

`ROTATE-STRESS-CONCURRENT-ROTATIONS` (two rotators racing on the same live
paths) fails in roughly one all-suite run in five: one rotator's temp file is
gone by the time the other resolves it. It is pre-existing, unrelated to the
edge or limits work, and passes 3/3 standalone. It is listed here rather than
silenced, because "all green" should mean all green. The sibling
`ROTATE-STRESS-CONCURRENT-VALIDATE` flake was real and is fixed: a validator
that opens certificate and key as two files can pair two generations across
the swap, so it now retries once and only a *persisting* mismatch counts (see
[cert-rotation](cert-rotation.md)).

## Deployment script (`tests/upgrade-test.lisp`)

`:hunchen3-upgrade` drives the real `bin/hunchen3-upgrade` with a stub
`systemctl` on `PATH`, a stub live service and three fake images (one that
serves, one that dies, one that hangs), and asserts the parts that decide
whether a bad deploy reaches production: a good image is copied, verified and
swapped; a dead or silent image is refused during pre-flight with the live
service untouched; pre-flight runs on its own port (so it never fights the
live image for the socket or Swank); a failed live health gate rolls back to
the previous release and exits non-zero.

Retention and downgrade are pinned too: after a deploy exactly **two** images
remain (the live one and its predecessor, with the predecessor surviving even
though it is the older file), asking for fewer than two cannot delete the
rollback target, `--previous` redeploys the predecessor through the same gate
and lands `current` on its bytes, and `--list` names both files.

## Edge config reload (`tests/edge-reload-test.lisp`)

`:hunchen3-edge-reload` — see [edge-config](edge-config.md). A valid file is
served; `#.` in a config file is refused *with a canary file proving it never
ran*; a typo key and a duplicate apex are refused; a swap keeps the
generation honest; a reload with no path says so; boot with a bad supplied
file is fatal while boot with no file is normal; and a real
`(sb-posix:kill (sb-posix:getpid) sb-posix:sighup)` reloads through the
watcher thread exactly once.

## Edge config on the wire (`tests/edge-apply-test.lisp`)

`:hunchen3-edge-apply` asserts the config reaches **requests**, through a real
`hunchen3-server-acceptor`: per-host `Server` and security headers, the
`www` → apex `301` in one hop with the query preserved (and the handler not
run), the per-site body ceiling as a `413` decided before the handler and
answered without waiting for the announced body, the `default_server`
fallback for an unclaimed `Host`, that no config changes nothing at all, and
that a `SIGHUP` reload changes what the same listener serves.

## WS chat-room stress (`tests/ws-chat-test.lisp`)

`ws-chat-room-stress` exercises the full stack the way it will
actually be used — concurrent full-duplex messaging, not a
request/response pair:

- 8 clients join one room (each opens its stream 0 up front so
  readers and senders share the sid).
- Each client sends 24 tagged messages (`C07/M123:` + padding;
  every 5th is 5 KB, exercising fragmentation under
  concurrency).
- One reader thread per accepted server transport broadcasts
  every arrival to all members immediately; one reader thread
  per client collects.
- Every member must receive all 192 distinct tags exactly once
  (count- *and* content-checked, order-independent).
- Throughput is reported (~3.5k msgs/sec on loopback).
- A 120 s watchdog fails the test instead of hanging the suite
  on a lost message or deadlock; teardown is the standard
  echo-wait close on every transport plus listener close.

Tune it with `*chat-clients*`, `*chat-msgs-per-client*`,
`*chat-msg-interval*` (base payload size), and
`*chat-watchdog-secs*`.

## The served chain (`tests/tls-chain-test.lisp`)

`:hunchen3-tls-chain` exists because a green suite can still ship a
certificate no client trusts. On the box that had run nginx, the edge served
`fullchain.pem` as a lone leaf — `0 s:CN = deepreed.com` and no `1 s:` line —
and every real client answered alert 48 (unknown ca), while nginx had served
the chain from that same file. The cause is in cl+ssl, not in the file:
`MAKE-SSL-SERVER-STREAM` installs the leaf per SSL object and takes no chain
argument, so the intermediates were never loaded. The SNI path builds its own
context with `SSL_CTX_use_certificate_chain_file` and was therefore fine,
which is why per-name handshakes looked right and the default one did not.

The suite builds a real root → intermediate → leaf chain with openssl (no
network, extension files written from Lisp) and pins the two properties a
client depends on: all three certificates appear in `s_client -showcerts`,
and a client that trusts **only the root** reports
`Verify return code: 0 (ok)`. A control run in the same shape — the leaf file
instead of the fullchain — yields exactly one certificate, which is what
makes the assertion meaningful rather than decorative.

## Closing the connection (`tests/tls-close-test.lisp`)

`:hunchen3-tls-close` is the suite that would have caught the truncated
`www` redirect before a client did. It asks a real TLS server for a response
with `Connection: close` and reads to EOF with `openssl s_client`; a server
that skips `SSL_shutdown` makes s_client print "unexpected eof while
reading", which is exactly what prod's clients reported. Two connections run
in a row so handle reuse is exercised too. Against the previous behaviour the
suite fails; with `clean-close-ssl-stream` in place it passes.

## Cert-rotation stress (`tests/cert-stress-test.lisp`)

On top of the unit tests (good pair, mismatched key, garbage,
missing files, bad staged files leave live untouched, split
directories refused), four stress tests hammer
`rotate-ssl-files` (`tests/fixtures/` holds `rot-a/b` pairs plus
`garbage.pem`):

- **`rotate-stress-alternating`** — 24 alternating a/b
  rotations, live pair validated after every step (garbage
  attempts interleaved and rejected).
- **`rotate-stress-concurrent-validate`** — a background thread
  validates the live pair 120× while the main thread rotates
  20×. Zero failures allowed: rename atomicity means a validator
  must never observe a half-written pair.
- **`rotate-stress-concurrent-rotations`** — two threads × 15
  installs race each other; last writer wins and the final live
  pair must still validate.
- **`rotate-stress-no-restart-live-tls`** — the no-restart
  proof: a real Hunchentoot acceptor serving live TLS
  handshakes through 6 rotations. A fresh connection's served
  certificate is fingerprinted (`openssl s_client -showcerts`
  → `x509 -fingerprint`) and must match the live fingerprint;
  a connection established *before* the rotations keeps
  serving 200s throughout. (Uses a local
  `ssl-easy-acceptor` mixin: bare `ssl-acceptor` doesn't run
  easy-handler dispatch.)

## Running and debugging

- Focused runs: `(fiveam:run! 'hunchen3::ws-chat-room-stress)`
  or any single test name; `run-ws-tests` /
  `run-cert-stress-tests` run whole suites.
- The chat test prints one throughput line (`[chat] …`);
  rotation tests print per-phase lines (`[rotate] …`).
- Flaky-looking failure? Re-run the single test first; the
  box-sensitive numbers are throughput lines, not assertions —
  correctness checks are exact (byte-equal tags, exact counts,
  fingerprint string equality).
- Deadlock debugging: every blocking wait in the transport has
  a bounded timeout and a named thread
  (`hunchen3/chat-*`, `hunchen3/ws-rx`, `hunchen3/h3-ws-*`);
  take a thread backtrace (`sb-thread:list-all-threads`) rather
  than guessing.
