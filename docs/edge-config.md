# Edge config: virtual hosts, redirects, body ceilings

This is the part of an nginx front end that is *data* rather than
machinery: which hostname is served as what, where `www` goes, how big a
request body a site accepts, and what `Server` header it wears. One file,
loaded at boot, reloadable on `SIGHUP` without dropping a connection.

`src/edge.lisp` holds the pure functions (`edge-plist->site`,
`validate-edge-config`, `apex-redirect-target`, `body-length-allowed-p`,
`server-header-for-host`, `security-headers-for-host`).
`src/edge-config.lisp` is the read / validate / swap half.
`src/server.lisp` is the two seams that put it on the wire.

## The file

`HUNCHEN3_EDGE_CONF` names it. It is a Lisp form: a list of site plists.

```lisp
((:hostname "deepreed.com"
  :apex "deepreed.com"
  :server-header "Deepreed v0.0.24"
  :max-body-bytes 1048576
  :acme-root "/var/www/letsencrypt"
  :https-only t
  :security-headers (("X-Frame-Options" . "DENY")
                     ("Referrer-Policy" . "strict-origin-when-cross-origin")))
 (:hostname "ninx.xyz"
  :apex "ninx.xyz"
  :server-header "Ninx"))
```

| Key | Meaning |
| --- | --- |
| `:hostname` | the name this site answers to (matched case-insensitively, port stripped) |
| `:apex` | the canonical bare hostname; `www.<apex>` and any other alias of it are redirected to it |
| `:server-header` | the exact `Server` value for this site |
| `:max-body-bytes` | the largest `Content-Length` this site accepts |
| `:acme-root` | a webroot: serve `/.well-known/acme-challenge/<token>` from `<root>/.well-known/acme-challenge/<token>` **before** any redirect, so a certificate can be issued for a name that will only exist after it is issued |
| `:static-enabled` + `:static-root` | opt-in file serving: GET/HEAD under `/static/` from `<root>`, with ETag, conditional GET and ranges — both knobs or nothing; see [static files](#static-files-no-file-server-in-front) |
| `:static-cache-control` | a verbatim `Cache-Control` value on static replies; unset sends none — no long max-age is imposed on anyone by default |
| `:h3-enabled` + `:h3-port` + `:h3-cert-file` + `:h3-key-file` | opt-in HTTP/3: a QUIC listener on the site's UDP port serving the same handlers, advertised with `Alt-Svc` over TLS; see [HTTP/3](#http3-opt-in-and-loud-about-it) |
| `:ssl-certificate-file` + `:ssl-privatekey-file` (+ `:ssl-privatekey-password`) | a per-site certificate, chosen by SNI on the shared TLS port — one port, several certificates; see [SNI](#sni-several-certificates-one-port) |
| `:hsts-max-age` (+ `:hsts-include-subdomains`, `:hsts-preload`) | `Strict-Transport-Security` on TLS replies, never on the ACME path; nil (the default) is off. Verified over real handshakes, see [HSTS](#hsts-verified-on-the-wire) |
| `:https-only` | `t` answers any non-TLS request with one `301` to `https://<apex><uri>` (nginx's `listen 80; return 301 https://…`). The ACME challenge is exempt — it has to be reachable over plain HTTP |
| `:security-headers` | alist of extra response headers, verbatim |

The file is read with `*read-eval*` nil and `*package*` bound to
`KEYWORD`, so **`#.` in a config file is an error, not a code path**. That
matters: a config file is operator input, not source code.

No file configured means the feature is off, and the process behaves
exactly as it did before there was an edge config at all — not "with
defaults", but *no* branding, *no* redirect, *no* ceiling. A suite asserts
that.

## Rejected, not half-applied

The token name is checked before the filesystem is touched (`acme-request-token`:
letters, digits, `-` and `_` only, no `.`), so a crafted path cannot walk out
of the webroot. A missing file is a plain `404`, which is what an ACME client
expects while it waits for the hook that writes it.

`edge-config-load` never signals. It validates the whole list, and either
swaps the new list in and bumps `EDGE-GEN`, or keeps serving the previous
one and says why:

```
[edge] config REJECTED, still serving generation 3 (0 sites): invalid edge config: site has an empty apex hostname
```

Rejected today: an unknown key (a typo is not silently ignored), an empty
or duplicate apex, a non-string hostname, a negative body ceiling.

At boot a *supplied* file that will not load is fatal (`edge-config-init`),
because starting up with the wrong virtual hosts is worse than not starting.
On reload it is never fatal: the running config keeps serving.

## Applying it

Both seams are in `src/server.lisp`:

* `hunchentoot:acceptor-dispatch-request :around` — resolved site (the
  matching host, or the **first** site as `default_server` for a host
  nobody claims), then `Server` + security headers, then the `www` → apex
  `301` in one hop with the path and query preserved, then the per-site
  body ceiling.

  The redirect keeps the scheme the client used (`http://` on a plain
  acceptor, `https://` behind `hunchentoot:ssl-acceptor`). An early version
  hard-coded `https`, which an http request on a plain listener was answered
  with — a redirect to a port nothing listens on. Upgrade the scheme at the
  listener, not in the hostname redirect.
* `edge-write-refusal` — the `413`. It writes the reply on the connection
  and hangs up.

Three measured traps are recorded there because the obvious implementation
of each fails:

1. **The seam cannot be `process-request :around`.** `*request*`, `*reply*`
   and `*headers-sent*` are bound inside `process-request`'s own body, so an
   `:around` method outside it sees them unbound (`HUNCHENTOOT:*REQUEST* is
   unbound`, measured). Dispatch is one level in, and everything is bound.
2. **A 413 must not go through `start-output` / `send-response`.** Hunchentoot
   calls `(raw-post-data :force-binary t)` before it writes anything, to clear
   the connection for reuse. Answering a `Content-Length: 2048` refusal
   through it *reads 2048 bytes first*: measured as a request that hung for the
   whole client timeout while refusing to accept the body. The refusal is
   written directly and `*finish-processing-socket*` is set, so nothing is
   drained on the way out either.
3. **`*hunchentoot-stream*` is a binary stream.** `format` and `write-char`
   raise `is not a character output stream`; the head is built as text and
   encoded.

The body ceiling is enforced for HTTP/1.x only. Under HTTP/2 the reply is
framed by the h2 layer, so the ceiling is not applied rather than being
applied wrongly.

## Reload: SIGHUP

The signal handler sets `*edge-reload-requested*` and nothing else — no
lock, no file I/O, no allocation. A watcher thread polls every 0.2 s,
validates, swaps. `start-reload-thread` is **idempotent**: a second watcher
reading the same flag loads the file twice, which showed up as a generation
that jumped by two under one `SIGHUP`. Its stop condition is its own flag
(`stop-reload-thread`), not the drain's `*shutdown-requested*`: tying the two
together meant any code that left the drain flag raised silently disarmed
every later reload.

Measured on a real process (`HUNCHEN3_EDGE_CONF` set, acceptor on 4397):

```
before HUP : 200 OK   Server: Deepreed live 1
$ kill -HUP <pid>
after  HUP : 200 OK   Server: Deepreed live 2      same listener, no reconnect
POST 8192  : 413      (the file's ceiling went 1024 -> 4096)
status     : EDGE-GEN=3 EDGE-SITES=2 EDGE-RELOAD=ok
```

`GET /hunchen3/status` reports `EDGE-GEN` (which accepted load), `EDGE-SITES`
(how many), and `EDGE-RELOAD=never|ok|rejected`.

## What is still not nginx

Honest list. Everything here is architectural, or belongs to another layer:

- **Upstream proxying / load balancing**: there is nothing to proxy to.
  (todo.txt item 4: DECLINED, not deferred.)
- **TLS policy upkeep, half.** HSTS and cipher/version knobs exist (see
  [HSTS](#hsts-verified-on-the-wire) above) and its header path is verified
  over real handshakes, BUT the version floor is inert (see the same
  section — the policy lands on a context the listener does not use), and
  OCSP stapling needs new CFFI plus a responder loop. Do not rely on the
  version knobs to keep old clients out.
- **Static file serving, half.** Per-site serving with validators and ranges
  exists (see [static files](#static-files-no-file-server-in-front) above);
  there is still no `sendfile` (buffered streams forbid it) and no multipart
  ranges or range-aware compression.
- **Compression is gzip only** (`src/compress.lisp`): no brotli. It compresses
  compressible types over 1 KiB, honours `q=0`, adds `Vary`, and refuses
  `text/event-stream` — a stream that arrives all at once is not a stream.
- **Request accounting.** The admission layer counts *connections*
  ([limits](limits.md)): one h1 keep-alive session or one multiplexed h2
  connection is one token for arbitrarily many requests. Per-request
  accounting belongs after the head parses and is deliberately not attempted.
- **Request-body handling past the deadline.** An *allowed* body that keeps
  moving is fine, but write deadlines, per-stream h2 budgets and body
  buffering to a temp file are not implemented. Admission caps and both
  deadlines are in [limits](limits.md).

Connection absorption itself (caps, first-byte gate, head deadline) is no
longer on this list: that is `src/limits.lisp`.

## Static files: no file server in front

One fixture image used to be served with `HUNCHENTOOT:HANDLE-STATIC-FILE`:
no ETag, no Range, no conditional GET. `src/static.lisp` is the replacement,
per site and default-OFF — a site serves files only when **both**
`:static-enabled` and `:static-root` are set, so enabling half the knob (or
none of it) changes nothing about what the handlers serve.

What an enabled site does with GET or HEAD under `/static/`: a strong ETag
built from mtime and size (one-second granularity — two writes in the same
second at the same size share a tag, which is the documented price of not
hashing the body per request), `If-None-Match` winning over
`If-Modified-Since` for the `304` exactly as RFC 9110 §13.1.3 orders it, one
byte range per request (`Accept-Ranges: bytes`, open-ended and suffix forms;
a request naming several ranges is answered with the **first** as a single
`206` — a broken multipart body is never served), an unsatisfiable range
answered `416` with `Content-Range: bytes */SIZE`, and HEAD sending headers
only, never a body.

The security surface is the path mapping, and it refuses rather than falls
through: a `..` segment or a symlink (or junction) resolving outside the
root is a `403` answered authoritatively, never passed on to whatever the
dispatch table happens to hold — a refusal must not depend on handler
registration. Anything else unmappable is inert, not loud: a missing file
or a directory is `:PASS`, so dispatch answers its usual `404`, and a
non-regular file (a fifo would park the worker on open) is passed over too.
An enabled prefix *with* a handler under it shadows that handler, which is
the operator's explicit choice; enabling the feature where nothing lives
under `/static/` changes nothing.

Two deliberate non-goals. There is **no `sendfile`**: the reply goes through
Hunchentoot's buffered streams, and a `sendfile` issued on the fd underneath
them would race whatever those streams still hold — the accepted bar is a
bounded 64 KiB read/write loop, one reused buffer, never a slurp. And
static bodies are **never gzipped**: the served path bypasses the compressor
entirely (a 206 that never passes through the compressor cannot be
corrupted by it), at the price that compressible statics travel
uncompressed. `Cache-Control`, when the site sets one, is echoed verbatim;
no header is sent by default.

## HTTP/3: opt-in, and loud about it

A site opts in with `:h3-enabled` plus `:h3-port`, `:h3-cert-file` and
`:h3-key-file` — an enabled site missing any of them is a config error,
rejected at load, and two sites may not claim one UDP port. Off (the
default) means byte-for-byte the old behaviour: no `Alt-Svc` header, no UDP
bind, no thread. On means `edge-h3-start` binds the site's port and serves
QUIC through the running acceptor's Hunchentoot pipeline, so an H3 request
runs the same handlers — and the same edge config — as h1/h2.

Discovery is `Alt-Svc: h3=":port"; ma=86400`, and it is gated the same way
HSTS is: **only over TLS, never on the ACME path**. A plaintext
advertisement would be useless (same reasoning as HSTS), and the challenge
path must stay exactly the challenge bytes.

The failure mode is the point, so it is stated as an operator note: H3
misconfiguration **never takes the edge down**. A missing or unparseable
cert, an occupied port, a dead serve thread — every one of them is loud (a
clear error at `edge-h3-start`, a journal line from the serve thread) and
contained (the acceptor start/stop hooks swallow H3 errors after logging
them), because a bad UDP knob must not cost the box its h1/h2 edge.
`edge-h3-start` is transactional across sites: the first failure closes
whatever this call already opened, so there is never a half-started set.

The restart limitation is architectural, not a bug to file: the H3 listener
binds its own UDP socket inside the process (it is not the systemd socket
unit's listener), and QUIC connection state lives in-process with it. A
restart therefore ends every QUIC session, and clients make a new one — or
fall back to h1/h2, which is what `Alt-Svc` is for. See
[deployment](deployment.md#3-automated-upgrades-hunchen3-upgrade): H3 is the
one thing the zero-downtime swap does not carry over.

One more honesty note: a full client-side QUIC handshake is **not** verified
by the suite (`:hunchen3-h3-listener` says so in its header — driving one
needs a TLS 1.3 client path that is a project of its own). The listener
being bound, its port registered and its thread started is pinned; the
handshake on top of it is not. The wire check for a human with certs is
`curl --http3-only -sv https://host:port/`.

## SNI: several certificates, one port

nginx-h.txt gap 1.3 said one acceptor holds one TLS context and left it at
that. `src/sni.lisp` closes it with the half cl+ssl never wrapped: cl+ssl
does only the *client* side of SNI (`SSL_set_tlsext_host_name`), so the
server side is one OpenSSL entry point bound directly with CFFI — the
servername callback installed on cl+ssl's global context (the same
discipline as the ALPN selector), switching the connection to a per-hostname
`SSL_CTX` built once and cached per (cert, key, password).

Off unless asked: with no per-site certificate anywhere there is no mapping,
and with no mapping the callback is never installed — behaviour exactly as
before. A site opts in by carrying `:ssl-certificate-file` plus
`:ssl-privatekey-file` (password optional), and its hostname *and* apex both
select its certificate. An unknown or absent servername keeps the default
certificate rather than failing the handshake, and a hostile ClientHello
cannot take the image down: the callback is total, and every error degrades
to "serve the default" rather than signalling out of a C frame mid-handshake.

Operator note, the one that bites: contexts are **cached**, so a rotated SNI
file needs `sni-clear-context-cache` before new handshakes serve the new
bytes (established connections keep their own objects either way — the same
story as `cert-rotation`, except the default certificate is re-read per
handshake and needs no such call). Verified on the wire with real
`openssl s_client` handshakes: the served certificate's fingerprint is
compared against each fixture file, including case-insensitivity and the
unknown-name-keeps-default cases.

## The certificate file is a chain, not a leaf

`SSL_CTX_use_certificate_chain_file` is the only OpenSSL entry point that
loads intermediates, and cl+ssl calls it *nowhere* on the server path:
`MAKE-SSL-SERVER-STREAM` installs the leaf per connection
(`SSL_use_certificate_file`) and takes no chain argument at all. The default
acceptor therefore makes that call itself, on the global context the
handshake binds — the same call the SNI path already made on its per-hostname
contexts, which is why a per-name handshake looked right while the default
one did not.

Measured on the box that had run nginx: `fullchain.pem` held four
certificates, the wire showed one (`0 s:CN = deepreed.com`, no `1 s:` line),
and every client rejected the handshake with alert 48 / "unable to get local
issuer certificate" — while nginx had served the chain from that same file.
After the fix the same file yields `0 s:`/`1 s:`/`2 s:` and
`Verify return code: 0 (ok)`. `tests/tls-chain-test.lisp` builds a root →
intermediate → leaf chain with openssl and pins both halves: three
certificates on the wire, and a client that trusts only the root verifies.

Two consequences for operators. Put the intermediates **in the file** you
point `:ssl-certificate-file` at, leaf first; there is no second knob for
"chain file", and a leaf-only file is a valid configuration that serves a
valid-but-unverifiable certificate. And a renewal that rewrites the file in
place is picked up without a restart: the chain is re-checked by mtime on
each handshake, and `SSL_CTX_use_certificate_chain_file` *replaces* the
previous chain rather than appending to it (measured on one process — chain,
then leaf-only, then chain again, gives 3, 1, 3 certificates on the wire).

## Closing: a response must not end in a truncation

Hunchentoot's `process-connection` ends every connection with
`(close stream :abort t)`, and cl+ssl's `:abort t` branch frees the SSL handle
**without** `SSL_shutdown`. Every close-delimited response therefore reached
the client truncated — the bytes and the hop count right, the `close_notify`
missing. Measured on the box that had run nginx: `https://www.deepreed.com/`
answered its `301` and then failed the read, five tries out of five
(`curl: (56) OpenSSL SSL_read: unexpected eof while reading`), while
keep-alive `200`s were clean because there the client closes first.

`make-tls-server-stream` now hands back a `clean-close-ssl-stream`, whose
`close` forwards every close as an orderly one and only falls back to the
abort it was asked for if the orderly shutdown itself fails. "Abort" means
"skip the graceful shutdown"; refusing it costs one write to a peer that may
already be gone. `tests/tls-close-test.lisp` drives a real TLS client with
`Connection: close` and reads to EOF; against the old behaviour it fails with
the same `unexpected eof` prod reported, which is what makes it worth
keeping.

## HSTS: verified on the wire

`:hsts-max-age` (with optional `:hsts-include-subdomains` and `:hsts-preload`)
emits `Strict-Transport-Security`, per site because the preload list is
per-domain. Nil max-age (the default) is off. Three gates, all of which must
pass: the site enabled it, the request arrived over TLS (a header on a
plaintext reply would be ignored by every UA and would teach operators their
policy holds where it does not), and the request is not for the ACME
challenge path — renewal machinery must see exactly the challenge bytes. The
header therefore rides along on the https `www` → apex `301` (served over
TLS, exactly where HSTS belongs) and is absent from the plain-http → https
`301` and from every ACME answer. A `preload` flag that can never take
effect is a config error at load: preload requires `includeSubDomains` and a
year-long max-age, or the submission is rejected by the list.

Two halves, one working and one not, and the difference matters more than
the knob.

**HSTS works, verified end to end.** A real TLS handshake and a real HTTP
reply emit the header with the configured flags; the same site over
plaintext emits none (the edge seam is proved to have run by a distinctive
`Server` value, so an absent header means the gate held rather than that
nothing happened); max-age nil emits none over TLS; and the ACME challenge
path emits none even over TLS. `tests/tls-wire-test.lisp` pins all four.

**The version floor does not take effect, and that is a defect, not a
staging note.** `apply-tls-policy` sets the min/max protocol version on
cl+ssl's *global* context, but `make-tls-server-stream` hands cl+ssl a
certificate and key per stream, so libssl builds a per-stream context and
never consults the global policy. Measured: with min-version 1.3 applied,
a TLS 1.2 client still completes a handshake. The test suite pins that
behaviour and says it must be flipped when the policy is attached to the
context the acceptor actually uses. Until then `:tls-min-version` and
`:tls-max-version` are decorative: **do not rely on them to keep old
clients out.** HSTS itself is safe to enable.

OCSP stapling is honestly absent rather than deferred: cl+ssl exposes no
OCSP API at all, and `src/tls-policy.lisp` records the shape of the work
(new CFFI bindings plus a responder fetch-and-cache loop) instead of faking
a staple.

## Verifying it

```lisp
;; unit: parsing, validation, redirect targets, ceilings
(fiveam:run! :hunchen3-edge)          ; 39 checks
;; load / swap / reject / real SIGHUP
(fiveam:run! :hunchen3-edge-reload)   ; 37 checks
;; the same config reaching real requests on a real acceptor
(fiveam:run! :hunchen3-edge-apply)    ; 22 checks
```

`edge-apply` asserts the wire, not the functions: per-host branding and
security headers, the one-hop `301`, the `413` decided **before the handler
runs** and answered without waiting for the body, the `default_server`
fallback, that no config changes nothing, and that a `SIGHUP` reload changes
what the *same* listener serves.

```lisp
;; static files: validators, ranges, traversal barrier, live wire
(fiveam:run! :hunchen3-static)        ; 84 checks
;; opt-in H3: knobs, Alt-Svc gating, loud-but-safe start
;; (no client-side QUIC handshake — the suite says so)
(fiveam:run! :hunchen3-h3-listener)   ; 30 checks
;; SNI: per-host certificate selection, real openssl handshakes
(fiveam:run! :hunchen3-sni)           ; 16 checks
;; TLS policy: HSTS construction and gates, version constants
(fiveam:run! :hunchen3-tls-policy)    ; 14 checks
;; and the same policy over real handshakes: HSTS on the wire, plus the
;; pinned defect that the version floor does not reach the listener
(fiveam:run! :hunchen3-tls-wire)      ; 13 checks
;; request bodies that stop making progress
(fiveam:run! :hunchen3-body-deadline) ; 57 checks
;; connection rate limiting (one token per connection, not per request)
(fiveam:run! :hunchen3-rate-limit)    ; 61 checks
```
