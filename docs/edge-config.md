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

- **SNI with several certificates on one port.** One acceptor holds one TLS
  context; run one acceptor per hostname, each with its own certificate,
  instead. `cl+ssl:make-ssl-server-stream` takes a single `:certificate` /
  `:key` and has no servername callback.
- **TLS policy upkeep** (ciphers, OCSP stapling, HSTS). This code sets none.
- **Static file serving**: no `sendfile`, no range requests, no `etag`
  (an ACME token is the one file read from disk, and it is read whole).
- **Compression is gzip only** (`src/compress.lisp`): no brotli. It compresses
  compressible types over 1 KiB, honours `q=0`, adds `Vary`, and refuses
  `text/event-stream` — a stream that arrives all at once is not a stream.
- **Upstream proxying / load balancing**: there is nothing to proxy to.
- **`limit_req` token buckets and per-host fault isolation.**
- **Request-body deadlines** (`client_body_timeout`): the ceiling is decided
  from `Content-Length`, but an *allowed* body can still be dribbled.
  Admission caps and the head deadline are in [limits](limits.md).

Connection absorption itself (caps, first-byte gate, head deadline) is no
longer on this list: that is `src/limits.lisp`.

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
