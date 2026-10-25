# Architecture

hunchen3 adds HTTP/2, HTTP/3, and the in-process "edge" (nginx-gap)
layer to [Hunchentoot](http://edicl.github.io/hunchentoot/).
Hunchentoot keeps owning the H1 pipeline, dispatch, sessions, and
easy-handlers; hunchen3 adds parallel stacks beside it that funnel
back into the same request pipeline.

## The three stacks

```
                     ┌─ H1 (hunchentoot, unchanged)
                     │
hunchentoot acceptor─┼─ H2 (h2-acceptor / h2c-upgrade / h2-ssl)
  + mixin            │
                     └─ H3 over {pipe | UDP/QUIC | WebSocket}
                            │        │          └─ ws-transport.lisp
                            │        └─ quic*.lisp, tls13.lisp
                            └─ h3.lisp (abstract transport API)
```

- **H2** (`frame.lisp`, `hpack.lisp`, `huffman-table.lisp`,
  `h2-connection.lisp`, `h2-acceptor.lisp`, `h2c-upgrade.lisp`,
  `h2-test-client.lisp`): RFC 9113 framing, RFC 7541 HPACK +
  Huffman, the connection state machine, and three acceptors
  (cleartext prior-knowledge, h2c upgrade on an H1 port, TLS).
- **H3 framing** (`h3.lisp`, `qpack.lisp`, `qpack-table.lisp`,
  `http3.lisp`): RFC 9114 frames over an *abstract transport*.
  Three transports implement the same generic protocol:
  - `pipe-transport` — deterministic in-process pair, for tests.
  - `udp-transport` — real UDP loopback (`make-udp-server`,
    `make-udp-client`).
  - `ws-transport` — one TCP connection carrying many H3 streams
    (see [ws-transport.md](ws-transport.md)).
  - QUIC (`quic.lisp`, `quic-conn.lisp`, `quic-frames.lisp`,
    `quic-hshake.lisp`, `quic-h3.lisp`, `tls13.lisp`) is the
    standards-track bearer; `*-transport` backends exist so H3
    logic, tests, and benchmarks run without a full QUIC stack.
- **Edge** (`edge.lisp`): per-site virtual hosts, apex redirects,
  ACME-challenge serving, security headers, request guards —
  the `nginx-h.txt` gaps that don't need nginx.
- **Hot TLS rotation** (`cert-rotate.lisp`): validated atomic
  cert/key swaps with no restart (see
  [cert-rotation.md](cert-rotation.md)).
- **Shared byte buffer** (`bytes.lisp`): the `ub8` builder every
  encoder funnels through (see [performance.md](performance.md)).

## The transport contract

All H3 transports implement four generics from `h3.lisp`:

```lisp
(transport-open-stream transport)          ; client side only → stream id
(transport-send transport id bytes &key end direction)   ; :c2s or :s2c
(transport-accept transport)               ; server side → next client-opened id
(transport-recv transport id &key direction)             ; → (values bytes end-p)
```

Direction discipline is enforced: the client opens (even,
client-initiated) streams; the server only accepts them. The
same `h3-serve-transport` / `h3-client-get` code runs unchanged
over pipes, UDP, QUIC, and WebSockets — which is why the WS
chat-room stress test exercises the real H3 path, not a mock.

## Threads and locking

- Each accepted connection gets a receiver/demux thread
  (`ws-start-receiver`, `ws-receive-loop`); each H3 stream is
  served on its own bordeaux thread.
- Connection writes hold one per-connection lock
  (`wsc-lock`); stream inboxes have per-stream locks + condition
  variables; listeners have their own lock. Lock order is always
  transport → stream, never the reverse.
- Teardown is cooperative and bounded everywhere: close
  handshakes carry an echo-wait with a deadline
  (`*ws-close-wait*`, default 2 s), and blocked acceptors/readers
  are woken via condition variables rather than killed. There is
  no thread killing anywhere in the codebase.

## Upgrading Running Images & Zero-Downtime Handoff

Hunchen3 supports two independent strategies for upgrading server software in production:

### Method 1: In-Process Hot Code Reloading (REPL / Swank / ASDF)
For development, staging, or long-running Lisp instances where the Common Lisp environment remains resident:
- **Function/Method Recompilation**: Re-evaluating `defun`, `defmethod`, or loading updated `.lisp` files dynamically updates code dispatched for subsequent requests without closing existing connections or restarting listeners.
- **ASDF Reloading**: Executing `(asdf:load-system :hunchen3)` reloads updated subsystems in-process. State preserved in acceptor slots and connection pools is retained.

### Method 2: Zero-Downtime Binary Replacement (Socket Handoff / FD Inheritance)
For standalone pre-compiled executable images built with `(sb-ext:save-lisp-and-die :executable t)`:
- **Shared Kernel Backlog**: A supervisor process (e.g. systemd socket activation, runit, or a wrapper process) binds the listening socket (`SO_REUSEADDR`) and holds the open file descriptor `listen-fd`.
- **Descriptor Inheritance**: When deploying a new binary version, the supervisor spawns Process B, passing `listen-fd` across `exec` via standard inherited descriptor passing (`pass_fds=[fd]` or `LISTEN_FDS`).
- **Smooth Handoff**:
  1. Process B initializes and calls `start-listening` with the adopted file descriptor (`usocket:stream-server-usocket :element-type '(unsigned-byte 8)`). Both Process A and Process B now pull connections from the same kernel backlog.
  2. The supervisor signals Process A with `SIGTERM`.
  3. Process A sets its `acceptor-shutdown-p` flag, halts its accept loop, allows active in-flight worker threads to drain with full HTTP responses, and terminates without closing the shared inherited file descriptor.
  4. Process B seamlessly absorbs 100% of subsequent traffic with zero dropped connections or rejected SYNs.

## File map

| File(s) | Responsibility |
|---|---|
| `package.lisp` | `hunchen3` package, full public export list |
| `bytes.lisp` | `ub8` single-buffer octet builder used by all encoders |
| `frame.lisp`, `hpack.lisp`, `huffman-table.lisp` | H2 framing, HPACK, Huffman tables |
| `h2-connection.lisp`, `h2-acceptor.lisp`, `h2c-upgrade.lisp` | H2 state machine, acceptors, H1→h2c upgrade |
| `h3.lisp`, `qpack.lisp`, `qpack-table.lisp`, `http3.lisp` | H3 over the abstract transport API |
| `quic*.lisp`, `tls13.lisp` | QUIC packets, sessions, frames, handshakes; TLS 1.3 pieces |
| `udp-transport.lisp`, `ws-transport.lisp` | Real H3 bearers (UDP loopback; WebSocket/TCP) |
| `edge.lisp` | nginx-gap vhosts, redirects, ACME, guards |
| `cert-rotate.lisp` | Validated atomic TLS rotation |
| `h2-test-client.lisp` | Minimal in-process H2 test client |
