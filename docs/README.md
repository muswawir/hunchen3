# hunchen3 documentation

Start here. Each page is self-contained; read in order for the full
picture, or jump straight to what you need.

| Document | What it covers |
|---|---|
| [architecture.md](architecture.md) | System map: acceptors, H2 and H3 stacks, transports, and which file implements what. |
| [deployment.md](deployment.md) | Production deployments, zero-downtime binary upgrades via systemd socket handoff, and remote Swank debugging. |
| [limits.md](limits.md) | Facing the internet without nginx: admission caps, the first-byte gate, the wall-clock head deadline, configuration, and the honest list of what still needs a proxy. |
| [edge-config.md](edge-config.md) | The live site config: virtual hosts, per-host `Server` and security headers, `www` → apex redirects, per-site body ceilings, ACME webroots (`:acme-root`) and HTTPS-only sites (`:https-only`), `SIGHUP` reload without dropping connections, and the honest list of what still needs a proxy. |
| [ws-transport.md](ws-transport.md) | The WebSocket H3 backend in depth: handshake, framing, masking, multiplexed streams, the close handshake, error model, and the full API. |
| [cert-rotation.md](cert-rotation.md) | Hot TLS rotation: design, atomicity guarantees, API, and the no-restart proof. |
| [performance.md](performance.md) | Benchmark methodology (bench-all, min-of-3 rebench, A/B harness), the disassembly workflow, per-path results, and what each optimization did. |
| gzip (`src/compress.lisp`) | Response compression: eligible types, the 1 KiB floor, `q=0`, `Vary`, and the one type that must never be compressed (`text/event-stream`). |
| [testing.md](testing.md) | Test suites (431 checks across ten suites), how to run them, the two stress tests (WS chat room, cert rotation), and the cross-suite leaks that only a single-process run reveals. |

Conventions used throughout:

- Code symbols are written as-is (`ws-connect`, `*ws-close-wait*`).
  Unless noted otherwise they live in (and are exported from) the
  `hunchentoot`-compatible `hunchen3` package.
- "us/op" and "B/op" are microseconds and consed bytes per
  operation as reported by the bench harness (see
  [performance.md](performance.md)).
- All loopback tests bind `127.0.0.1`; nothing in the test suite
  touches the network.
