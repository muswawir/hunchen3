# Production Deployment, Socket Handoff & Remote Swank

This guide covers building standalone executable images with SBCL, configuring zero-downtime upgrades via Linux `systemd` socket activation, and attaching remote Swank/SLIME REPLs for live debugging.

---

## 1. Standalone Executable Images

Hunchen3 includes a standalone server pipeline with entry points and graceful draining in [`src/server.lisp`](../src/server.lisp).

### Building a Standalone Binary
To compile an executable image that bundles Hunchen3, Swank, and the server toplevel:

```bash
sbcl --noinform --load bin/build-standalone.lisp /path/to/hunchen3-server
```

When launched, the resulting binary:
1. Automatically starts a background **Swank server** for remote debugging (default `127.0.0.1:4005`).
2. Checks for **systemd socket activation** (via `LISTEN_FDS` / `LISTEN_PID`).
   - If present, it adopts file descriptor 3 (`socket-handoff-mixin`).
   - If absent, it binds directly to `HUNCHEN3_PORT` (default `8080`).
3. Installs a **`SIGTERM` handler** that halts the accept loop, drains in-flight requests, and flushes TCP FIN frames before exiting cleanly without invalidating the listening socket.

---

## 2. Zero-Downtime Socket Handoff via Systemd

Standalone Common Lisp executables (`sb-ext:save-lisp-and-die :executable t`) cannot be updated in-place by re-reading source code. To update running instances without dropping connections, Hunchen3 uses **kernel file descriptor inheritance**:

```
                  ┌───────────────────────────────┐
                  │    systemd (hunchen3.socket)  │
                  │ Holds 0.0.0.0:8080 in kernel  │
                  └──────────────┬────────────────┘
                                 │
                 ┌───────────────┴───────────────┐
                 │ Inherited File Descriptor (3) │
                 ▼                               ▼
       ┌───────────────────┐           ┌───────────────────┐
       │     Process A     │  SIGTERM  │     Process B     │
       │ (old binary v1.0) │ ────────> │ (new binary v2.0) │
       │ Drains & exits    │           │ Absorbs traffic   │
       └───────────────────┘           └───────────────────┘
```

What that diagram does **not** say, because it is not true: A and B do not
overlap. `systemctl restart` stops the service and *then* starts it, so the
new process is launched after the old one has exited. Requests in flight
during the stop are served by A's drain (below), and connections that arrive
between A's exit and B's `bind` are absorbed by the **kernel backlog** of the
socket unit (1024 with the shipped unit) instead of being refused — that is
the window the handoff buys, and it is bounded by how long A takes to drain.

### Systemd Configuration Files

Unit templates are provided in [`systemd/`](../systemd/):

1. **[`systemd/hunchen3.socket`](../systemd/hunchen3.socket)**:
   ```ini
   [Unit]
   Description=Hunchen3 Zero-Downtime Socket
   # NO PartOf=hunchen3.service — see below.

   [Socket]
   ListenStream=8080
   Backlog=1024
   NoDelay=true
   FreeBind=true
   DeferAcceptSec=5

   [Install]
   WantedBy=sockets.target
   ```

   **Do not add `PartOf=hunchen3.service`.** It propagates the restart to the
   socket, so the kernel listener closes first and the new process inherits
   nothing. Measured with a client looping on a 1 ms retry across
   `systemctl restart`: **2 x `ECONNREFUSED` plus one connection reset per
   restart with the line, 0 without it** — and the process also came up under
   socket invocation instead of inheriting the fd. The listener must outlive
   the service; that is the mechanism.

   `DeferAcceptSec=5` is the kernel half of slow-client absorption: the
   connection is not handed to the process until the client actually sends
   something (3-way handshake completed by the kernel). `src/limits.lisp`
   does the same in user space with a deadline and admission caps; see
   [limits.md](limits.md).

2. **[`systemd/hunchen3.service`](../systemd/hunchen3.service)**:
   ```ini
   [Unit]
   Description=Hunchen3 High-Performance Web Server
   Requires=hunchen3.socket
   After=network.target hunchen3.socket

   [Service]
   Type=simple
   ExecStart=/opt/hunchen3/current/hunchen3-server
   Restart=on-failure
   KillMode=mixed
   TimeoutStopSec=15
   KillSignal=SIGTERM
   Environment=HUNCHEN3_DRAIN_TIMEOUT=10
   LimitNOFILE=65536

   [Install]
   WantedBy=multi-user.target
   ```

### What SIGTERM does

The signal handler raises a flag and returns. A dedicated drain thread does
everything else:

1. set `acceptor-shutdown-p`, so the accept loop stops taking connections and
   the sockets still waiting behind the gate are closed;
2. wait for the listener thread to leave its loop;
3. wait for in-flight requests, up to `HUNCHEN3_DRAIN_TIMEOUT` seconds
   (default 10, `HUNCHEN3_DRAIN_TIMEOUT` in the unit above);
4. report — `drained cleanly`, or `drain deadline (10s): N requests still
   running` — then close the listener and exit 0.

Two rules make that work, and both were measured the hard way:

- **The handler must not take a lock or log.** It runs in whichever thread
  received the signal; if that thread already holds `*server-active-lock*`
  (every worker takes it on entry and exit), the drain never runs and
  `SIGKILL` at `TimeoutStopSec` kills every request in flight.
- **`TimeoutStopSec` must stay above the drain budget** (the suite asserts at
  least 4 s of headroom). systemd escalates to `SIGKILL` — `KillMode=mixed`
  means it shoots the whole cgroup — the moment the budget runs out.

`HUNCHEN3_DRAIN_TIMEOUT` bounds step 3 only: `hunchentoot:stop` is called
*without* `:soft`, because the soft variant waits for
`acceptor-requests-in-progress` on its own and would add a second, unbounded
budget after the one just honoured (a test measured a 1 s drain turning into
a 20 s wait when a handler slept 30 s).

### Initial Setup on Linux:
```bash
sudo cp systemd/hunchen3.socket /etc/systemd/system/
sudo cp systemd/hunchen3.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now hunchen3.socket
```

---

## 3. Automated Upgrades: `hunchen3-upgrade`

The script [`bin/hunchen3-upgrade`](../bin/hunchen3-upgrade) automates deploying new binary images on any generic Linux system:

```bash
hunchen3-upgrade <path-to-image>     # deploy it — a newer OR an older image
hunchen3-upgrade --previous          # redeploy the kept predecessor (downgrade)
hunchen3-upgrade --list              # what is live, and what is kept
# Example:
hunchen3-upgrade /tmp/hunchen3-server-v2
```

### What It Does:
1. Copies the new image to `/opt/hunchen3/releases/hunchen3-server-<timestamp>`
   (mode `755`) and verifies its sha256 against the source.
2. **Pre-flight**: boots the *new* image on a free port with
   `HUNCHEN3_SWANK=0 HUNCHEN3_LIMITS=off`, polls `/hunchen3/status`, and gives
   up if it dies or never answers. The live service is untouched at this point:
   an image that cannot boot never reaches a symlink.
3. Atomically flips the `current` symlink to the new binary, then restarts.
4. **Health gate**: polls the live URL for `HUNCHEN3_HEALTH_TIMEOUT` (default
   20 s). On failure it points `current` back at the previous release, restarts
   again, and exits non-zero — or says plainly that there was nothing to roll
   back to. Then **two images are kept**: the one now live and the one it
   replaced. Everything older is deleted, and each deletion is named in the
   output. The predecessor is protected by *name* as well as by age, because it
   is the only image a failed next deploy can roll back to;
   `HUNCHEN3_KEEP_RELEASES` overrides the total but never below 2 while a
   predecessor exists.

If the unit was not running it is just started; there is nothing to drain.

**When it is running**, the restart is what matters, and a new process does
**not** start before the old one exits: the stop half sends `SIGTERM`, the old
process drains (up to `HUNCHEN3_DRAIN_TIMEOUT`, default 10 s, inside a
`TimeoutStopSec` of 15), and only then does the start half launch the new
image, which adopts the socket unit's already-open listener.

What is guaranteed, precisely:

* **Nothing is refused.** The socket unit is not stopped with the service (no
  `PartOf=`), so the listener stays open and connections arriving during the
  gap sit in the kernel backlog (1024) and are accepted by the new process.
  Measured with a client looping on the port: 2 x ECONNREFUSED *with*
  `PartOf=`, 0 without.
* **In-flight requests finish** inside the drain budget, then the process exits
  with `drained cleanly`.
* **A request that outlives the budget is cut, not hidden.** The drain reports
  it and exits; `TimeoutStopSec` then has 5 s of headroom before SIGKILL. If
  your traffic has requests longer than 10 s, raise `HUNCHEN3_DRAIN_TIMEOUT`
  *and* `TimeoutStopSec` together.

Not hot-swappable: **HTTP/3**. The h3 acceptor binds its own UDP socket inside
the process, so QUIC service stops for the length of the swap; connected QUIC
sessions are not handed over.

### Downgrade

There is no separate downgrade command and no version comparison: to this
script an image is an opaque file, and it does not pretend to know which one is
newer. Two things make going back ordinary work instead.

* `--previous` redeploys the kept predecessor — the newest release that is not
  the live one. It goes through the same checksum, pre-flight, swap, health gate
  and rollback as any other deploy, so a predecessor that no longer boots is
  refused while the live service keeps serving.
* `--list` names both files, which is everything an operator needs before
  deciding.

Because retention is two, `--previous` always has exactly one candidate rather
than a pile of builds to search — and it still works *after* a downgrade, where
the newer image has become the predecessor (so the same flag takes you back
forward).

### Configuration Environment Variables:
- `HUNCHEN3_DEPLOY_DIR`: Root installation directory (default: `/opt/hunchen3`).
- `HUNCHEN3_SERVICE`: Name of the systemd service (default: `hunchen3.service`).
- `HUNCHEN3_SOCKET`: Name of the systemd socket (default: `hunchen3.socket`).
- `HUNCHEN3_HEALTH_URL`: status URL the health gate polls (default: derived from
  the port the socket unit listens on).
- `HUNCHEN3_HEALTH_TIMEOUT`: seconds the gate and the pre-flight wait (default: `20`).
- `HUNCHEN3_PREFLIGHT_PORT`: port for the trial run (default: a free one picked
  at random; the trial never shares the live port).
- `HUNCHEN3_PREFLIGHT=0`: skip the pre-flight. Not recommended — it is the only
  step that keeps a bad image from reaching the symlink.
- `HUNCHEN3_KEEP_RELEASES`: images kept in **total**, the live one included
  (default: `2` — live + its predecessor; floor of 2 while a predecessor exists).
- `HUNCHEN3_IMAGE_GLOB`: which files in `releases/` count as images (default
  `hunchen3-server-*`). A host that embeds the edge names its images after
  itself — deepreed ships `deepreed-server-*` — and without this the live image
  is found but the predecessor is not, so `--previous` has nothing to redeploy.

---

## 4. Remote Swank / SLIME / SLY Debugging

Hunchen3 binaries include a resident Swank listener so you can connect from Emacs or VS Code into a production instance without stopping or restarting it.

### Configuration:
- `SWANK_PORT`: Port to listen on (default: `4005`). Set to `0` to disable Swank.
- `SWANK_INTERFACE`: Interface to bind (default: `127.0.0.1` for local loopback security).
- `SWANK_ENABLE`: Explicitly enable (`1`, `true`) or disable (`0`).

### Connecting from Your Local Machine:
1. Forward the Swank port over SSH:
   ```bash
   ssh -N -L 4005:127.0.0.1:4005 user@your-server-ip
   ```
2. In Emacs:
   - For **SLIME**: `M-x slime-connect` → Host `127.0.0.1`, Port `4005`.
   - For **SLY**: `M-x sly-connect` → Host `127.0.0.1`, Port `4005`.

You now have a full, live REPL connected to the production server. You can inspect variables, trace functions, profile threads, and redefine methods on the fly without interrupting client traffic.
