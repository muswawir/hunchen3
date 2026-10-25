# Hot TLS rotation (`cert-rotate.lisp`)

Zero-downtime certificate swaps with no restart and no connection
draining, closing nginx gap 1.2 ("reload certs without dropping
connections").

## Why no restart is needed

On SBCL, Hunchentoot's `ssl-acceptor` does not hold one long-lived
SSL context: cl+ssl's `MAKE-SSL-SERVER-STREAM` re-reads the
certificate and key PEM files on **every** handshake (see
`INSTALL-KEY-AND-CERT`). So rotating the files on disk is
sufficient — new handshakes pick up the new pair automatically,
and established connections keep their own SSL* objects and are
unaffected. The acceptor, the listeners, and every in-flight
request stay exactly where they are.

The real gap is doing the file swap safely. Two failure modes:

1. A **half-written PEM** read mid-handshake fails that handshake.
2. A **key that doesn't match the cert** breaks every new
   connection until someone notices.

`rotate-ssl-files` closes both.

## How it works

```
staged pair ──copy──▶ live dir (.rotate-cert-<tag>.pem / .rotate-key-<tag>.pem)
                        │ validate (openssl): parseable X.509, not
                        │ expired, key matches cert
                        ▼ pass                ▼ fail: CERT-ERROR,
                  RENAME over live            live files untouched
                  cert/key (atomic:
                  same directory)
```

Concretely, `rotate-ssl-files` (live-cert live-key staged-cert
staged-key):

1. Refuses unless cert and key live in the same directory
   (otherwise `rename` can't be atomic).
2. Copies the staged pair into the live directory under unique
   dot-file names, so validation runs on the exact bytes that
   will go live.
3. Validates via `validate-pem-pair`: file presence, parseable
   X.509 (`openssl x509`), not expired, private key parses, and
   public key matches the private key. Returns
   `(values subject fingerprint not-after)`.
4. On success, `rename-file`s both over the live paths
   (atomic on the same filesystem) and returns the new cert's
   subject/fingerprint/not-after. Temp files are always cleaned
   up (`unwind-protect`).
5. On validation failure it signals `cert-error` (readable via
   `cert-error-message`) *before touching the live files*.

`*openssl-binary*` names the openssl used for validation
(default `"openssl"`; override per call with `:openssl-binary`).

## API reference

- `validate-pem-pair cert-path key-path &key openssl-binary` →
  `(values subject fingerprint not-after)`; signals `cert-error`
  with specifics (missing file, unparseable cert, expired cert,
  bad key, key/cert mismatch).
- `rotate-ssl-files live-cert live-key staged-cert staged-key
  &key openssl-binary` → same three values for the installed
  cert; atomic install, or `cert-error` with live files
  untouched.
- `cert-error` / `cert-error-message`, `*openssl-binary*`,
  plus the internal `stage-into-dir` helper.

## Operational notes

- Keep cert and key in the **same directory** or rotation is
  refused (atomicity requirement, enforced, not documented-hope).
- Concurrent rotators are safe: unique temp names per call,
  last-writer-wins, and the live pair always validates (covered
  by the racing-rotators stress test).
- Concurrent readers (validators, handshakes) can never observe
  a half-written pair: the only mutation of the live paths is an
  atomic rename (covered by the concurrent-validator stress
  test).
- The live-TLS stress test proves the no-restart claim
  end-to-end (see [testing.md](testing.md)): real handshakes
  through rotations, with fingerprint comparison before/after.
- Fixtures live in `tests/fixtures/` (`rot-a/b` pairs plus a
  `garbage.pem` negative). The expired-certificate branch is
  exercised via openssl's `-checkend` (no faketime available to
  mint an expired fixture).

## What the swap guarantees, precisely

`rotate-ssl-files` installs a validated pair with **two** `rename(2)` calls
(certificate, then key). Each rename is atomic, so no reader ever sees a
half-written file. The two renames are not atomic *together*: a reader that
opens the certificate path and then the key path across the swap can pair one
generation's certificate with the other's key for the microseconds in
between. A validator hammering both paths during 20 rotations hits that
window rarely, and a suite retries once on a mismatch so that only a mismatch
that *persists* (the real failure: a corrupt or truncated file) counts.

A caller that must never observe a mixed pair should keep certificate and key
in a single combined PEM — `cl+ssl` accepts that — and rotate that one file,
which is a single atomic rename.
