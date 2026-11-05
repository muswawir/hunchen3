;;; server.lisp — Hunchen3 standalone server entry point with Swank support
(in-package #:hunchen3)

(defvar *server-acceptor* nil
  "The globally running acceptor instance.")

(defvar *server-active-workers* 0
  "Count of active worker threads processing requests.")

(defvar *server-active-lock* (bt:make-lock "server-active-workers-lock")
  "Lock protecting *server-active-workers*.")

(defvar *shutdown-requested* nil
  "Set by the SIGTERM handler and read by the drain thread. The handler does
   nothing else: taking *SERVER-ACTIVE-LOCK*, allocating, or writing from a
   signal handler runs in whichever thread was interrupted, and if that thread
   already holds the lock the drain itself deadlocks (then SIGKILL at
   TimeoutStopSec takes every in-flight request with it).")

(defparameter *drain-timeout* 10
  "Wall-clock seconds to wait for in-flight requests on shutdown. Must stay
   under the unit's TimeoutStopSec so the drain reports before SIGKILL.")

(defun drain-timeout-from-env ()
  "HUNCHEN3_DRAIN_TIMEOUT overrides *DRAIN-TIMEOUT* (seconds)."
  (let ((v (uiop:getenv "HUNCHEN3_DRAIN_TIMEOUT")))
    (when (and v (plusp (length v)))
      (let ((n (ignore-errors (parse-integer v :junk-allowed t))))
        (when (and n (plusp n)) (setf *drain-timeout* n))))
    *drain-timeout*))

(defun server-worker-count ()
  (bt:with-lock-held (*server-active-lock*) *server-active-workers*))

(defun request-shutdown (&key (reason "SIGTERM"))
  "Ask the drain thread to stop the server. Safe from a signal handler."
  (setf *shutdown-requested* t)
  reason)

(defun drain-and-exit (acceptor &key (reason "shutdown") (exit t))
  "Halt the accept loop, let in-flight requests finish within *DRAIN-TIMEOUT*,
   and exit. Returns the number of workers still running at the end (0 when the
   drain was clean), so a caller — or a test — can see what actually happened."
  (setf (hunchentoot::acceptor-shutdown-p acceptor) t)
  (format *error-output* "~&[PID ~A] ~a: halting accept loop~%"
          (sb-posix:getpid) reason)
  ;; A. the listener thread leaves its accept loop on its own
  (let* ((taskmaster (hunchentoot::acceptor-taskmaster acceptor))
         (proc (and taskmaster (hunchentoot::acceptor-process taskmaster))))
    (when (and proc (bt:thread-alive-p proc))
      (loop repeat 200 while (bt:thread-alive-p proc) do (sleep 0.01))))
  ;; B. in-flight requests: bounded wall clock, then say what was left
  (let ((deadline (+ (get-internal-real-time)
                     (* *drain-timeout* internal-time-units-per-second))))
    (loop while (and (plusp (server-worker-count))
                     (< (get-internal-real-time) deadline))
          do (sleep 0.02)))
  (let ((left (server-worker-count)))
    (if (zerop left)
        (format *error-output* "~&[PID ~A] drained cleanly~%" (sb-posix:getpid))
        (format *error-output* "~&[PID ~A] drain deadline (~as): ~a request~:p still running~%"
                (sb-posix:getpid) *drain-timeout* left))
    ;; C. release the port and the taskmaster. STOP is called WITHOUT :SOFT:
    ;;    the soft variant waits for ACCEPTOR-REQUESTS-IN-PROGRESS on its own,
    ;;    which would spend a second budget after the one just honoured (a
    ;;    stuck request turned a 1 s drain into a 20 s wait). The listener is
    ;;    still open here, so the wake connection STOP makes succeeds and the
    ;;    journal stays clean; STOP closes the socket itself.
    (ignore-errors (hunchentoot:stop acceptor))
    (when exit
      (sb-ext:exit :code 0))
    left))

(defun start-drain-thread (acceptor &key (exit t))
  "One thread that waits for *SHUTDOWN-REQUESTED* and then drains. The signal
   handler only sets the flag; every lock, allocation and log line happens
   here, in a normal thread context. EXIT is NIL for the test suite, which
   wants the drain without losing the image."
  (bt:make-thread
   (lambda ()
     (loop until *shutdown-requested* do (sleep 0.05))
     (handler-case (drain-and-exit acceptor :reason "SIGTERM" :exit exit)
       (error (e)
         (format *error-output* "~&[PID ~A] drain failed: ~a~%"
                 (sb-posix:getpid) e)
         (when exit
           (sb-ext:exit :code 1)))))
   :name "hunchen3-drain"))

(defclass hunchen3-server-acceptor (socket-handoff-mixin
                                   chunked-normalizing-mixin
                                   h2-acceptor-mixin
                                   hunchentoot:easy-acceptor)
  ()
  (:documentation "The main standalone server acceptor combining socket handoff,
chunk normalization, and HTTP/2."))

(defclass hunchen3-tls-acceptor (h2-ssl-acceptor
                                 hunchen3-server-acceptor
                                 tls-policy-mixin)
  ()
  (:documentation "The TLS edge acceptor: the plain acceptor's dispatch
   (virtual hosting, redirects, ACME, body ceiling, HSTS) over the h2
   acceptor's guarded TLS path, plus the TLS-POLICY-MIXIN knobs (min/max
   version, cipher lists) applied at START.

   Method resolution is deliberate, not accidental: H2-SSL-ACCEPTOR's
   PROCESS-CONNECTION :around runs outermost (guard-connection, TLS
   wrap, ALPN), then HUNCHEN3-SERVER-ACCEPTOR's :around (the admission
   slot), then the H1 loop — with the already-wrapped stream carried
   in *PENDING-STREAM* so the handshake happens exactly once. The
   ACCEPT loop is inherited from the plain acceptor, so gating,
   admission caps and the drain behave identically on :443."))

(defmethod hunchentoot:accept-connections ((acceptor hunchen3-server-acceptor))
  "Accept, gate, admit — in that order, and only then build a thread.

   A connection is a poll slot until its first byte arrives, never a worker
   (limits.lisp explains why this is the difference between standing in
   front of the internet and falling over). PENDING holds the sockets the
   gate is watching; the kernel backlog holds the rest."
  (let ((listener (hunchentoot::acceptor-listen-socket acceptor))
        (pending '()))
    (flet ((handoff (sock)
             (hunchentoot::handle-incoming-connection
              (hunchentoot::acceptor-taskmaster acceptor) sock)))
      (unwind-protect
           (loop
             (when (hunchentoot::acceptor-shutdown-p acceptor)
               (return))
             ;; 1. Whatever spoke since the last tick becomes a worker now.
             (setf pending (limits-gate-pump pending #'handoff))
             ;; 2. Take what the kernel is holding — a bounded batch per tick,
             ;;    so a flood cannot starve the gate above.
             (when (usocket:wait-for-input listener :ready-only t :timeout 0.05)
               ;; Re-poll before each remaining accept: SOCKET-ACCEPT on a
               ;; blocking listener blocks the moment the backlog empties, and
               ;; a loop that blocks there stops gating, stops shedding and
               ;; stops answering status. Readiness, then one accept.
               (loop repeat 32
                     while (usocket:wait-for-input listener :ready-only t :timeout 0)
                     do (unless (hunchentoot::acceptor-shutdown-p acceptor)
                          (let ((client (handler-case
                                            (usocket:socket-accept listener
                                                                   :element-type '(unsigned-byte 8))
                                          (usocket:connection-aborted-error () nil)
                                          (error () nil))))
                            (when client
                              (hunchentoot::set-timeouts client
                                                         (hunchentoot:acceptor-read-timeout acceptor)
                                                         (hunchentoot:acceptor-write-timeout acceptor))
                              (multiple-value-bind (verdict deadline) (limits-admit client)
                                (case verdict
                                  (:ok (push (cons client deadline) pending))
                                  (:bypass (handoff client))
                                  (t (limits-shed acceptor client verdict))))))))))
        ;; Shutdown: nobody is going to speak for these.
        (dolist (entry pending)
          (limits-drop (car entry)))))))

(defmethod hunchentoot:process-connection :around ((acceptor hunchen3-server-acceptor) socket)
  "Bind the connection's socket for the admission layer and give the slot back
   on every way out.

   There is deliberately NO second stream here. An earlier version made one
   with MAKE-SOCKET-STREAM to flush and close in this unwind; that is a second
   buffered fd-stream on the SAME file descriptor as the one Hunchentoot is
   writing to, and closing it discards whatever the other stream still holds
   — measured as an occasional `Connection reset by peer` with an empty reply
   on a fresh acceptor. Hunchentoot's own PROCESS-CONNECTION unwind already
   flushes and closes its stream (see *CLOSE-HUNCHENTOOT-STREAM*), so the only
   thing this method owns is the admission slot."
  (let ((*limits-current-socket* socket))
    (unwind-protect
         (call-next-method)
      ;; Every path out of a connection gives its admission slot back —
      ;; including a worker killed by a deadline, which is why this lives
      ;; in the unwind rather than in a handler.
      (limits-release socket))))

(defun edge-request-https-p (request)
  "Did this request arrive over TLS? The www -> apex redirect keeps the scheme
   the client actually used: a plain-HTTP listener that answers `https://` sends
   the client to a port nothing is listening on (measured: an http request on a
   plain acceptor was answered with https://)."
  ;; The TLS fact lives in tls-policy.lisp; this keeps its name and its
  ;; redirect-scheme audience.
  (request-secure-transport-p request))

(defun http/1-p (request)
  "True for a request whose reply can be written to the connection stream
   directly. HTTP/2 has its own framing (hunchen3's h2 layer), so the body
   ceiling is only enforced where we can answer without reading the body."
  (let ((protocol (hunchentoot:server-protocol request)))
    (or (eq protocol :http/1.1) (eq protocol :http/1.0))))

(defun edge-write-refusal (request status body server-header &optional hsts-value allow)
  "Answer STATUS with BODY on the connection, then hang up.

   Deliberately low-level: SEND-RESPONSE drains the request body first (see the
   call site), which is exactly what an over-ceiling request must not cost us.
   *FINISH-PROCESSING-SOCKET* is what tells Hunchentoot not to reuse the
   connection, so no drain happens on the way out either.

   HSTS-VALUE (a REQUEST-HSTS-VALUE string, or NIL) is emitted as
   Strict-Transport-Security when present: a 413 served over TLS is
   still an HTTPS response, so the edge rule 'every HTTPS answer
   carries HSTS except ACME' holds here too. NIL (plaintext, HSTS
   off, ACME) writes the head exactly as before.

   ALLOW (a string, or NIL) is emitted as an Allow header: RFC 9110
   §15.5.6 requires one on every 405, naming the methods the edge
   does serve."
  ;; *HUNCHENTOOT-STREAM* is a BINARY stream (format and write-char raise a
  ;; type error on it, measured), so the head is built as text and encoded.
  (let* ((stream (and (boundp 'hunchentoot::*hunchentoot-stream*)
                      hunchentoot::*hunchentoot-stream*))
         (body-octets (flexi-streams:string-to-octets body :external-format :utf-8))
         (head (with-output-to-string (out)
                 (flet ((line (fmt &rest args)
                          (apply #'format out fmt args)
                          (write-char #\Return out)
                          (write-char #\Newline out)))
                   (line "HTTP/1.1 ~d ~a" status (hunchentoot:reason-phrase status))
                   (line "Date: ~a" (hunchentoot::rfc-1123-date))
                   (when server-header (line "Server: ~a" server-header))
                   (when hsts-value
                     (line "Strict-Transport-Security: ~a" hsts-value))
                   (when allow
                     (line "Allow: ~a" allow))
                   (line "Content-Type: text/plain; charset=utf-8")
                   (line "Content-Length: ~d" (length body-octets))
                   (line "Connection: close")
                   (write-char #\Return out)
                   (write-char #\Newline out)))))
    (when stream
      (write-sequence (flexi-streams:string-to-octets head :external-format :latin-1)
                      stream)
      (write-sequence body-octets stream)
      (finish-output stream))
    ;; PROCESS-REQUEST's own tail is (UNLESS *HEADERS-SENT* (START-OUTPUT ...)),
    ;; and START-OUTPUT drains the body. Claiming the headers stops that second
    ;; write; without it the refusal was delivered and then the worker blocked
    ;; reading 2048 bytes that were never coming (measured: no EOF for 5 s).
    (when (boundp 'hunchentoot::*headers-sent*)
      (setf hunchentoot::*headers-sent* t))
    (setf hunchentoot::*finish-processing-socket* t)
    (setf (hunchentoot:return-code*) status)
    status))

(defun edge-apply-request (request)
  "Apply the live edge config (edge-config.lisp) to REQUEST.

   Returns (values :SERVED body) when this function answered the request — a
   301, a 413, or an ACME challenge with BODY as its octets — and (values :PASS
   nil) when the request goes on to the handlers. No config configured means
   :PASS without touching the reply: a box without an edge config behaves
   exactly as before.

   The body is a second value rather than a keyword sentinel because an ACME
   challenge is answered here but its bytes still have to reach the client.
   (Measured the hard way: returning the octets from this function made a valid
   challenge look like :PASS, so the 200 was thrown away and the caller's
   dispatcher answered 404 — a renewal would have failed with the certificate
   it was trying to replace.)"
  (let ((sites *edge-sites*))
    (if (null sites)
        :pass
        (let* ((host (hunchentoot:host request))
               ;; nginx's default_server: an unclaimed Host is served by the
               ;; first site rather than by nothing (its branding, its ceiling).
               (site (or (find-edge-site sites host) (first sites))))
          ;; Method gate: TRACE/TRACK/OPTIONS are refused everywhere on
          ;; this edge (no CORS here, no TRACE diagnostics) — 405 with
          ;; Allow (RFC 9110 §15.5.6), decided before ACME, redirects,
          ;; ceilings and handlers. Carries the site's Server branding
          ;; and HSTS like any other answer, through the same refusal
          ;; path as the 413.
          (when (member (hunchentoot:request-method request)
                        '(:trace :track :options))
            (edge-write-refusal request
                                hunchentoot:+http-method-not-allowed+
                                "Method Not Allowed"
                                (edge-site-server-header site)
                                (request-hsts-value site request)
                                "GET, HEAD, POST, PUT, DELETE, PATCH")
            (return-from edge-apply-request (values :served nil)))
          ;; 1.7 Server branding + 2.6 security headers, per RESOLVED site:
          ;; an unclaimed Host is branded by the default site, which is what
          ;; nginx's default_server does, rather than by the library default.
          (setf (hunchentoot:header-out :server)
                (edge-site-server-header site))
          (dolist (h (edge-site-security-headers site))
            (setf (hunchentoot:header-out (car h)) (cdr h)))
          ;; Alt-Svc (RFC 9110 §10.2.1): only over TLS, only for the host
          ;; whose site enabled H3, never on the ACME challenge path. A
          ;; plaintext advertisement is useless (same reasoning as HSTS:
          ;; the challenge that renews the certificate is plain HTTP),
          ;; and the challenge path must stay exactly the token bytes.
          (when (and (edge-request-https-p request)
                     (null (acme-request-token
                            (hunchentoot:script-name request))))
            (let ((alt (alt-svc-for-host sites host)))
              (when alt
                (setf (hunchentoot:header-out "Alt-Svc") alt))))
          ;; HSTS (tls-policy.lisp): secure transport only, never the ACME
          ;; path. MAYBE-APPLY-HSTS decides; an https www -> apex 301 below
          ;; therefore carries HSTS (served over TLS), while the plain-http
          ;; -> https 301 never can (not TLS) and no ACME answer ever does.
          (maybe-apply-hsts site request)
          (let ((target (apex-redirect-target sites host
                                              (hunchentoot:request-uri request)
                                              :https (edge-request-https-p request)))
                (token (acme-request-token (hunchentoot:script-name request))))
            (cond
              ;; 1.8 the ACME http-01 token, served from the site's webroot
              ;; BEFORE any redirect (nginx gives this location ^~ priority):
              ;; a renewal must work over plain :80 while the certificate it
              ;; is replacing is the expired one.
              ((and token (edge-site-acme-root site))
               (let ((bytes (read-acme-challenge (edge-site-acme-root site) token)))
                 (cond
                   (bytes
                    (setf (hunchentoot:content-type*) "text/plain")
                    (setf (hunchentoot:return-code*) hunchentoot:+http-ok+)
                    (values :served bytes))
                   (t
                    (setf (hunchentoot:content-type*) "text/plain")
                    (setf (hunchentoot:return-code*) hunchentoot:+http-not-found+)
                    (values :served "not found")))))
              ;; 1.10b plain http -> https, nginx's `listen 80; return 301`.
              ;; Only for a site that says HTTPS-ONLY, and only when this
              ;; request did not arrive over TLS: the ACME challenge above is
              ;; deliberately exempt, and a TLS request is already there.
              ((and site
                    (edge-site-https-only site)
                    (not (edge-request-https-p request)))
               (hunchentoot:redirect (concatenate 'string "https://"
                                                  (edge-site-apex site)
                                                  (or (hunchentoot:request-uri request)
                                                      "/"))
                                     :code hunchentoot:+http-moved-permanently+)
               (values :served nil))
              ;; 1.10 www -> apex in ONE hop, before any work is done
              (target
               (hunchentoot:redirect target :code hunchentoot:+http-moved-permanently+)
               :served)
              ;; 2.3 body ceiling from the announced length, before reading a
              ;;     single body byte (nginx's client_max_body_size equivalent)
              ;; HEADER-IN* reads the current request; the 2-argument
              ;; HEADER-IN is the request's own header accessor, not a lookup
              ;; 2.3 body ceiling. This branch does NOT use START-OUTPUT:
              ;; Hunchentoot's SEND-RESPONSE calls (RAW-POST-DATA :force-binary t)
              ;; to clear the connection for reuse BEFORE it writes anything, so
              ;; answering through it would read every byte of the body the site
              ;; just refused — a 2048-byte announcement hung the request until
              ;; the body arrived (measured). A refusal that waits for the body
              ;; is not a ceiling. Write the answer to the connection and hang up.
              ((and (http/1-p request)
                    (not (body-length-allowed-p (hunchentoot:header-in* :content-length)
                                                (edge-site-max-body-bytes site))))
               (edge-write-refusal request
                                   hunchentoot:+http-request-entity-too-large+
                                   "Request entity too large"
                                   (edge-site-server-header site)
                                   (request-hsts-value site request))
               :served)
              ;; Static files (todo item 5): GET/HEAD under /static/ from
              ;; the site's docroot, but ONLY when the site opts in
              ;; (:static-enabled T plus :static-root) — and only AFTER the
              ;; redirects and the body ceiling above, so a www or plain-http
              ;; static URL still canonicalises first. Disabled, wrong
              ;; method, wrong prefix, missing file or directory all fall
              ;; through to dispatch exactly as before — enabling nothing
              ;; changes nothing. Traversal and symlink escapes are 403.
              ((static-site-configured-p site)
               (multiple-value-bind (verdict body)
                   (static-apply-request site request)
                 (if (eq verdict :served)
                     (values :served body)
                     (values :pass nil))))
              (t (values :pass nil))))))))

;;; ---------------------------------------------------------------------------
;;; Edge HTTP/3: opt-in UDP/QUIC listeners (todo item 5)
;;;
;;; H3 is OFF by default: no enabled site means no Alt-Svc, no UDP bind,
;;; no thread — byte-for-byte the old behaviour. A site opts in with
;;; :h3-enabled plus :h3-port/:h3-cert-file/:h3-key-file (edge.lisp).
;;;
;;; Two properties, both deliberate:
;;;   LOUD FAILURE   a missing cert/key or an occupied UDP port signals a
;;;                  clear error out of EDGE-H3-START (and eagerly parses
;;;                  both files, so garbage fails at start, not on the
;;;                  first handshake). The h1/h2 edge is untouched: the
;;;                  start/stop hooks below swallow H3 errors after logging
;;;                  them, so H3 misconfiguration may never take the box
;;;                  down. A caller that needs the error (a test, an
;;;                  operator script) calls EDGE-H3-START directly.
;;;   SAME PIPELINE  each listener is served by SERVE-H3-QUIC through the
;;;                  running acceptor's Hunchentoot pipeline
;;;                  (dispatch-h3-stream-streaming), so an H3 request runs
;;;                  the same handlers — and the same edge-apply-request —
;;;                  as h1/h2.

(defvar *edge-h3-listeners* nil
  "Active edge H3 listeners: list of (port listener serve-thread).
   Empty when no site enabled H3, which is the default.")

(defun edge-h3-active-ports ()
  "UDP ports with a live edge H3 listener."
  (mapcar #'first *edge-h3-listeners*))

(defun edge-site-h3-backend (site &key (host "0.0.0.0"))
  "Backend plist for SITE's H3 listener (see quic-backend-listener).
   Signals a clear error when the files are missing or unparseable —
   eagerly, so a bad path fails at start, not on the first handshake."
  (let ((port (edge-site-h3-port site))
        (cert (edge-site-h3-cert-file site))
        (key (edge-site-h3-key-file site)))
    (unless (and (integerp port) (<= 1 port 65535))
      (error "edge H3 for ~a: bad :h3-port ~s (need 1-65535)"
             (edge-site-hostname site) port))
    (unless (and cert (probe-file cert))
      (error "edge H3 for ~a: cert file not found: ~a"
             (edge-site-hostname site) cert))
    (unless (and key (probe-file key))
      (error "edge H3 for ~a: key file not found: ~a"
             (edge-site-hostname site) key))
    ;; Parse both NOW: a garbage file must fail at start, not when the
    ;; first client arrives (quic-backend-listener would signal there).
    (handler-case
        (progn (load-rsa-private-key key)
               ;; Reading is not parsing: READ-DER-OR-PEM-FILE returns the
               ;; bytes of any file at all (tests/fixtures/garbage.pem
               ;; included) without complaint. CERT-SPKI-RSA actually parses
               ;; it, so a certificate the listener cannot use fails HERE, at
               ;; start, rather than on the first client handshake.
               (cert-spki-rsa (read-der-or-pem-file cert)))
      (error (e)
        (error "edge H3 for ~a: cannot read cert/key (~a, ~a): ~a"
               (edge-site-hostname site) cert key e)))
    (list :rsa-key-path key :cert-path cert :host host :port port)))

(defun %edge-h3-serve-thread (acceptor listener port)
  "SERVE-H3-QUIC with the two obligations of a background serve thread:
   a closed listener is a CLEAN exit, and nothing else escapes.

   Both matter. QUIC-LISTENER-CLOSE makes the blocked QUIC-ACCEPT signal
   QUIC-CONN-ERROR (\"listener closed\") — that is how a stopped listener is
   supposed to end, not a fault. And an unhandled condition in a serve
   thread terminates the image under --disable-debugger: measured, a plain
   (serve-h3-quic …) thread turned EDGE-H3-STOP into a dead process. H3 is
   an optional feature; its teardown, or a hostile H3 client, may never
   take the h1/h2 edge down with it."
  (handler-case
      (serve-h3-quic acceptor listener)
    (quic-conn-error (e)
      (format *error-output* "~&[edge-h3] port ~a serve loop ended: ~a~%"
              port e))
    (error (e)
      (format *error-output*
              "~&[edge-h3] port ~a serve loop failed (edge unaffected): ~a~%"
              port e)))
  nil)

(defun edge-h3-start (&key (sites *edge-sites*) (acceptor *server-acceptor*)
                        (host "0.0.0.0"))
  "Start a UDP/QUIC listener for every H3-enabled site in SITES, served
   through ACCEPTOR's Hunchentoot pipeline. Returns the listener records.
   No enabled site: returns NIL having done nothing (no bind, no thread).
   Signals a clear error on the first failure AFTER closing anything this
   call already started, so there is never a half-started set. The h1/h2
   edge is not touched either way — callers that must keep serving wrap
   this in HANDLER-CASE (the acceptor start hook below does)."
  (let ((enabled (remove-if-not #'edge-site-h3-enabled sites)))
    (when (null enabled)
      (return-from edge-h3-start nil))
    ;; One UDP port serves one certificate: two sites claiming one port is
    ;; a config error, reported here rather than as a confusing bind clash.
    (let ((ports (mapcar #'edge-site-h3-port enabled)))
      (dolist (site enabled)
        (when (> (count (edge-site-h3-port site) ports) 1)
          (error "edge H3: UDP port ~a claimed by more than one site (~{~a~^, ~}); one port serves one certificate"
                 (edge-site-h3-port site)
                 (mapcar #'edge-site-hostname enabled)))))
    (let ((started nil))
      (handler-case
          (dolist (site enabled)
            (let ((port (edge-site-h3-port site)))
              (unless (assoc port *edge-h3-listeners*)
                (let* ((backend (edge-site-h3-backend site :host host))
                       (listener (quic-backend-listener backend))
                       (thread (bt:make-thread
                                (lambda ()
                                  (%edge-h3-serve-thread acceptor listener port))
                                :name "hunchen3/edge-h3-serve")))
                  (push (list port listener thread) *edge-h3-listeners*)
                  (push (list port listener thread) started)
                  (format *error-output*
                          "~&[edge-h3] listening UDP ~a:~a for ~a~%"
                          host port (edge-site-hostname site))))))
        (error (e)
          ;; No half-started set: close what THIS call opened, then report.
          ;; (Ports already live before this call are left alone.)
          (dolist (rec started)
            (ignore-errors (quic-listener-close (second rec))))
          (setf *edge-h3-listeners*
                (set-difference *edge-h3-listeners* started :test #'equal))
          (error e)))
      *edge-h3-listeners*)))

(defun edge-h3-stop ()
  "Close every edge H3 listener and forget it. The serve threads exit on
   their own: QUIC-LISTENER-CLOSE makes the blocked QUIC-ACCEPT signal,
   which ends SERVE-H3-QUIC. Returns the number of listeners closed."
  (let ((n 0))
    (dolist (rec *edge-h3-listeners*)
      (ignore-errors (quic-listener-close (second rec)))
      (incf n))
    (setf *edge-h3-listeners* nil)
    n))

(defmethod hunchentoot:start :after ((acceptor hunchen3-server-acceptor))
  "Bring up the opt-in H3 listeners after the TCP port is bound. A bad
   H3 config is LOUD (logged) but never prevents the h1/h2 edge from
   serving — the failure is contained here, not in the accept loop."
  (handler-case (edge-h3-start :acceptor acceptor)
    (error (e)
      (format *error-output* "~&[edge-h3] not started (h1/h2 unaffected): ~a~%" e))))

(defmethod hunchentoot:stop :before ((acceptor hunchen3-server-acceptor) &key soft)
  (declare (ignore soft))
  (ignore-errors (edge-h3-stop)))

(defmethod hunchentoot:process-request :around ((request hunchentoot:request))
  "The request head has been parsed, so the head deadline has done its job.
   Disarming here is what keeps an SSE stream or a long-lived h2 connection
   from being cut for being quiet: only the HEAD is ever timed.

   When the head announces a body and HUNCHEN3_BODY_TIMEOUT is set, the
   guard also arms the body progress deadline and the body drains through
   a progress-tracking stream (see LIMITS-CALL-WITH-BODY-GUARD): a body
   that makes no progress is cut with a 408 that closes the connection,
   while a slow-but-moving upload and a bodyless SSE stream are untouched.

   The edge config is NOT applied here: PROCESS-REQUEST's own body binds
   *REQUEST*, *REPLY* and *HEADERS-SENT*, so an :around method outside it sees
   them unbound. The seam is ACCEPTOR-DISPATCH-REQUEST, one level in."
  (if (typep (hunchentoot:request-acceptor request) 'hunchen3-server-acceptor)
      (limits-call-with-body-guard request (lambda () (call-next-method)))
      (call-next-method)))

(defmethod hunchentoot:acceptor-dispatch-request :around
    ((acceptor hunchen3-server-acceptor) (request hunchentoot:request))
  "Apply the live edge config before any handler can see the request. Runs
   inside the per-request dynamic environment, so the reply and header
   machinery is bound and a 301/413 written here is a complete answer."
  (multiple-value-bind (verdict body) (edge-apply-request request)
    (if (eq verdict :served)
        body                              ; the reply is decided; BODY may be nil
        ;; 1.13 gzip: headers are still open here (Hunchentoot sends them after
        ;; the dispatcher returns), so the body can be replaced and marked.
        (maybe-gzip request (call-next-method)))))

(defmethod hunchentoot::create-request-handler-thread :around ((taskmaster hunchentoot:one-thread-per-connection-taskmaster) socket)
  (bt:with-lock-held (*server-active-lock*)
    (incf *server-active-workers*))
  (handler-case
      (hunchentoot::start-thread
       taskmaster
       (lambda ()
         (unwind-protect
              (hunchentoot::handle-incoming-connection% taskmaster socket)
           (bt:with-lock-held (*server-active-lock*)
             (decf *server-active-workers*))))
       :name (format nil "hunchen3-worker-~A" (sb-posix:getpid)))
    (error (e)
      (bt:with-lock-held (*server-active-lock*)
        (decf *server-active-workers*))
      (error e))))

;;; ---------------------------------------------------------------------------
;;; Swank remote debugging support
;;; ---------------------------------------------------------------------------

(defun start-swank-server (&key (port 4005) (interface "127.0.0.1"))
  "Starts a Swank server if the system or env requests it."
  (let* ((swank-port-str (or (uiop:getenv "SWANK_PORT") (write-to-string port)))
         (swank-port (parse-integer swank-port-str :junk-allowed t))
         (swank-interface (or (uiop:getenv "SWANK_INTERFACE") interface)))
    (when (and swank-port (plusp swank-port))
      (format *error-output* "~&[Swank] Starting Swank server on ~A:~A...~%" swank-interface swank-port)
      (handler-case
          (progn
            (asdf:load-system :swank :verbose nil)
            (let ((create-server (find-symbol "CREATE-SERVER" :swank)))
              (when create-server
                (funcall create-server
                         :port swank-port
                         :interface swank-interface
                         :dont-close t)
                (format *error-output* "~&[Swank] Swank server is active on ~A:~A. Connect with slime-connect or sly-connect.~%"
                        swank-interface swank-port))))
        (error (c)
          (format *error-output* "~&[Swank] Warning: Failed to start Swank server: ~A~%" c))))))

;;; ---------------------------------------------------------------------------
;;; Default Health / Status Handler
;;; ---------------------------------------------------------------------------

(hunchentoot:define-easy-handler (hunchen3-status :uri "/hunchen3/status") ()
  "Liveness plus what the admission layer is doing: LIVE is everything
   admitted and not yet closed (gated + working), SHED counts the 503s, and
   the two timeout counters are the slow traffic the gate and the watchdog
   threw away instead of parking in a thread."
  (setf (hunchentoot:content-type*) "text/plain")
  (let ((st (limits-stats)))
    (format nil "PID=~A WORKERS=~A LIVE=~A SHED=~A GATE-TIMEOUTS=~A HEAD-TIMEOUTS=~A BODY-TIMEOUTS=~A ~A ARCH=~A LISP=~A~%"
            (sb-posix:getpid)
            *server-active-workers*
            (getf st :live)
            (getf st :shed)
            (getf st :gate-timeouts)
            (getf st :head-timeouts)
            (getf st :body-timeouts)
            (edge-status-line)
            (machine-type)
            (lisp-implementation-type))))

;;; ---------------------------------------------------------------------------
;;; Main Entry Point
;;; ---------------------------------------------------------------------------

(defun swank-wanted-p (enable-swank)
  "Is Swank wanted? ENABLE-SWANK is the caller's word and wins, except that
   HUNCHEN3_SWANK=0 is an explicit opt-out for a process that must not bind the
   Swank port — hunchen3-upgrade's pre-flight image runs next to the live one,
   which already holds it. (SWANK_ENABLE remains the older opt-in spelling.)"
  (cond
    ((equal (uiop:getenv "HUNCHEN3_SWANK") "0") nil)
    (enable-swank t)
    (t (not (null (member (uiop:getenv "SWANK_ENABLE") '("1" "true" "yes")
                          :test #'string-equal))))))

(defun start-hunchen3-server (&key (port 8080) (enable-swank t))
  "Main startup function for running Hunchen3 in standalone or daemon mode."
  ;; 1. Check if Swank requested (via param, HUNCHEN3_SWANK=0, or SWANK_ENABLE)
  (when (swank-wanted-p enable-swank)
    (start-swank-server))

  ;; 1a. Edge config (HUNCHEN3_EDGE_CONF) and its SIGHUP reload. Loaded
  ;;     BEFORE the acceptor so the first request already sees the sites, and
  ;;     fatal at boot when an operator supplied a file that will not load.
  (edge-config-init)
  (enable-reload-signal)
  (start-reload-thread)

  ;; 1b. Admission policy + the deadline watchdog. In front of the accept
  ;;     loop on purpose: a socket is gated and capped before it is a thread.
  (limits-configure-from-env)
  (limits-ensure-watchdog)

  ;; 2. Determine listen port / descriptor
  (let* ((env-port (uiop:getenv "HUNCHEN3_PORT"))
         (listen-port (or (and env-port (parse-integer env-port :junk-allowed t))
                          port))
         (acceptor (make-instance 'hunchen3-server-acceptor
                                  :port (or listen-port 0))))
    (setf *server-acceptor* acceptor)
    (hunchentoot:start acceptor)
    (format t "~&Hunchen3 server running (PID ~A, Port ~A, Systemd-FD ~S)~%"
            (sb-posix:getpid)
            (hunchentoot:acceptor-port acceptor)
            (systemd-listen-fds))
    (finish-output)

    ;; 3. SIGTERM: raise a flag, and let the drain thread do the work.
    ;;    Nothing here can block: a handler that waits on a lock held by the
    ;;    interrupted thread never returns, and SIGKILL at TimeoutStopSec then
    ;;    kills every request still in flight.
    (drain-timeout-from-env)
    (setf *shutdown-requested* nil)
    (sb-sys:enable-interrupt
     sb-unix:sigterm
     (lambda (sig code scp)
       (declare (ignore sig code scp))
       (setf *shutdown-requested* t)))
    (start-drain-thread acceptor)

    acceptor))

(defun toplevel ()
  "Image toplevel function invoked directly when running standalone executable."
  (start-hunchen3-server)
  ;; Sleep foreground thread to keep image alive
  (loop (sleep 3600)))
