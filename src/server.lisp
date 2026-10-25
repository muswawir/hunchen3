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

(defun edge-write-refusal (request status body server-header &optional hsts-value)
  "Answer STATUS with BODY on the connection, then hang up.

   Deliberately low-level: SEND-RESPONSE drains the request body first (see the
   call site), which is exactly what an over-ceiling request must not cost us.
   *FINISH-PROCESSING-SOCKET* is what tells Hunchentoot not to reuse the
   connection, so no drain happens on the way out either.

   HSTS-VALUE (a REQUEST-HSTS-VALUE string, or NIL) is emitted as
   Strict-Transport-Security when present: a 413 served over TLS is
   still an HTTPS response, so the edge rule 'every HTTPS answer
   carries HSTS except ACME' holds here too. NIL (plaintext, HSTS
   off, ACME) writes the head exactly as before."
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
          ;; 1.7 Server branding + 2.6 security headers, per RESOLVED site:
          ;; an unclaimed Host is branded by the default site, which is what
          ;; nginx's default_server does, rather than by the library default.
          (setf (hunchentoot:header-out :server)
                (edge-site-server-header site))
          (dolist (h (edge-site-security-headers site))
            (setf (hunchentoot:header-out (car h)) (cdr h)))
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
              (t (values :pass nil))))))))

(defmethod hunchentoot:process-request :around ((request hunchentoot:request))
  "The request head has been parsed, so the head deadline has done its job.
   Disarming here is what keeps an SSE stream or a long-lived h2 connection
   from being cut for being quiet: only the HEAD is ever timed.

   The edge config is NOT applied here: PROCESS-REQUEST's own body binds
   *REQUEST*, *REPLY* and *HEADERS-SENT*, so an :around method outside it sees
   them unbound. The seam is ACCEPTOR-DISPATCH-REQUEST, one level in."
  (when (typep (hunchentoot:request-acceptor request) 'hunchen3-server-acceptor)
    (limits-disarm *limits-current-socket*))
  (call-next-method))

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
    (format nil "PID=~A WORKERS=~A LIVE=~A SHED=~A GATE-TIMEOUTS=~A HEAD-TIMEOUTS=~A ~A ARCH=~A LISP=~A~%"
            (sb-posix:getpid)
            *server-active-workers*
            (getf st :live)
            (getf st :shed)
            (getf st :gate-timeouts)
            (getf st :head-timeouts)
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
