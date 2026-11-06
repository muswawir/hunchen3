;;;; tls-wire-test.lisp — TLS policy on the wire (todo.txt item 5, part B).
;;;;
;;;; Two halves, and one of them is a finding rather than a feature:
;;;;
;;;;   HSTS works. The header is emitted over real TLS, per site, with the
;;;;   flags the site asked for, and is absent over plaintext, absent when
;;;;   the knob is off, and absent on the ACME challenge path — all checked
;;;;   through a real TLS handshake and a real HTTP reply, not by calling
;;;;   the decision functions directly.
;;;;
;;;;   The VERSION FLOOR does not take effect, and this file says so out
;;;;   loud instead of testing something that merely looks like success.
;;;;   APPLY-TLS-POLICY sets the min/max protocol version on cl+ssl's
;;;;   GLOBAL context, but MAKE-TLS-SERVER-STREAM hands cl+ssl a certificate
;;;;   and key per stream, so libssl builds a per-stream context and the
;;;;   global policy is never consulted. Measured: with min-version 1.3
;;;;   applied, a TLS 1.2 client still completes a handshake. Until the
;;;;   policy is attached to the context the acceptor actually uses, the
;;;;   :tls-min-version/:tls-max-version knobs are decorative and MUST NOT
;;;;   be relied on to keep old clients out.

(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-tls-wire
    :description "TLS policy over real handshakes: HSTS verified, version floor inert.")

(fiveam:in-suite :hunchen3-tls-wire)

;;; ---- fixtures ---------------------------------------------------------

(defparameter *tw-fixtures*
  (merge-pathnames "tests/fixtures/" (asdf:system-source-directory :hunchen3)))

(defun %tw-cert () (namestring (merge-pathnames "rot-a-cert.pem" *tw-fixtures*)))
(defun %tw-key () (namestring (merge-pathnames "rot-a-key.pem" *tw-fixtures*)))

(defun %tw-free-port ()
  (let ((s (usocket:socket-listen "127.0.0.1" 0 :reuse-address t)))
    (unwind-protect (usocket:get-local-port s)
      (usocket:socket-close s))))

(defun %tw-site (&key (max-age nil) include-subdomains preload)
  "A site with a DISTINCTIVE Server header. The header is what proves the
   edge seam ran in the worker thread: Hunchentoot sends its own Server
   header, so merely finding one would pass even if EDGE-APPLY-REQUEST had
   never been reached."
  (make-edge-site :hostname "hsts.test"
                  :server-header "edge-wire-test"
                  :hsts-max-age max-age
                  :hsts-include-subdomains include-subdomains
                  :hsts-preload preload))

(defmacro %tw-with-sites ((sites) &body body)
  "*EDGE-SITES* is a DEFVAR read by the worker thread that serves the
   request, and worker threads do not inherit the test thread's bindings.
   Set it globally and restore it, or the seam would see NIL and every
   HSTS assertion below would pass for the wrong reason."
  `(let ((saved *edge-sites*))
     (unwind-protect
          (progn (setf *edge-sites* ,sites) ,@body)
       (setf *edge-sites* saved))))

(defclass tw-acceptor (h2-ssl-acceptor) ())
(defclass tw-gated-acceptor (hunchen3::hunchen3-tls-acceptor) ())
(defmethod hunchentoot:acceptor-dispatch-request
    ((acceptor tw-gated-acceptor) request)
  "Same seam as tw-acceptor, over the PROD-SHAPE acceptor: gate, admission
   caps and the deadline watchdog are live, which is the whole point — an
   ungated h2-ssl-acceptor never arms an entry, so the watchdog has nothing
   to cut and a stalled handshake holds its worker indefinitely."
  (multiple-value-bind (verdict body) (edge-apply-request request)
    (if (eq verdict :served) body "hello")))

(defclass tw-plain-acceptor (hunchentoot:easy-acceptor) ())

(defmethod hunchentoot:acceptor-dispatch-request
    ((acceptor tw-acceptor) request)
  (multiple-value-bind (verdict body) (edge-apply-request request)
    (if (eq verdict :served) body "hello")))

(defmethod hunchentoot:acceptor-dispatch-request
    ((acceptor tw-plain-acceptor) request)
  (multiple-value-bind (verdict body) (edge-apply-request request)
    (if (eq verdict :served) body "hello")))

(defmacro %tw-with-acceptor ((var class &key (ssl t)) &body body)
  "Start CLASS with the fixture certificate when SSL (the plain acceptor
   takes no :ssl-* initargs)."
  `(let ((,var (make-instance ',class :port (%tw-free-port)
                              :address "127.0.0.1"
                              ,@(when ssl
                                  `(:ssl-certificate-file (%tw-cert)
                                    :ssl-privatekey-file (%tw-key))))))
     (hunchentoot:start ,var)
     (unwind-protect (progn ,@body)
       (hunchentoot:stop ,var))))

;;; ---- request helpers --------------------------------------------------

(defun %tw-headers (port &key (path "/") (scheme "https") (host "hsts.test"))
  "Raw response headers from a real request. SCHEME \"https\" performs a
   real TLS handshake against the fixture certificate."
  (uiop:run-program
   (list "sh" "-c"
         (format nil "timeout 15 curl -sk -D - -o /dev/null -H 'Host: ~a' ~a://127.0.0.1:~d~a"
                 host scheme port path))
   :output :string :error-output nil :ignore-error-status t))

(defun %tw-header (raw name)
  "Case-insensitive header lookup; returns the trimmed value or NIL."
  (let ((want (string-downcase name)))
    (loop for line in (uiop:split-string raw :separator '(#\Return #\Newline))
          for colon = (position #\: line)
          when (and colon
                    (string= want (string-downcase (string-trim '(#\Space) (subseq line 0 colon)))))
            do (return (string-trim '(#\Space #\Tab) (subseq line (1+ colon)))))))

;;; ---- HSTS on the wire -------------------------------------------------

(fiveam:test hsts-is-sent-over-tls
  "A site with :hsts-max-age set emits Strict-Transport-Security on a real
   TLS reply, with includeSubDomains and preload when configured."
  (%tw-with-sites ((list (%tw-site :max-age 31536000
                                   :include-subdomains t
                                   :preload t)))
    (%tw-with-acceptor (acc tw-acceptor)
      (let* ((port (hunchentoot:acceptor-port acc))
             (raw (%tw-headers port))
             (hsts (%tw-header raw "Strict-Transport-Security")))
        ;; The seam really ran in the worker thread; otherwise the header
        ;; assertions below would be testing nothing at all.
        (fiveam:is (string= "edge-wire-test" (%tw-header raw "Server")))
        (fiveam:is (stringp hsts) "HSTS present over TLS: ~a" raw)
        (when hsts
          (fiveam:is (search "max-age=31536000" hsts))
          (fiveam:is (search "includeSubDomains" hsts))
          (fiveam:is (search "preload" hsts)))))))

(fiveam:test hsts-is-not-sent-over-plaintext
  "The same site over plain HTTP: the seam runs (distinctive Server header
   present) and no HSTS is sent, because a plaintext policy is a lie."
  (%tw-with-sites ((list (%tw-site :max-age 31536000)))
    (%tw-with-acceptor (acc tw-plain-acceptor :ssl nil)
      (let* ((raw (%tw-headers (hunchentoot:acceptor-port acc) :scheme "http"))
             (hsts (%tw-header raw "Strict-Transport-Security")))
        (fiveam:is (string= "edge-wire-test" (%tw-header raw "Server")))
        (fiveam:is (null hsts) "no HSTS over plaintext: ~a" raw)))))

(fiveam:test hsts-is-off-by-default
  "Max-age nil (the default) sends no header even over TLS."
  (%tw-with-sites ((list (%tw-site)))
    (%tw-with-acceptor (acc tw-acceptor)
      (let ((raw (%tw-headers (hunchentoot:acceptor-port acc))))
        (fiveam:is (string= "edge-wire-test" (%tw-header raw "Server")))
        (fiveam:is (null (%tw-header raw "Strict-Transport-Security")))))))

(fiveam:test hsts-is-not-sent-on-the-acme-path
  "ACME answers must be exactly the challenge bytes: no edge policy mixed
   into renewal plumbing, even over TLS."
  (%tw-with-sites ((list (%tw-site :max-age 31536000)))
    (%tw-with-acceptor (acc tw-acceptor)
      (let ((raw (%tw-headers (hunchentoot:acceptor-port acc)
                              :path "/.well-known/acme-challenge/sometoken")))
        (fiveam:is (string= "edge-wire-test" (%tw-header raw "Server")))
        (fiveam:is (null (%tw-header raw "Strict-Transport-Security"))
                   "no HSTS on the challenge path: ~a" raw)))))

;;; ---- version floor: the finding --------------------------------------

(fiveam:test tls-version-floor-does-not-reach-the-listener
  "KNOWN DEFECT, pinned rather than hidden.

   APPLY-TLS-POLICY sets libssl's GLOBAL context; MAKE-TLS-SERVER-STREAM
   passes certificate and key per stream, so the handshake uses a
   per-stream context and ignores the global policy. Measured: TLS 1.2
   still serves with min-version 1.3 applied.

   When someone wires the policy to the context the acceptor actually
   uses, THIS TEST MUST FLIP: the TLS 1.2 handshake should then fail.

   Investigation so far, so the next attempt does not repeat it:
   - cl+ssl's WITH-NEW-SSL really does build the handle from
     *SSL-GLOBAL-CONTEXT*, and SNI proves that context is in play (its
     servername callback is installed there and fires), so "the wrong
     context is targeted" is NOT the explanation.
   - APPLY-TLS-POLICY reports success (SSL_CTX_set_min_proto_version
     returns non-zero) and still does not constrain the handshake.
   - Building a separate policy SSL_CTX with MAKE-CONTEXT
     (:min-proto-version 1.3, verify NONE) and binding it around
     MAKE-SSL-SERVER-STREAM with CL+SSL:WITH-GLOBAL-CONTEXT also left
     TLS 1.2 working (measured, then reverted — unverified code does not
     ship). HUNCHEN3's own INITIALIZE-CONNECTION-STREAM method is the one
     that runs, so the binding was on the live path.
   - Next step: compare the SSL_CTX pointer at handshake time
     (SSL_get_SSL_CTX) against the one the policy was applied to, rather
     than reasoning about cl+ssl's wrappers."
  (%tw-with-acceptor (acc tw-acceptor)
    (let ((port (hunchentoot:acceptor-port acc)))
      (fiveam:is (search "SSL-Session"
                         (uiop:run-program
                          (list "sh" "-c"
                                (format nil "timeout 15 openssl s_client -connect 127.0.0.1:~d -tls1_2 </dev/null 2>/dev/null" port))
                          :output :string :error-output nil :ignore-error-status t))
                 "baseline: TLS 1.2 works before any policy")
      (unwind-protect
           (progn
             (apply-tls-policy :min-version +tls-version-1.3+)
             (fiveam:is (search "SSL-Session"
                                (uiop:run-program
                                 (list "sh" "-c"
                                       (format nil "timeout 15 openssl s_client -connect 127.0.0.1:~d -tls1_2 </dev/null 2>/dev/null" port))
                                 :output :string :error-output nil :ignore-error-status t))
                        "DEFECT: TLS 1.2 still handshakes under a 1.3 floor"))
        ;; A leaked floor on the global context would poison every later
        ;; test in this image, so the reset is not optional.
        (reset-tls-policy)))))

;;; ---- burst regression: handshakes keep completing under abort load ----
;;;
;;; 2026-11-06 prod incident: a 45-connection burst coincided with ~15 min
;;; of stalled NEW TLS handshakes (plaintext :80 unaffected, workers idle,
;;; recovered by handoff). Bursts against current code do NOT wedge the
;;; acceptor on either the default or the SNI path — measured, three heavy
;;; rounds — and this test fails loudly if that ever changes. One round
;;; only: the property is "no permanent wedge", not throughput, so a single
;;; burst plus fresh checks on both paths is the whole signal.

(defun %tw-parallel-curls (port n)
  "N parallel complete handshakes against PORT, each bounded client-side.
   The SNI callback sees no name here (curl to an IP sends none), so this
   exercises the default-certificate path; %TW-SNI-CODE below takes the
   servername-callback path."
  (uiop:run-program
   (list "sh" "-c"
         (format nil "seq 1 ~d | xargs -P ~d -I{} curl -m 8 -sk -o /dev/null -H 'Host: hsts.test' https://127.0.0.1:~d/ >/dev/null 2>&1; true" n n port))
   :output nil :error-output nil :ignore-error-status t))

(defun %tw-abort-handshakes (port n)
  "N connections that send 10 garbage bytes mid-handshake then RST.
   This is the dying-client half of the prod burst (client timeouts and
   firewall drops landing mid-ClientHello): the server logs an SSL error
   per one and must keep serving afterwards."
  (let ((threads
          (loop repeat n
                collect (bt:make-thread
                         (lambda ()
                           (ignore-errors
                             (let ((s (usocket:socket-connect "127.0.0.1" port
                                                             :timeout 5)))
                               (ignore-errors
                                 (let ((st (usocket:socket-stream s)))
                                   (write-sequence #(1 2 3 4 5 6 7 8 9 10) st)
                                   (finish-output st)))
                               (ignore-errors (usocket:socket-close s)))))
                         :name "hunchen3/tw-abort"))))
    (dolist (th threads) (ignore-errors (bt:join-thread th)))))

(defun %tw-sni-headers (port host)
  "Full response headers for a handshake carrying SNI HOST (the
   servername-callback path), via --connect-to so curl keeps the name
   while dialing loopback. Asserts on headers, not status: the edge seam
   answers 301 here, and the Server header is this file's proof that a
   complete handshake reached dispatch."
  (uiop:run-program
   (list "sh" "-c"
         (format nil "timeout 15 curl -sk -D - -o /dev/null --connect-to ~a:443:127.0.0.1:~d https://~a/" host port host))
   :output :string :error-output nil :ignore-error-status t))

(fiveam:test tls-burst-does-not-wedge-the-acceptor
  "One 45-handshake burst plus 20 mid-handshake RSTs with an SNI mapping
   live; a fresh handshake must then complete on the default path and on
   the SNI path (the seam's Server header on each). Either stalling fails
   the test."
  (%tw-with-sites ((list (%tw-site)
                         (make-edge-site
                          :hostname "sni.test"
                          :server-header "edge-wire-test"
                          :ssl-certificate-file (%tw-cert)
                          :ssl-privatekey-file (%tw-key))))
    (%tw-with-acceptor (acc tw-acceptor)
      (let ((port (hunchentoot:acceptor-port acc)))
        (fiveam:is (string= "edge-wire-test"
                            (%tw-header (%tw-headers port) "Server"))
                   "baseline handshake serves before the burst")
        (%tw-parallel-curls port 45)
        (%tw-abort-handshakes port 20)
        (fiveam:is (string= "edge-wire-test"
                            (%tw-header (%tw-headers port) "Server"))
                   "fresh default-path handshake completes after the burst")
        (fiveam:is (string= "edge-wire-test" (%tw-header (%tw-sni-headers port "sni.test") "Server"))
                   "fresh SNI-path handshake completes after the burst")))))

;;; ---- handshake deadline: a stalled handshake holds a worker briefly ----
;;;
;;; 2026-11-06 prod incident: new TLS handshakes stalled for ~15 min while
;;; plaintext kept serving. Bursts alone do not wedge current code (the test
;;; above), so this pins the bound that keeps it that way: the gate arms
;;; the head deadline at the FIRST byte — the ClientHello — and the
;;; watchdog cuts the socket even though no HTTP exists yet. A stalled
;;; handshake therefore costs a worker for HEAD-TIMEOUT seconds, never
;;; indefinitely, and the cuts are counted, not silent.
(fiveam:test tls-handshake-trickler-dies-at-the-head-deadline
  "Five connections stall mid-handshake (partial record, then silence).
   A fresh handshake still completes, the watchdog cuts every stalled
   one, and no admission slot leaks."
  (let ((saved *limits-config*))
    (unwind-protect
         (progn
           (limits-configure :enabled t
                             :max-connections 1000 :max-per-ip 0
                             :loopback-exempt nil
                             :first-byte-timeout 2 :head-timeout 3)
           (limits-reset)
           (limits-ensure-watchdog)
           (%tw-with-sites ((list (%tw-site)))
             (%tw-with-acceptor (acc tw-gated-acceptor)
               (let ((port (hunchentoot:acceptor-port acc))
                     (before (getf (limits-stats) :head-timeouts)))
                 (let ((holders
                         (loop repeat 5
                               collect (let ((s (usocket:socket-connect
                                                 "127.0.0.1" port
                                                 :element-type '(unsigned-byte 8))))
                                         ;; A well-formed TLS record header
                                         ;; promising 200 body bytes that
                                         ;; never arrive: the server waits
                                         ;; inside the handshake, not the
                                         ;; HTTP layer.
                                         (write-sequence #(22 3 1 0 200)
                                                         (usocket:socket-stream s))
                                         (finish-output (usocket:socket-stream s))
                                         s))))
                   (fiveam:is (string= "edge-wire-test"
                                       (%tw-header (%tw-headers port) "Server"))
                              "a fresh handshake completes while five are stalled")
                   (sleep 5)
                   (fiveam:is (>= (- (getf (limits-stats) :head-timeouts)
                                      before)
                                   5)
                              "the watchdog cut every stalled handshake")
                   (dolist (s holders)
                     (ignore-errors (usocket:socket-close s)))
                   (sleep 1)
                   (fiveam:is (zerop (getf (limits-stats) :live))
                              "no admission slot leaked")
                   (fiveam:is (string= "edge-wire-test"
                                       (%tw-header (%tw-headers port) "Server"))
                              "a fresh handshake completes after the cuts"))))))
      (setf *limits-config* saved)
      (limits-reset)
      (limits-stop-watchdog))))
