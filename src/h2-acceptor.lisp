;;; h2-acceptor.lisp — Hunchentoot integration (Hunchentoot-only seam).
;;; Two dedicated acceptors: H2C-ACCEPTOR (cleartext, prior knowledge)
;;; and H2-SSL-ACCEPTOR (TLS; ALPN "h2" serves HTTP/2, anything else
;;; falls through to Hunchentoot's HTTP/1.1 loop on the same port).
;;; Single-port H1+h2c upgrade is phase 2 (it needs byte replay).
(in-package #:hunchen3)

(defclass h2-acceptor-mixin ()
  ((h2-enabled :initarg :h2-enabled :accessor h2-enabled-p :initform t)
   (h2-max-streams :initarg :h2-max-streams :reader h2-max-streams
                   :initform 100)
   (h2-pool :initform nil :accessor h2-acceptor-pool))
  (:documentation "Mix into an acceptor to add HTTP/2."))

(defmethod hunchentoot:start :after ((acceptor h2-acceptor-mixin))
  (when (h2-enabled-p acceptor)
    (unless (h2-acceptor-pool acceptor)
      (setf (h2-acceptor-pool acceptor) (make-h2-worker-pool :size 16)))))

(defmethod hunchentoot:stop :before ((acceptor h2-acceptor-mixin) &key soft)
  (declare (ignore soft))
  (when (h2-acceptor-pool acceptor)
    (stop-h2-worker-pool (h2-acceptor-pool acceptor))
    (setf (h2-acceptor-pool acceptor) nil)))

(defclass h2c-acceptor (h2-acceptor-mixin hunchentoot:acceptor)
  ()
  (:documentation "Cleartext HTTP/2 with prior knowledge (RFC 9113 §3.4).
Serve this on its own port; clients must send the connection preface
immediately (curl --http2-prior-knowledge)."))

(defclass h2-ssl-acceptor (h2-acceptor-mixin hunchentoot:ssl-acceptor)
  ((sni-certificates :initarg :sni-certificates
                      :accessor sni-certificates
                      :initform nil
                      :documentation "SNI table: an alist of (HOSTNAME CERT-FILE
KEY-FILE &optional PASSWORD). A ClientHello naming HOSTNAME (compared
case-insensitively) is served CERT-FILE instead of the acceptor's default
certificate. NIL disables SNI entirely: one certificate, no servername
callback, behaviour exactly as before. When NIL, sites in *EDGE-SITES*
carrying :ssl-certificate-file + :ssl-privatekey-file are used instead."))
  (:documentation "TLS acceptor with ALPN. Clients negotiating \"h2\"
get HTTP/2; \"http/1.1\" or no ALPN get Hunchentoot's normal loop."))

(defvar *pending-stream* nil
  "Initialized connection stream stashed for the H1 fallback path.")

(defun %tcp-nodelay (socket)
  "Best-effort TCP_NODELAY on an accepted socket. HTTP/2 writes many
   small frames (HEADERS then DATA in separate flushes); with Nagle
   on, each response stalls ~40 ms against the peer's delayed ACK
   (measured: 53 ms/req sequential vs sub-ms with nodelay)."
  (ignore-errors (setf (usocket:socket-option socket :tcp-nodelay) t)))

(defmethod hunchentoot:process-connection ((acceptor h2c-acceptor) socket)
  (unless (hunchentoot::acceptor-shutdown-p acceptor)
    (guard-connection
     acceptor "h2c connection"
     (lambda ()
       (if (not (h2-enabled-p acceptor))
           (call-next-method)
           (progn (%tcp-nodelay socket)
                  (let* ((raw (hunchentoot::make-socket-stream socket acceptor))
                         (remote (multiple-value-list
                                  (hunchentoot::get-peer-address-and-port socket)))
                         (local (multiple-value-list
                                 (hunchentoot::get-local-address-and-port socket))))
                    (handler-case (serve-h2-connection acceptor socket raw
                                                      remote local)
                      (frame-error (e)
                        (log-connection-error acceptor "h2c connection" e))))))))))

(defmethod hunchentoot::initialize-connection-stream
    ((acceptor h2-ssl-acceptor) stream)
  ;; ONE wrap, deliberately without CALL-NEXT-METHOD.
  ;;
  ;; Hunchentoot's own ssl-acceptor method is the next one in the chain and it
  ;; wraps the stream itself (SSL.LISP: (CALL-NEXT-METHOD ACCEPTOR
  ;; (MAKE-SSL-SERVER-STREAM STREAM ...))). Calling it with an already-wrapped
  ;; stream wrapped a second time: the measurable result was a TLS ClientHello
  ;; handed to the HTTP parser — Hunchentoot logged "Read character #\Nul, but
  ;; expected #\Newline" and curl reported "unexpected eof while reading" for
  ;; every handshake. The base ACCEPTOR method (the one CALL-NEXT-METHOD would
  ;; reach after ssl-acceptor) does nothing, so there is nothing to skip.
  (or *pending-stream*
      (make-tls-server-stream acceptor stream)))

(defvar *alpn-support* :unknown
  "Whether this cl+ssl's MAKE-SSL-SERVER-STREAM takes :ALPN-PROTOCOLS.
   Measured once: cl+ssl-20260101-git does NOT. It signals an unknown-keyword
   error the moment it is called, which is why every TLS handshake used to
   fail with the client reporting an unexpected eof: the server closed the
   connection while the client was still in its ClientHello.
   (No double quotes in this docstring for that exact reason — see AGENTS.md:
   a ps-defun docstring becomes a JS comment, and the reader cares here too.)")

(defun guard-connection (acceptor context thunk)
  "Run THUNK, but never let one connection's failure escape the taskmaster.

   Hunchentoot spawns a thread per connection and does not wrap the call in a
   handler that covers the TLS handshake, so anything signalled here reaches the
   thread's top level: under --disable-debugger that is process exit. Measured,
   not hypothesised: a browser that rejected the local certificate sent alert 46
   and the server was gone — one connection from an internet-facing :443 could
   take the box down. Log it, drop the connection, keep serving."
  ;; HUNCHEN3_DEBUG_CONN=1: a connection-level failure is otherwise a one-line
  ;; warning with no location, which is not enough to tell an interop bug (a
  ;; browser that quits after our first frames) from a client that hung up.
  ;; HANDLER-BIND, not HANDLER-CASE: the stack has to be printed before the
  ;; unwind, or the backtrace is just this function.
  (if (uiop:getenv "HUNCHEN3_DEBUG_CONN")
      (handler-bind ((error
                       (lambda (e)
                         (ignore-errors
                          (format *error-output* "~&hunchen3: ~a: ~a~%~a~%"
                                  context e
                                  (with-output-to-string (s)
                                    (sb-debug:print-backtrace
                                     :stream s :count 40)))
                          (finish-output *error-output*)))))
        (funcall thunk))
      (handler-case
          (funcall thunk)
        (error (e)
          (log-connection-error acceptor context e)
          nil))))

(defun alpn-supported-p ()
  "True when this image can negotiate ALPN on a server stream.

   This used to ask whether MAKE-SSL-SERVER-STREAM takes :ALPN-PROTOCOLS, and
   the answer on every cl+ssl this project has run against is no — a probe that
   describes a limitation rather than testing for the thing we can actually do.
   Server-side ALPN is now installed by us (ALPN.LISP, SSL_CTX_set_alpn_select_cb
   on cl+ssl's global context), so the question is whether that entry point
   exists in this libssl. Calling it is the test; the answer is cached."
  (install-server-alpn))

(defun sni-mapping-for-acceptor (acceptor)
  "The SNI table for ACCEPTOR's next handshake: an alist of
   (DOWNCASED-NAME CERT KEY PASSWORD), or NIL when SNI is off.

   The acceptor's own :SNI-CERTIFICATES wins when present; otherwise the
   live edge config contributes every site carrying a certificate. Either
   way a bad entry never breaks the handshake: unusable entries are left
   out here (logged), and whatever is left is what the servername
   callback may switch to — anything else keeps the default certificate."
  (let ((raw (if (and (typep acceptor 'h2-ssl-acceptor)
                      (sni-certificates acceptor))
                 (loop for entry in (sni-certificates acceptor)
                       collect (destructuring-bind (host cert key &optional password)
                                   entry
                                 (list (sni-normalize-name host) cert key password)))
                 (sni-mapping-from-sites *edge-sites*))))
    (loop for entry in raw
          when (and (plusp (length (first entry)))
                    (second entry) (third entry))
          collect entry)))

(defun make-tls-server-stream (acceptor stream)
  "TLS-wrap STREAM for ACCEPTOR, with ALPN when this libssl allows it.

   The ALPN offer is chosen per connection, not per image: the selector is on
   cl+ssl's GLOBAL context, and *ALPN-PREFERENCE* is bound here, around the
   handshake, so this acceptor decides. An acceptor with H2 disabled offers
   only http/1.1 — a client that then speaks h2 to a connection handled by the
   HTTP/1.1 loop would hang, which is exactly the bug this binding prevents.

   SNI follows the same install-once, per-connection-preference discipline
   (sni.lisp): *SNI-MAPPING* is bound here, and the servername callback is
   installed only when there is a mapping to consult. No mapping means no
   callback and no behaviour change.

   One wrapping call: the previous version piped the wrapped stream into
   CALL-NEXT-METHOD, which reached Hunchentoot's own ssl-acceptor method and
   wrapped it a second time."
  (let ((certificate (hunchentoot:acceptor-ssl-certificate-file acceptor))
        (key (hunchentoot:acceptor-ssl-privatekey-file acceptor))
        (password (hunchentoot:acceptor-ssl-privatekey-password acceptor))
        (*alpn-preference* (if (h2-enabled-p acceptor)
                               '("h2" "http/1.1")
                               '("http/1.1")))
        ;; A broken SNI knob turns SNI off (logged), never TLS: the
        ;; handshake must survive a typo exactly as it survives no knob.
        (*sni-mapping* (handler-case (sni-mapping-for-acceptor acceptor)
                         (error (e)
                           (log-connection-error acceptor "sni mapping" e)
                           nil))))
    (alpn-supported-p)
    ;; The chain has to be on the context BEFORE the handshake binds it; the
    ;; leaf is installed per connection by CL+SSL either way.
    (ensure-default-certificate-chain certificate)
    (when *sni-mapping*
      (when (install-server-sni)
        ;; Bad SNI entries are found here, loudly, while the handshake
        ;; still falls back to the default certificate per connection.
        (handler-case (sni-ensure-mapping *sni-mapping*)
          (error (e)
            (log-connection-error acceptor "sni context" e)))))
    (let ((stream (cl+ssl:make-ssl-server-stream
                   stream :certificate certificate :key key :password password)))
      ;; Hunchentoot closes connections with :ABORT T; see CLEAN-CLOSE-SSL-STREAM.
      (change-class stream 'clean-close-ssl-stream))))

;;; --- closing without truncating -------------------------------------------
;;;
;;; HUNCHENTOOT's PROCESS-CONNECTION ends every connection with
;;; (CLOSE STREAM :ABORT T), and CL+SSL's :ABORT T branch frees the SSL handle
;;; *without* SSL_shutdown. A response delimited by close instead of by a
;;; Content-Length therefore reaches the client truncated: the bytes and the
;;; hop count are right, the close_notify is missing. Measured on the box that
;;; had run nginx: every https www -> apex 301 delivered its 301 and then
;;; failed the read — curl "(56) OpenSSL SSL_read: unexpected eof while
;;; reading", five times out of five — while keep-alive 200s were clean,
;;; because there the client closes first and never sees the server's abort.
;;;
;;; "Abort" means "skip the graceful shutdown"; the only cost of refusing it is
;;; one write to a peer that may already be gone, and CL+SSL raises instead of
;;; hanging when it is. So this class forwards every close as an orderly one
;;; and falls back to the abort it was asked for only if that fails.

(defclass clean-close-ssl-stream (cl+ssl::ssl-server-stream) ()
  (:documentation "An SSL server stream that always sends close_notify."))

(defmethod close ((stream clean-close-ssl-stream) &key abort)
  (declare (ignore abort))
  (handler-case (call-next-method stream :abort nil)
    (error () (call-next-method stream :abort t))))

;;; --- the default certificate's CHAIN --------------------------------------
;;;
;;; CL+SSL's MAKE-SSL-SERVER-STREAM installs the leaf on each SSL object
;;; (INSTALL-KEY-AND-CERT -> SSL_use_certificate_file) and takes no chain
;;; argument at all. A letsencrypt fullchain.pem was therefore served as a lone
;;; leaf: measured on the box that had run nginx, "0 s:CN = deepreed.com" and
;;; no "1 s:" line, and every client answered alert 48 (unknown ca) — while
;;; nginx had sent the chain from that same file. OpenSSL builds the outgoing
;;; chain from the CONTEXT's extra certificates plus the SSL object's leaf, so
;;; the chain belongs on the context WITH-NEW-SSL binds. The SNI path already
;;; did this (SNI-CONTEXT-FOR); this is the same call for the default one.

(defvar *chain-loaded* nil
  "(NAMESTRING . FILE-WRITE-DATE) already loaded into the global context.
   Renewal rewrites the file in place, so the date — not the path — is what
   says the chain changed.")

(defvar *chain-lock* (bt:make-lock "hunchen3-cert-chain"))

(defun ensure-default-certificate-chain (certificate)
  "Load every certificate in CERTIFICATE's PEM into cl+ssl's global context.

   Returns T when a chain is in place. A file that will not load leaves the
   previous behaviour (leaf only) and one log line: this must never be able to
   turn a working handshake into a dead one. The mtime is re-checked on every
   call, because the edge re-reads the certificate per handshake and a renewal
   must be picked up without a restart."
  (when (and certificate (stringp certificate) (plusp (length certificate)))
    (let* ((path (ignore-errors (probe-file certificate)))
           (stamp (and path (ignore-errors
                             (cons (namestring path) (file-write-date path))))))
      (when stamp
        (bt:with-lock-held (*chain-lock*)
          (if (equal stamp *chain-loaded*)
              t
              (let ((rc (ignore-errors
                         (cl+ssl::ssl-ctx-use-certificate-chain-file
                          cl+ssl::*ssl-global-context*
                          (namestring path)))))
                (cond
                  ((eql 1 rc)
                   (setf *chain-loaded* stamp)
                   t)
                  (t
                   (format *error-output*
                           "~&hunchen3: could not load the certificate chain from ~a (~a); serving the leaf alone~%"
                           path rc)
                   nil)))))))))

(defun negotiated-h2-p (ssl-stream)
  (string= (server-alpn-protocol ssl-stream) "h2"))

(defmethod hunchentoot:process-connection :around
    ((acceptor h2-ssl-acceptor) socket)
  (guard-connection
   acceptor "tls connection"
   (lambda ()
     (if (not (h2-enabled-p acceptor))
         (call-next-method)
         (progn (%tcp-nodelay socket)
                (let* ((*pending-stream* nil)
                       ;; Addresses are TCP facts, so read them BEFORE the TLS
                       ;; wrap. Chrome opens a speculative connection and can
                       ;; close it the instant the handshake finishes; asking
                       ;; getpeername afterwards then raises ENOTCONN and the
                       ;; whole connection (with a real request on it) was
                       ;; dropped — measured as a 30 s navigation timeout with
                       ;; no request ever reaching the handler.
                       (remote (ignore-errors
                                (multiple-value-list
                                 (hunchentoot::get-peer-address-and-port socket))))
                       (local (ignore-errors
                               (multiple-value-list
                                (hunchentoot::get-local-address-and-port socket))))
                       (plain (hunchentoot::make-socket-stream socket acceptor))
                       ;; The handshake happens HERE, and this is where a
                       ;; client that dislikes our certificate aborts it.
                       (init (hunchentoot::initialize-connection-stream
                              acceptor plain)))
                  (if (negotiated-h2-p init)
                      (handler-case
                          (serve-h2-connection acceptor socket init remote local)
                        (frame-error (e)
                          (log-connection-error acceptor
                                                "h2 over TLS connection" e)))
                      (let ((*pending-stream* init))
                        (call-next-method)))))))))

(defun advertise-alt-svc (h3-port &optional (proto "h3"))
  "Advertise an HTTP/3 endpoint for discovery (RFC 9110 §10.2.1)."
  (setf (hunchentoot:header-out "Alt-Svc")
        (format nil "~a=\":~a\"" proto h3-port)))

;;; --- Socket Handoff & Linux Systemd Activation Support ---

(defun systemd-listen-fds ()
  "Detects systemd socket activation on Linux.
Returns a list of integer file descriptors passed by systemd, or NIL."
  (let ((listen-pid (uiop:getenv "LISTEN_PID"))
        (listen-fds (uiop:getenv "LISTEN_FDS")))
    (when (and listen-pid listen-fds)
      (let ((my-pid (sb-posix:getpid))
            (pid (parse-integer listen-pid :junk-allowed t))
            (n-fds (parse-integer listen-fds :junk-allowed t)))
        (when (and pid (= pid my-pid) n-fds (plusp n-fds))
          ;; SD_LISTEN_FDS_START is descriptor 3
          (loop for fd from 3 below (+ 3 n-fds) collect fd))))))

(defclass socket-handoff-mixin ()
  ((inherited-socket-fd :initarg :inherited-socket-fd
                        :accessor inherited-socket-fd
                        :initform nil
                        :documentation "File descriptor of pre-bound listening socket."))
  (:documentation "Mix into any Hunchentoot or Hunchen3 acceptor to support
zero-downtime socket handoffs, inherited file descriptors, and systemd socket activation."))

(defmethod hunchentoot:start-listening ((acceptor socket-handoff-mixin))
  (let ((fd (or (inherited-socket-fd acceptor)
                (first (systemd-listen-fds)))))
    (if fd
        (let* ((sock (make-instance 'sb-bsd-sockets:inet-socket :type :stream :descriptor fd))
               (u-sock (make-instance 'usocket:stream-server-usocket
                                      :socket sock
                                      :element-type '(unsigned-byte 8))))
          (setf (hunchentoot::acceptor-listen-socket acceptor) u-sock))
        (call-next-method))))

