;;;; alpn.lisp — server-side ALPN for cl+ssl.
;;;;
;;;; cl+ssl wraps the CLIENT half of ALPN only: MAKE-SSL-CLIENT-STREAM takes
;;;; :ALPN-PROTOCOLS and calls SSL_set_alpn_protos, and
;;;; GET-SELECTED-ALPN-PROTOCOL reads the result. There is no server-side
;;;; selection callback anywhere in the library, so MAKE-SSL-SERVER-STREAM has
;;;; no :ALPN-PROTOCOLS key and a cl+ssl TLS server cannot say "h2" — which
;;;; meant hunchen3's h2-ssl-acceptor served HTTP/1.1 to every client, browser
;;;; or not, because no browser will speak h2 over TLS without ALPN agreeing
;;;; to it first (RFC 9113 §3.1).
;;;;
;;;; The missing half is one OpenSSL entry point:
;;;;
;;;;   void SSL_CTX_set_alpn_select_cb(SSL_CTX *ctx,
;;;;                                   int (*cb)(SSL *, const unsigned char **out,
;;;;                                             unsigned char *outlen,
;;;;                                             const unsigned char *in,
;;;;                                             unsigned int inlen, void *arg),
;;;;                                   void *arg);
;;;;
;;;; The callback receives the client's offer as a length-prefixed list
;;;; ("\2h2\8http/1.1") and must point *out at the chosen entry INSIDE that
;;;; buffer, set *outlen, and return SSL_TLSEXT_ERR_OK. Returning NOACK leaves
;;;; the connection without ALPN, which is what an HTTP/1.1-only acceptor
;;;; wants.
;;;;
;;;; Two details that are easy to get wrong and are load-bearing here:
;;;;
;;;;   * The context is GLOBAL (cl+ssl's WITH-NEW-SSL does SSL_new on
;;;;     *SSL-GLOBAL-CONTEXT*), so the callback is installed once and then
;;;;     applies to every handshake in the image — including acceptors that
;;;;     must NOT negotiate h2. The choice therefore comes from a
;;;;     dynamically-bound *ALPN-PREFERENCE* read inside the callback: the
;;;;     handshake runs on the connection's own thread, inside
;;;;     MAKE-TLS-SERVER-STREAM, so the binding made there is the one visible
;;;;     to the callback. No global "current acceptor" state.
;;;;   * A callback that signals or allocates badly corrupts a handshake in
;;;;     progress, so the body is total: no errors escape (a condition would
;;;;     unwind through OpenSSL's C frames), and it allocates nothing.

(in-package #:hunchen3)

;;; SSL_TLSEXT_ERR_* (ssl.h). OK means "out is set"; NOACK means "no ALPN",
;;; which makes the connection fall back to HTTP/1.1 rather than fail.
(defparameter +tlsext-err-ok+ 0)
(defparameter +tlsext-err-noack+ 3)

(defvar *alpn-preference* '("h2" "http/1.1")
  "Protocols this connection may select, in preference order, bound around
   MAKE-TLS-SERVER-STREAM. Read by the C callback during the handshake.")

(defvar *alpn-installed* nil
  "Set once the selector is on the global SSL_CTX.")

(defun %offer-matches-p (in start len name)
  "True when the client's offer at IN+START, of length LEN, is NAME."
  (and (= len (length name))
       (loop for k below len
             always (= (cffi:mem-aref in :unsigned-char (+ start k))
                       (char-code (char name k))))))

(cffi:defcallback %alpn-select-cb :int
    ((ssl :pointer) (out :pointer) (outlen :pointer)
     (in :pointer) (inlen :unsigned-int) (arg :pointer))
  (declare (ignore ssl arg) (ignorable in inlen))
  (handler-case
      (let ((i 0))
        (loop while (< i inlen)
              do (let ((len (cffi:mem-aref in :unsigned-char i)))
                   (when (plusp len)
                     (let ((start (1+ i)))
                       (dolist (name *alpn-preference*)
                         (when (%offer-matches-p in start len name)
                           ;; *out must point INTO the client's buffer.
                           (setf (cffi:mem-ref out :pointer)
                                 (cffi:inc-pointer in start))
                           (setf (cffi:mem-ref outlen :unsigned-char) len)
                           (return-from %alpn-select-cb +tlsext-err-ok+)))))
                   (setf i (+ i 1 len))))
        +tlsext-err-noack+)
    (error () +tlsext-err-noack+)))

(cffi:defcfun ("SSL_CTX_set_alpn_select_cb" %ssl-ctx-set-alpn-select-cb) :void
  (ctx :pointer)
  (cb :pointer)
  (arg :pointer))

(defun install-server-alpn ()
  "Attach the selector to cl+ssl's global SSL_CTX. Idempotent.

   Returns T when ALPN can be negotiated by servers in this image, NIL when
   this libssl has no SSL_CTX_set_alpn_select_cb (in which case callers fall
   back to HTTP/1.1 exactly as before)."
  (if *alpn-installed*
      t
      (handler-case
          (progn
            ;; The global context is created here if it does not exist yet —
            ;; MAKE-SSL-SERVER-STREAM does the same, but we must have the
            ;; pointer before the first handshake.
            (cl+ssl::ensure-initialized)
            (let ((ctx cl+ssl::*ssl-global-context*))
              (when (or (null ctx) (cffi:null-pointer-p ctx))
                (return-from install-server-alpn nil))
              (%ssl-ctx-set-alpn-select-cb ctx (cffi:callback %alpn-select-cb)
                                           (cffi:null-pointer))
              (setf *alpn-installed* t)))
        (error (e)
          (log-connection-error nil "server ALPN unavailable" e)
          nil))))

(defun server-alpn-protocol (ssl-stream)
  "The protocol the handshake actually chose, or NIL. GET-SELECTED-ALPN-PROTOCOL
   is documented for client streams but reads only the SSL handle, so it works
   on a server stream too."
  (ignore-errors (cl+ssl:get-selected-alpn-protocol ssl-stream)))
