;;;; sni.lisp — server-side SNI (Server Name Indication) for cl+ssl.
;;;;
;;;; cl+ssl wraps the CLIENT half of SNI only: MAKE-SSL-CLIENT-STREAM takes
;;;; :HOSTNAME and calls SSL_set_tlsext_host_name, but MAKE-SSL-SERVER-STREAM
;;;; has no servername callback — one acceptor holds one certificate, and a
;;;; ClientHello naming another hostname still gets the default certificate.
;;;; That is nginx-h.txt gap 1.3: two hostnames with their own TLS need one
;;;; port to serve two certificates, chosen before the Host header is read.
;;;;
;;;; The missing half is one OpenSSL entry point, installed on cl+ssl's
;;;; global context exactly like the ALPN selector (alpn.lisp):
;;;;
;;;;   int (*cb)(SSL *ssl, int *ad, void *arg)   via SSL_CTX_callback_ctrl
;;;;                                             (cmd 53, SET_TLSEXT_SERVERNAME_CB)
;;;;
;;;; In the C spelling this is SSL_CTX_set_tlsext_servername_callback, but
;;;; that name is a macro for SSL_CTX_callback_ctrl in ssl.h — there is no
;;;; such symbol in libssl to bind, so this file binds the ctrl function it
;;;; expands to. The two entry points the callback itself needs ARE real
;;;; exported symbols and are bound directly:
;;;;
;;;;   const char *SSL_get_servername(const SSL *s, int type)  (type 0 = host_name)
;;;;   SSL_CTX *SSL_set_SSL_CTX(SSL *ssl, SSL_CTX *ctx)        (switches the
;;;;        connection to the per-hostname context; the new context's
;;;;        certificate replaces the default one already loaded on the
;;;;        handle by INSTALL-KEY-AND-CERT)
;;;;
;;;; The callback returns SSL_TLSEXT_ERR_OK after switching, and
;;;; SSL_TLSEXT_ERR_NOACK when there is nothing to switch to — no name
;;;; offered, an unknown name, or anything unusable — so the handshake
;;;; continues with the default certificate rather than failing.
;;;;
;;;; Three details that are load-bearing, same discipline as alpn.lisp:
;;;;
;;;;   * The context is GLOBAL (cl+ssl's WITH-NEW-SSL does SSL_new on
;;;;     *SSL-GLOBAL-CONTEXT*), so the callback is installed once and the
;;;;     mapping comes from the dynamically-bound *SNI-MAPPING*, read inside
;;;;     the callback: the handshake runs on the connection's own thread,
;;;;     inside MAKE-TLS-SERVER-STREAM, so the binding made there is the one
;;;;     visible to the callback. No global "current acceptor" state. With no
;;;;     mapping bound (SNI disabled) the callback is never installed at
;;;;     all, and behaviour is exactly as before.
;;;;   * A callback that signals past its own frame corrupts a handshake in
;;;;     progress — measured on the h2 path as a client rejecting our
;;;;     certificate taking the whole image down. The body is total: every
;;;;     error degrades to "no override, serve the default certificate",
;;;;     never to a signal, and the SNI value is copied with a hard bound
;;;;     (a garbage or oversized name gets the default, not a crash).
;;;;   * One SSL_CTX per certificate, built through cl+ssl:MAKE-CONTEXT and
;;;;     cached in *SNI-CONTEXT-CACHE*. The callback path itself does file
;;;;     I/O at most once per distinct hostname; every later connection is
;;;;     a lock-protected hash hit. The cache pins the certificate bytes, so
;;;;     a rotated SNI file needs SNI-CLEAR-CONTEXT-CACHE before new
;;;;     handshakes pick it up (established connections keep their own SSL*
;;;;     objects either way, exactly like the default-cert rotation story
;;;;     in cert-rotate.lisp).
(in-package #:hunchen3)

;;; tls1.h values. The ERR codes live in alpn.lisp (+TLSEXT-ERR-OK+ /
;;; +TLSEXT-ERR-NOACK+); only the SNI-specific numbers are defined here.
(defconstant +sni-host-name-type+ 0
  "TLSEXT_NAMETYPE_host_name: the name-type SSL_GET_SERVERNAME is asked for.")

(defconstant +ssl-ctrl-set-tlsext-servername-cb+ 53
  "SSL_CTRL_SET_TLSEXT_SERVERNAME_CB. SSL_CTX_set_tlsext_servername_callback
   is a macro for SSL_CTX_callback_ctrl with this command, so this is the
   number the install goes through.")

(defconstant +sni-max-name-bytes+ 256
  "Hard bound on the SNI value copied out of the ClientHello. DNS names top
   out at 253 bytes; anything longer (or unterminated within the bound) is
   treated as unknown and gets the default certificate.")

(defvar *sni-mapping* nil
  "The per-connection SNI table: an alist of (DOWNCASED-NAME CERT KEY
   PASSWORD), bound around MAKE-TLS-SERVER-STREAM. Read by the C callback
   during the handshake. NIL means SNI is off for this connection.")

(defvar *sni-installed* nil
  "Set once the servername callback is on cl+ssl's SSL_CTX.")

(defvar *sni-context-cache* (make-hash-table :test #'equal)
  "Built SSL_CTX pointers keyed by (CERT KEY PASSWORD) namestring lists.")

(defvar *sni-cache-lock* (bt:make-lock "hunchen3-sni-cache")
  "Guards *SNI-CONTEXT-CACHE*. The callback runs on connection threads.")

(cffi:defcfun ("SSL_get_servername" %ssl-get-servername) :pointer
  (ssl :pointer)
  (type :int))

(cffi:defcfun ("SSL_set_SSL_CTX" %ssl-set-ssl-ctx) :pointer
  (ssl :pointer)
  (ctx :pointer))

(cffi:defcfun ("SSL_CTX_callback_ctrl" %ssl-ctx-callback-ctrl) :long
  (ctx :pointer)
  (cmd :int)
  (cb :pointer))

(defun sni-normalize-name (name)
  "Downcase NAME and strip one trailing dot (the FQDN form). Returns \"\" for
   nil. Used on both sides of the comparison so the lookup is exact."
  (if (or (null name) (zerop (length name)))
      ""
      (let ((end (length name)))
        (when (and (> end 0) (char= (char name (1- end)) #\.))
          (decf end))
        (string-downcase (if (= end (length name)) name (subseq name 0 end))))))

(defun %sni-requested-name (ssl)
  "The hostname the client offered, normalized, or NIL when there is none
   or it is unusable. Bounded: no NUL within +SNI-MAX-NAME-BYTES+ means an
   oversized value, which is rejected rather than copied."
  (let ((ptr (ignore-errors (%ssl-get-servername ssl +sni-host-name-type+))))
    (when (and ptr (not (cffi:null-pointer-p ptr)))
      (let ((len 0))
        (loop while (and (< len +sni-max-name-bytes+)
                        (not (zerop (cffi:mem-aref ptr :unsigned-char len))))
              do (incf len))
        ;; LEN < bound means the loop stopped at a NUL: terminated in
        ;; bounds. LEN = bound means unterminated: oversized, reject.
        (when (and (< len +sni-max-name-bytes+) (plusp len))
          (let ((raw (make-string len)))
            (dotimes (i len)
              (setf (char raw i)
                    (code-char (cffi:mem-aref ptr :unsigned-char i))))
            (let ((name (sni-normalize-name raw)))
              (and (plusp (length name)) name))))))))

(defun sni-context-for (cert key &optional password)
  "The cached SSL_CTX serving CERT/KEY, building it once through
   cl+ssl:MAKE-CONTEXT. Signals on bad files (callers outside the C
   callback decide how loud that is); a half-built context is freed,
   never cached."
  (let ((ckey (list (namestring cert) (namestring key) password)))
    (bt:with-lock-held (*sni-cache-lock*)
      (or (gethash ckey *sni-context-cache*)
          (let ((ctx (cl+ssl:make-context
                      :verify-mode cl+ssl:+ssl-verify-none+
                      :verify-location nil)))
            (unwind-protect
                 (progn
                   (unless (eql 1 (cl+ssl::ssl-ctx-use-certificate-chain-file
                                   ctx (namestring cert)))
                     (error "SNI: cannot load certificate ~a" cert))
                   (unless (eql 1 (cl+ssl::ssl-ctx-use-privatekey-file
                                   ctx (namestring key)
                                   cl+ssl::+ssl-filetype-pem+))
                     (error "SNI: cannot load private key ~a" key))
                   (setf (gethash ckey *sni-context-cache*) ctx)
                   ctx)
              ;; A failed load must not leak the context or poison
              ;; the cache: the next connection retries from scratch.
              (unless (gethash ckey *sni-context-cache*)
                (ignore-errors (cl+ssl:ssl-ctx-free ctx)))))))))

(defun sni-clear-context-cache ()
  "Forget every cached SNI context (frees them; live connections hold
   their own references). Call after rotating an SNI certificate file
   so new handshakes serve the new bytes — the SNI analogue of the
   no-restart rotation in cert-rotate.lisp, which needs no such call
   because the default cert is re-read per handshake."
  (bt:with-lock-held (*sni-cache-lock*)
    (maphash (lambda (key ctx)
               (declare (ignore key))
               (ignore-errors (cl+ssl:ssl-ctx-free ctx)))
             *sni-context-cache*)
    (clrhash *sni-context-cache*))
  nil)

(defun sni-ensure-mapping (mapping)
  "Build (and cache) one SSL_CTX per entry of MAPPING now, so a bad
   path is found before the first handshake rather than per
   connection. Signals on the first bad entry; the handshake path
   never calls this — it degrades to the default certificate."
  (dolist (entry mapping)
    (destructuring-bind (name cert key &optional password) entry
      (declare (ignore name))
      (sni-context-for cert key password)))
  mapping)

(cffi:defcallback %sni-servername-cb :int
    ((ssl :pointer) (alert-desc :pointer) (arg :pointer))
  (declare (ignore alert-desc arg))
  ;; Total: any Lisp error below the C frame becomes NOACK (serve the
  ;; default certificate), never a throw into libssl — a C callback
  ;; that signals is how images die.
  (handler-case
      (let ((entry (and *sni-mapping*
                        (let ((name (%sni-requested-name ssl)))
                          (and name (assoc name *sni-mapping* :test #'string=))))))
        (if (null entry)
            +tlsext-err-noack+
            (let ((ctx (ignore-errors
                         (destructuring-bind (name cert key &optional password)
                             entry
                           (declare (ignore name))
                           (sni-context-for cert key password)))))
              (if (or (null ctx) (cffi:null-pointer-p ctx)
                      (cffi:null-pointer-p (%ssl-set-ssl-ctx ssl ctx)))
                  +tlsext-err-noack+
                  +tlsext-err-ok+))))
    (error () +tlsext-err-noack+)))

(defun install-server-sni ()
  "Attach the servername callback to cl+ssl's global SSL_CTX. Idempotent.

   Returns T when SNI selection is live in this image, NIL when this
   libssl has no usable hook (callers fall back to the single default
   certificate exactly as before)."
  (if *sni-installed*
      t
      (handler-case
          (progn
            ;; The global context is created here if it does not exist yet —
            ;; MAKE-SSL-SERVER-STREAM does the same, but the pointer must
            ;; exist before the first handshake.
            (cl+ssl::ensure-initialized)
            (let ((ctx cl+ssl::*ssl-global-context*))
              (when (or (null ctx) (cffi:null-pointer-p ctx))
                (return-from install-server-sni nil))
              ;; The return is the previous callback, not a status; a
              ;; missing symbol would have signalled above, so reaching
              ;; here means the callback is installed.
              (%ssl-ctx-callback-ctrl ctx +ssl-ctrl-set-tlsext-servername-cb+
                                      (cffi:callback %sni-servername-cb))
              (setf *sni-installed* t)))
        (error (e)
          (log-connection-error nil "server SNI unavailable" e)
          nil))))

(defun sni-mapping-from-sites (sites)
  "SNI table derived from edge SITES: one (NAME CERT KEY PASSWORD) entry
   per site that carries a certificate. NAME is normalized for exact
   lookup. Sites without a certificate contribute nothing."
  (let ((out nil))
    (dolist (site sites (nreverse out))
      (let ((cert (edge-site-ssl-certificate-file site))
            (key (edge-site-ssl-privatekey-file site)))
        (when (and cert key)
          (dolist (host (list (edge-site-hostname site) (edge-site-apex site)))
            (let ((name (sni-normalize-name host)))
              (when (and (plusp (length name))
                         (not (assoc name out :test #'string=)))
                (push (list name cert key
                            (edge-site-ssl-privatekey-password site))
                      out)))))))))
