;;; tls-policy.lisp — TLS policy for the hunchen3 edge (todo.txt item 5).
;;;
;;; Three parts, deliberately uneven: HSTS is a real gap closed here,
;;; cipher/version policy is a knob on top of what cl+ssl actually
;;; exposes (verified below, not assumed), and OCSP stapling is
;;; investigated and honestly declined — "not feasible without X,
;;; here is the shape" is the correct answer; a fake staple is not.
;;;
;;; ------------------------------------------------------------------
;;; What cl+ssl exposes (verified 2026-10-25 against
;;; cl+ssl-20260101-git, src/ffi.lisp + src/context.lisp + src/init.lisp):
;;;
;;;   SSL_CTX_set_cipher_list   -> cl+ssl::ssl-ctx-set-cipher-list (ctx-wide)
;;;                                AND cl+ssl::ssl-set-cipher-list (per SSL*,
;;;                                used by MAKE-SSL-SERVER-STREAM :CIPHER-LIST).
;;;   SSL_CTX_set_min_proto_version / _max_proto_version
;;;                             -> cl+ssl::ssl-ctx-set-min-proto-version and
;;;                                cl+ssl::ssl-ctx-set-max-proto-version
;;;                                (ctx-wide only, via SSL_CTX_ctrl 123/124;
;;;                                no per-connection wrapper exists).
;;;   SSL_CTX_set_ciphersuites (TLS 1.3, needs OpenSSL >= 1.1.1)
;;;                             -> cl+ssl::ssl-ctx-set-ciphersuites
;;;                                (ctx-wide only).
;;;   OCSP                      -> NOTHING. No tlsext_status callback, no
;;;                                OCSP_response constructor, no responder
;;;                                query lives anywhere in cl+ssl. See the
;;;                                OCSP section at the bottom of this file.
;;;
;;; The server's handshakes all run on cl+ssl's single global SSL_CTX
;;; (Hunchentoot's ssl-acceptor calls MAKE-SSL-SERVER-STREAM, which does
;;; SSL_new on *SSL-GLOBAL-CONTEXT*). So "the acceptor's context" below
;;; means that shared context: cipher/version policy applied here is
;;; IMAGE-WIDE and last-applied-wins. That matches how this box is
;;; actually deployed (one :443 acceptor; per-hostname acceptors share
;;; one OpenSSL), and it matches SNI being out of scope (edge.lisp
;;; 1.3). Two TLS acceptors with different minima in one image: the
;;; last START wins, and that is documented, not hidden.
;;;
;;; A nil knob means "leave the library default alone", which is exactly
;;; today's behaviour — knob off = current behaviour unchanged.
;;; ------------------------------------------------------------------

(in-package #:hunchen3)

;;; ------------------------------------------------------------------
;;; A. HSTS (RFC 6797)
;;; ------------------------------------------------------------------

(defun hsts-header-value (max-age &key include-subdomains preload)
  "Build a Strict-Transport-Security header value. Pure: no request,
   no config, just the string. MAX-AGE is seconds (integer)."
  (format nil "max-age=~d~:[~;; includeSubDomains~]~:[~;; preload~]"
          max-age include-subdomains preload))

(defun site-hsts-value (site)
  "The HSTS value for SITE, or NIL when HSTS is off for it (no
   max-age configured — the default). Pure: the transport and path
   gates live in REQUEST-HSTS-VALUE."
  (let ((max-age (edge-site-hsts-max-age site)))
    (when (and (integerp max-age) (not (minusp max-age)))
      (hsts-header-value max-age
                         :include-subdomains (edge-site-hsts-include-subdomains site)
                         :preload (edge-site-hsts-preload site)))))

(defun request-secure-transport-p (request)
  "True when REQUEST arrived over TLS. server.lisp's
   EDGE-REQUEST-HTTPS-P delegates to this: the TLS fact belongs to
   the TLS policy file, the redirect-scheme choice stays with the
   caller."
  (typep (hunchentoot:request-acceptor request) 'hunchentoot:ssl-acceptor))

(defun request-hsts-value (site request)
  "The HSTS value to emit for this SITE + REQUEST, or NIL to emit
   nothing. Three gates, all of which must pass:

   1. the site enabled HSTS (SITE-HSTS-VALUE non-nil);
   2. the request arrived over TLS — a header on a plaintext reply
      would be ignored by every UA (RFC 6797 section 7.2) and would
      teach operators that their policy is enforced where it is not;
   3. the request is NOT for the ACME challenge path, even over TLS:
      renewal machinery must see exactly the challenge bytes, not
      edge policy mixed into protocol plumbing."
  (when (and (request-secure-transport-p request)
             (null (acme-request-token (hunchentoot:script-name request))))
    (site-hsts-value site)))

(defun maybe-apply-hsts (site request)
  "Set Strict-Transport-Security on the current reply when
   REQUEST-HSTS-VALUE says so. Call from EDGE-APPLY-REQUEST before
   the response branches: the header rides along on the https
   www -> apex 301 (served over TLS, exactly where HSTS belongs)
   and is absent from the plain-http -> https 301 (never TLS) and
   from every ACME answer. Returns the value or NIL."
  (let ((value (request-hsts-value site request)))
    (when value
      (setf (hunchentoot:header-out :strict-transport-security) value))
    value))

;;; ------------------------------------------------------------------
;;; B. Cipher / version policy
;;; ------------------------------------------------------------------

;;; RFC 8446 section 4.2.1 legacy_version values. 0 means "libssl
;;; default" to SSL_CTX_set_{min,max}_proto_version.
(defconstant +tls-version-1.0+ #x0301)
(defconstant +tls-version-1.1+ #x0302)
(defconstant +tls-version-1.2+ #x0303)
(defconstant +tls-version-1.3+ #x0304)
(defconstant +tls-version-default+ 0)

(define-condition tls-policy-error (error)
  ((reason :initarg :reason :reader tls-policy-error-reason))
  (:report (lambda (c s)
             (format s "TLS policy could not be applied: ~a"
                     (tls-policy-error-reason c)))))

(defun tls-policy-available-p ()
  "Which parts of the TLS policy cl+ssl in THIS image can actually
   enforce. An alist of (FEATURE . T-or-NIL); every enforcement path
   below consults the entry point named here, so a NIL here means
   'cannot do', never 'silently not done'."
  (list (cons :min-proto-version
              (and (fboundp 'cl+ssl::ssl-ctx-set-min-proto-version) t))
        (cons :max-proto-version
              (and (fboundp 'cl+ssl::ssl-ctx-set-max-proto-version) t))
        (cons :cipher-list
              (and (fboundp 'cl+ssl::ssl-ctx-set-cipher-list) t))
        (cons :ciphersuites
              (and (fboundp 'cl+ssl::ssl-ctx-set-ciphersuites) t))))

(defun global-ssl-context ()
  "cl+ssl's shared server context, initialised. Signals
   TLS-POLICY-ERROR when there is no context to apply policy to
   (e.g. a libssl without SSL_CTX_new reaching this far)."
  (cl+ssl::ensure-initialized)
  (let ((ctx cl+ssl::*ssl-global-context*))
    (when (or (null ctx) (cffi:null-pointer-p ctx))
      (error 'tls-policy-error :reason "no cl+ssl global SSL_CTX"))
    ctx))

(defun apply-tls-policy (&key min-version max-version cipher-list ciphersuites)
  "Apply a TLS policy to the context the acceptors handshake on.

   MIN-VERSION / MAX-VERSION are +TLS-VERSION-*+ numbers (0 resets
   that bound to the libssl default). CIPHER-LIST is an OpenSSL
   cipher string for TLS <= 1.2 ('DEFAULT' resets); CIPHERSUITES is
   the TLS 1.3 equivalent. A NIL knob is left untouched.

   Image-wide and last-applied-wins (see the header comment): with
   one :443 acceptor this is exactly 'the acceptor's context'. Every
   knob that names an unavailable entry point signals
   TLS-POLICY-ERROR instead of pretending. Returns T."
  (let ((ctx (global-ssl-context))
        (available (tls-policy-available-p)))
    (flet ((require-feature (key)
             (unless (cdr (assoc key available))
               (error 'tls-policy-error
                      :reason (format nil "~a is not exposed by this cl+ssl" key)))))
      (when min-version
        (require-feature :min-proto-version)
        (when (zerop (cl+ssl::ssl-ctx-set-min-proto-version ctx min-version))
          (error 'tls-policy-error
                 :reason (format nil "libssl refused min proto version ~a" min-version))))
      (when max-version
        (require-feature :max-proto-version)
        (when (zerop (cl+ssl::ssl-ctx-set-max-proto-version ctx max-version))
          (error 'tls-policy-error
                 :reason (format nil "libssl refused max proto version ~a" max-version))))
      (when cipher-list
        (require-feature :cipher-list)
        (when (zerop (cl+ssl::ssl-ctx-set-cipher-list ctx cipher-list))
          (error 'tls-policy-error
                 :reason (format nil "libssl refused cipher list ~s" cipher-list))))
      (when ciphersuites
        (require-feature :ciphersuites)
        (when (zerop (cl+ssl::ssl-ctx-set-ciphersuites ctx ciphersuites))
          (error 'tls-policy-error
                 :reason (format nil "libssl refused ciphersuites ~s" ciphersuites)))))
    t))

(defun reset-tls-policy ()
  "Restore the libssl defaults: version bounds to 0 (auto), cipher
   lists to 'DEFAULT'. For tests, so one policy probe cannot leak
   into the next acceptor. Returns T."
  ;; "DEFAULT" is a valid CIPHER-LIST but not a valid TLS 1.3
  ;; CIPHERSUITES string: SSL_CTX_set_ciphersuites("DEFAULT") returns 0, so
  ;; this reset signalled TLS-POLICY-ERROR on every call and left the
  ;; previous policy half-applied. TLS 1.3 has to be reset to the suite
  ;; names libssl itself defaults to.
  (apply-tls-policy :min-version +tls-version-default+
                     :max-version +tls-version-default+
                     :cipher-list "DEFAULT"
                     :ciphersuites
                     "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"))

(defclass tls-policy-mixin ()
  ((tls-min-version :initarg :tls-min-version :reader tls-min-version
                    :initform nil
                    :documentation "A +TLS-VERSION-*+ number, or NIL (default:
                    leave the library default alone).")
   (tls-max-version :initarg :tls-max-version :reader tls-max-version
                    :initform nil
                    :documentation "A +TLS-VERSION-*+ number, or NIL (default).")
   (tls-cipher-list :initarg :tls-cipher-list :reader tls-cipher-list
                    :initform nil
                    :documentation "OpenSSL cipher string for TLS <= 1.2,
                    or NIL (default: today's behaviour).")
   (tls-ciphersuites :initarg :tls-ciphersuites :reader tls-ciphersuites
                     :initform nil
                     :documentation "OpenSSL ciphersuites string for TLS 1.3,
                     or NIL (default)."))
  (:documentation "Edge knob for TLS policy (todo.txt item 5, part B):
   min/max protocol version plus cipher lists. NIL on every slot is
   'knob off' — the acceptor handshakes exactly as before. Non-nil
   slots are applied to the shared cl+ssl context at START (see the
   header comment for why that is image-wide)."))

(defun apply-acceptor-tls-policy (acceptor)
  "Apply ACCEPTOR's TLS-POLICY-MIXIN slots. Skips what is NIL, so an
   acceptor with no knobs touches nothing."
  (apply-tls-policy :min-version (tls-min-version acceptor)
                    :max-version (tls-max-version acceptor)
                    :cipher-list (tls-cipher-list acceptor)
                    :ciphersuites (tls-ciphersuites acceptor))
  ;; APPLY-TLS-POLICY with no keys still ensures the context exists;
  ;; the return value is not interesting here.
  t)

(defmethod hunchentoot:start :after ((acceptor tls-policy-mixin))
  ;; Only the knobs the operator set: APPLY-ACCEPTOR-TLS-POLICY
  ;; passes NIL through untouched, so a default acceptor neither
  ;; needs nor pays for a policy.
  (apply-acceptor-tls-policy acceptor))

;;; ------------------------------------------------------------------
;;; C. OCSP stapling — investigated, NOT implemented.
;;; ------------------------------------------------------------------
;;;
;;; What stapling would take, in full, so nobody re-investigates this:
;;;
;;;   1. New CFFI bindings (none exist in cl+ssl today — grep for OCSP,
;;;      tlsext_status, TLSEXT across cl+ssl/src returns NOTHING except
;;;      the SNI hostname setter):
;;;        SSL_CTX_set_tlsext_status_cb + SSL_set_tlsext_status_ocsp_resp
;;;        (libssl), to serve a response from the status callback;
;;;        d2i_OCSP_RESPONSE / OCSP_response_create / OCSP_basic_sign
;;;        (libcrypto), to build or parse one.
;;;   2. A responder client: the server must periodically POST an
;;;      OCSP request (built from the served cert + issuer cert with
;;;      OCSP_cert_to_id / OCSP_request_add0_id) to the responder URL
;;;      from the certificate's AuthorityInfoAccess extension, cache
;;;      the signed response, and refresh it before nextUpdate —
;;;      stapling is a background fetch-and-cache loop, not a libssl
;;;      flag. Must-staple certificates make a failed refresh fatal.
;;;   3. Wiring the callback onto cl+ssl's global context (same
;;;      pattern as alpn.lisp's SSL_CTX_set_alpn_select_cb), with the
;;;      same total-callback discipline: no Lisp errors escaping into
;;;      C during a handshake.
;;;   4. A second, independent failure mode to operate: when the CA's
;;;      responder is down, serve without a staple (soft) or fail
;;;      closed (hard)? That is a site policy decision with outage
;;;      consequences, not a default anyone should pick in a library.
;;;
;;; What is NOT done and why: a stub that returns a canned, unsigned,
;;; or never-refreshed response would be worse than no stapling at
;;; all — clients that check (hard-fail or Firefox-style telemetry)
;;; would see a broken server, and everyone else would get false
;;; assurance. "Not feasible without new CFFI bindings plus a
;;; responder fetch loop; here is the shape" is the correct answer,
;;; so this file closes parts A and B and records part C as future
;;; work with its design already sketched.

(defun hsts-site-problems (site apex)
  "Error strings for SITE's HSTS knobs (empty list = fine).

   A preload flag that can never take effect is a typo until proven
   otherwise: preload requires includeSubDomains and a year-long max-age,
   or the submission is rejected by the browser list. Split out like
   H3-SITE-PROBLEMS so the edge validator stays flat."
  (let ((max-age (edge-site-hsts-max-age site))
        (problems nil))
    (when (and (not (null max-age))
               (or (not (integerp max-age)) (minusp max-age)))
      (push (format nil "site ~a has a non-integer or negative HSTS max-age"
                    apex)
            problems))
    (when (and (edge-site-hsts-preload site)
               (not (edge-site-hsts-include-subdomains site)))
      (push (format nil "site ~a sets HSTS preload without includeSubDomains"
                    apex)
            problems))
    (when (and (edge-site-hsts-preload site)
               (or (null max-age)
                   (and (integerp max-age) (< max-age 31536000))))
      (push (format nil "site ~a sets HSTS preload with max-age below 31536000"
                    apex)
            problems))
    (nreverse problems)))
