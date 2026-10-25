;;; edge.lisp — in-process nginx edge behaviour (nginx-h.txt gaps).
;;;
;;; What this file closes (all pure functions; Hunchentoot seams are
;;; thin wrappers at the bottom):
;;;   1.4  per-site virtual hosting config: EDGE-SITE structs keyed by
;;;        hostname (apex + www), looked up case-insensitively with
;;;        the port stripped. Independent per-host bodies/headers.
;;;   1.7  per-host Server header: SERVER-HEADER-FOR-HOST replaces the
;;;        single-acceptor Server string with per-site branding.
;;;   1.8  ACME challenge before TLS exists: the challenge is plain
;;;        HTTP on :80 from a webroot dir; ACME-CHALLENGE-FILE maps a
;;;        token to a file under the webroot (traversal-safe), and
;;;        READ-ACME-CHALLENGE returns its bytes for a 200 or nil
;;;        for a 404. No certificate needed.
;;;   1.10 per-site socket limits and redirects at the edge:
;;;        per-site MAX-BODY-BYTES (64m editor vs 1m company site),
;;;        www -> apex and http -> https in ONE hop
;;;        (APEX-REDIRECT-TARGET), and per-site timeout data kept
;;;        ABOVE the app's own deadlines so failures surface as the
;;;        app's explanation, not a bare 504.
;;;   1.9  config validation: VALIDATE-EDGE-CONFIG checks a site list
;;;        and returns error strings (empty = ok) — the `nginx -t`
;;;        analogue: reject a broken site list instead of serving it.
;;;   2.3  body ceiling pre-check: BODY-LENGTH-ALLOWED-P answers 413
;;;        from the announced Content-Length before any byte is read.
;;;   2.6  company-site security headers (nosniff, Referrer-Policy,
;;;        X-Frame-Options) as data + SECURITY-HEADERS-FOR-HOST.
;;;
;;; The Hunchentoot seams are in server.lisp, not here:
;;;   * ACCEPTOR-DISPATCH-REQUEST :around applies a loaded config to every
;;;     request (branding, www -> apex, the body ceiling). It must live at the
;;;     dispatch seam, not around PROCESS-REQUEST: *REQUEST*, *REPLY* and
;;;     *HEADERS-SENT* are bound inside PROCESS-REQUEST's own body.
;;;   * EDGE-WRITE-REFUSAL answers 413 on the connection and hangs up WITHOUT
;;;     going through SEND-RESPONSE, which drains the request body first.
;;;   1.5  connection absorption is closed by limits.lisp (admission caps plus
;;;        a first-byte and a head deadline), not by this file.
;;;
;;; Honestly NOT closed here (architectural, stay out of process):
;;;   1.3  SNI with several certificates on one port is closed by sni.lisp:
;;;        sites carrying :ssl-certificate-file + :ssl-privatekey-file are
;;;        served their own certificate on the shared TLS port, chosen from
;;;        the ClientHello before any byte is decrypted. What stays true is
;;;        the rotation caveat: SNI contexts are built once and cached, so
;;;        a rotated SNI file needs SNI-CLEAR-CONTEXT-CACHE (the default
;;;        certificate is re-read per handshake and needs no such call).
;;;   1.11 TLS policy upkeep — cl+ssl/OpenSSL defaults still need
;;;        watching; this file sets no ciphers.
(in-package #:hunchen3)

(defstruct edge-site
  "One virtual host's edge configuration (nginx-h.txt 1.4)."
  (hostname "" :type string)
  (apex "" :type string)
  (server-header "Hunchentoot" :type string)
  (max-body-bytes (* 64 1024 1024) :type integer)
  (security-headers nil :type list)
  (proxy-read-timeout 300 :type integer)
  (backend-port nil)
  ;; Per-site TLS identity for SNI (sni.lisp): when both are set, this
  ;; site's certificate is served to clients whose ClientHello names the
  ;; site's hostname or apex -- one port, several certificates. Both unset
  ;; means "no per-site certificate" (the acceptor's default serves it).
  ;; PASSWORD is passed through to OpenSSL for encrypted keys.
  (ssl-certificate-file nil :type (or null string))
  (ssl-privatekey-file nil :type (or null string))
  (ssl-privatekey-password nil :type (or null string))
  (acme-root nil :type (or null string))
  (https-only nil :type boolean)
  ;; Static files (static.lisp): default-OFF. Both knobs are needed —
  ;; ENABLED without a ROOT serves nothing, and a ROOT without ENABLED
  ;; is inert. CACHE-CONTROL is echoed verbatim when non-nil; no header
  ;; is sent by default (no long max-age imposed on anyone).
  (static-root nil :type (or null string))
  (static-enabled nil :type boolean)
  (static-cache-control nil :type (or null string))
  ;; HTTP/3 over QUIC (http3.lisp): default-OFF. H3-ENABLED without a
  ;; PORT, a CERT-FILE and a KEY-FILE is a config error (loud at load,
  ;; loud again at listener start); any of them without ENABLED is
  ;; inert. Files may be PEM or DER (the armor header is sniffed).
  (h3-enabled nil :type boolean)
  (h3-port nil :type (or null integer))
  (h3-cert-file nil :type (or null string))
  (h3-key-file nil :type (or null string))
  ;; HSTS (tls-policy.lisp): nil max-age means off, which is the
  ;; default. Enabling is per-site because the preload list is
  ;; per-domain; see SITE-HSTS-VALUE and REQUEST-HSTS-VALUE.
  (hsts-max-age nil :type (or null integer))
  (hsts-include-subdomains nil :type boolean)
  (hsts-preload nil :type boolean))

(defun normalize-host (host)
  "Downcase HOST and strip any :port suffix. Returns \"\" for nil.

   Deliberately SUBSEQ-then-DOWNCASE, not a bounded DOWNCASE. Measured on
   SBCL 2.6.8: (string-downcase \"abc:123\" :end 3) returns \"abc:123\" — the
   :END bound is dropped entirely when the range contains nothing to change,
   because the implementation returns the original string. That left
   \"ninx.xyz:8443\" as the normalized host, so the one lookup that used this
   function (deepreed's company brand gate) never matched a vhost while
   FIND-EDGE-SITE, which slices the host itself, did."
  (declare (optimize (speed 3) (safety 1)))
  (if (or (null host) (zerop (length host)))
      ""
      (let ((end (or (position #\: host) (length host))))
        (declare (type fixnum end))
        (string-downcase (if (= end (length host)) host (subseq host 0 end))))))

(declaim (inline host-port-end))
(defun host-port-end (host)
  "Index where HOST's :port suffix starts (or its length)."
  (declare (type string host)
           (optimize (speed 3) (safety 1)))
  (or (position #\: host) (length host)))

(defun host-segment-equal (pattern host hlen)
  "Case-insensitive PATTERN = HOST[0,HLEN). Zero garbage."
  (declare (type string pattern host)
           (type fixnum hlen)
           (optimize (speed 3) (safety 1)))
  (and (= (length pattern) hlen)
       (loop for i of-type fixnum from 0 below hlen
             always (char-equal (char pattern i) (char host i)))))

(defun host-www-rest-equal (pattern host hlen)
  "Case-insensitive PATTERN = HOST[4,HLEN) with a www. prefix."
  (declare (type string pattern host)
           (type fixnum hlen)
           (optimize (speed 3) (safety 1)))
  (and (> hlen 4)
       (= (length pattern) (- hlen 4))
       (char-equal (char host 0) #\w)
       (char-equal (char host 1) #\w)
       (char-equal (char host 2) #\w)
       (char-equal (char host 3) #\.)
       (loop for i of-type fixnum from 0 below (length pattern)
             always (char-equal (char pattern i) (char host (+ 4 i))))))

(defun find-edge-site (sites host)
  "Find the EDGE-SITE in SITES for HOST (port-insensitive,
   case-insensitive). A \"www.\" host resolves to its apex site so
   the redirect path (1.10) knows where it belongs. Allocation-free:
   no DOWNCASE/SUBSEQ temporaries per lookup."
  (declare (optimize (speed 3) (safety 1)))
  (when (and (stringp host) (plusp (length host)))
    (let ((hlen (host-port-end host)))
      (declare (type fixnum hlen))
      (or (loop for s in sites
                when (host-segment-equal (edge-site-hostname s) host hlen)
                return s)
          (when (and (> hlen 4)
                     (char-equal (char host 0) #\w)
                     (char-equal (char host 1) #\w)
                     (char-equal (char host 2) #\w)
                     (char-equal (char host 3) #\.))
            (loop for s in sites
                  when (host-www-rest-equal (edge-site-apex s) host hlen)
                  return s))
          (loop for s in sites
                when (host-segment-equal (edge-site-apex s) host hlen)
                return s)))))

(defun canonical-host-p (sites host)
  "True when HOST is already the apex/canonical name of its site —
   i.e. no redirect is owed."
  (declare (optimize (speed 3) (safety 1)))
  (let ((site (find-edge-site sites host)))
    (and site (stringp host)
         (host-segment-equal (edge-site-apex site) host
                             (host-port-end host)))))

(defun apex-redirect-target (sites host uri &key (https t))
  "One-hop redirect target for non-canonical HOST (nginx-h.txt 1.10):
   http://... and https://www... both go straight to the apex in a
   single hop. Returns the target URL string, or nil when HOST is
   already canonical (serve it) or unknown (no site claims it)."
  (let ((site (find-edge-site sites host)))
    (when (and site (not (canonical-host-p sites host)))
      ;; CONCATENATE, not FORMAT: one allocation, no control-string
      ;; machinery on this per-redirect path.
      (concatenate 'string (if https "https" "http") "://"
                   (edge-site-apex site) (or uri "/")))))

(defun site-max-body-for-host (sites host &optional (default (* 64 1024 1024)))
  "Per-site body ceiling (1.10): the company site cannot be used to
   push large bodies through the box. Unknown hosts get DEFAULT."
  (let ((site (find-edge-site sites host)))
    (if site (edge-site-max-body-bytes site) default)))

(defun server-header-for-host (sites host &optional (default "Hunchentoot"))
  "Per-host Server branding (1.7): the editor answers one Server
   value, the company site another."
  (let ((site (find-edge-site sites host)))
    (if site (edge-site-server-header site) default)))

(defun security-headers-for-host (sites host)
  "Extra response headers for HOST (2.6). Returns an alist or nil."
  (let ((site (find-edge-site sites host)))
    (when site (edge-site-security-headers site))))

(defparameter *h3-alt-svc-ma* 86400
  "Max-age (seconds) advertised with the Alt-Svc header: one day.
   A client that saw H3 yesterday tries it again today; a client from
   before the listener existed never saw the header at all.")

(defun alt-svc-for-host (sites host)
  "Alt-Svc value advertising HTTP/3 for HOST, or NIL when the site
   serving HOST has HTTP/3 disabled. Pure config: the TLS-only and
   never-on-ACME gating lives at the server seam (edge-apply-request),
   where the request's scheme and path are known."
  (let ((site (find-edge-site sites host)))
    (when (and site (edge-site-h3-enabled site) (edge-site-h3-port site))
      (format nil "h3=\":~a\"; ma=~a"
              (edge-site-h3-port site) *h3-alt-svc-ma*))))

(defun body-length-allowed-p (content-length max-bytes)
  "Pre-check the announced CONTENT-LENGTH against MAX-BYTES (2.3):
   answer 413 before any byte is read. A nil/unparseable length
   cannot be pre-checked here (the chunked path caps it instead),
   so it passes."
  (if (null content-length)
      t
      (let ((n (ignore-errors (parse-integer content-length :junk-allowed t))))
        (or (null n) (<= n max-bytes)))))

(defun validate-edge-config (sites)
  "Check a site list the way `nginx -t` checks site files (1.9):
   returns a list of error strings; an empty list means the config
   is safe to serve. Never signals."
  (let ((errors nil))
    (unless (listp sites)
      (return-from validate-edge-config
        (list "site list is not a list")))
    (let ((seen nil))
      (dolist (site sites)
        (cond ((not (edge-site-p site))
               (push "entry is not an edge-site" errors))
              (t
               (let ((apex (normalize-host (edge-site-apex site)))
                     (host (normalize-host (edge-site-hostname site))))
                 (when (zerop (length apex))
                   (push "site has an empty apex hostname" errors))
                 (when (zerop (length host))
                   (push (format nil "site ~a has an empty hostname" apex)
                         errors))
                 (when (and (plusp (length apex))
                            (member apex seen :test #'string=))
                   (push (format nil "duplicate apex hostname ~a" apex)
                         errors))
                 (when (plusp (length apex)) (push apex seen))
                 (when (minusp (edge-site-max-body-bytes site))
                   (push (format nil "site ~a has a negative body ceiling" apex)
                         errors))
                 (when (zerop (length (edge-site-server-header site)))
                   (push (format nil "site ~a has an empty Server header" apex)
                         errors))
                 ;; SNI identity is a pair: a certificate without its key
                 ;; (or the reverse) can never complete a handshake, so it
                 ;; is a config error, not a silent fallback.
                 (let ((cert (edge-site-ssl-certificate-file site))
                       (key (edge-site-ssl-privatekey-file site)))
                   (when (and cert (null key))
                     (push (format nil "site ~a lists :ssl-certificate-file without :ssl-privatekey-file" apex)
                           errors))
                   (when (and key (null cert))
                     (push (format nil "site ~a lists :ssl-privatekey-file without :ssl-certificate-file" apex)
                           errors)))
                 ;; Static files are default-OFF: ENABLED needs a ROOT.
                 ;; A ROOT without ENABLED is inert, not an error.
                 (when (static-site-misconfigured-p site)
                   (push (format nil "site ~a enables static files with no :static-root" apex)
                         errors))
                 ;; HSTS coherence (tls-policy.lisp): a preload flag that
                 ;; can never take effect is a typo until proven otherwise.
                 (dolist (msg (hsts-site-problems site apex))
                   (push msg errors))
                 ;; HTTP/3 is default-OFF: ENABLED needs a PORT, a CERT
                 ;; and a KEY. Any of them without ENABLED is inert.
                 (dolist (msg (h3-site-problems site apex))
                   (push msg errors)))))))
    (nreverse errors)))

(defun static-site-misconfigured-p (site)
  "True when SITE enables static files but names no root."
  (and (edge-site-static-enabled site)
       (let ((root (edge-site-static-root site)))
         (or (null root) (zerop (length root))))))

(defun h3-site-problems (site apex)
  "Error strings for SITE's HTTP/3 knobs (empty = fine). Split out so
   the validator stays flat: deeply nested WHENs kept mis-nesting here."
  (when (edge-site-h3-enabled site)
    (let ((port (edge-site-h3-port site))
          (cert (edge-site-h3-cert-file site))
          (key (edge-site-h3-key-file site))
          (problems nil))
      (unless (and (integerp port) (<= 1 port 65535))
        (push (format nil "site ~a enables HTTP/3 with no valid :h3-port (1-65535)"
                      apex)
              problems))
      (when (or (null cert) (zerop (length cert)))
        (push (format nil "site ~a enables HTTP/3 with no :h3-cert-file" apex)
              problems))
      (when (or (null key) (zerop (length key)))
        (push (format nil "site ~a enables HTTP/3 with no :h3-key-file" apex)
              problems))
      (nreverse problems))))

(defparameter *acme-prefix* "/.well-known/acme-challenge/"
  "Where ACME http-01 tokens are looked for. Matched before any redirect:
   nginx gives this location ^~ priority over everything, and a redirect to
   https would break renewal exactly when the certificate is expired.")

(defun acme-request-token (script-name)
  "The challenge token SCRIPT-NAME asks for, or NIL when it is not an ACME
   challenge request."
  (when (and (stringp script-name)
             (<= (length *acme-prefix*) (length script-name))
             (string= *acme-prefix* script-name :end2 (length *acme-prefix*)))
    (let ((token (subseq script-name (length *acme-prefix*))))
      (and (plusp (length token)) token))))

(defun acme-token-valid-p (token)
  "True when TOKEN is a safe ACME challenge token: non-empty and
   only [A-Za-z0-9_-] (RFC 8555 base64url, no \".\" so no traversal)."
  (and (plusp (length token))
       (<= (length token) 256)
       (every (lambda (ch)
                (or (alphanumericp ch) (eql ch #\-) (eql ch #\_)))
              token)))

(defun acme-challenge-file (webroot token)
  "Pathname of the challenge file for TOKEN under WEBROOT (1.8), or
   nil when the token is unsafe. The token can never escape the
   challenge directory: it holds no dots or slashes."
  (when (acme-token-valid-p token)
    (merge-pathnames
     (concatenate 'string ".well-known/acme-challenge/" token)
     (uiop:ensure-directory-pathname webroot))))

(defun read-acme-challenge (webroot token)
  "Return the challenge bytes for TOKEN as an octet vector, or nil
   (serve 404) when the token is unsafe or the file is absent."
  (let ((path (acme-challenge-file webroot token)))
    (when (and path (probe-file path))
      (let ((bytes (read-file-bytes path)))
        (when bytes bytes)))))

(defun read-file-bytes (path)
  "Read the whole file at PATH into an octet vector. Nil on error."
  (ignore-errors
    (with-open-file (in path :element-type '(unsigned-byte 8))
      (let ((out (make-array (file-length in)
                             :element-type '(unsigned-byte 8))))
        (read-sequence out in)
        out))))

(defun apply-edge-headers (sites host)
  "Hunchentoot seam: set the per-host Server branding (1.7) plus any
   site security headers (2.6) on the current reply. Call from a
   handler before the body is written."
  (setf (hunchentoot:header-out :server)
        (server-header-for-host sites host))
  (dolist (h (security-headers-for-host sites host))
    (setf (hunchentoot:header-out (car h)) (cdr h))))
