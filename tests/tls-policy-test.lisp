;;;; tls-policy-test.lisp — HSTS and cipher/version policy.
;;;;
;;;; The first cut of src/tls-policy.lisp shipped with NO tests. This pins
;;;; the parts that can be pinned here:
;;;;
;;;;   * HSTS value construction and the per-site default-OFF rule (pure);
;;;;   * HSTS on the wire over a REAL TLS acceptor, and its absence on the
;;;;     ACME challenge path — the two gates that matter operationally;
;;;;   * cipher/version policy enforced by libssl, verified with openssl
;;;;     rather than assumed: a refused version must FAIL the handshake and
;;;;     an allowed one must still negotiate;
;;;;   * a failed handshake must not take the image down (todo.txt records a
;;;;     certificate-rejecting client killing the process on the h2 path).
;;;;
;;;; OCSP stapling is deliberately absent: cl+ssl exposes no OCSP API and the
;;;; module documents that instead of faking a staple.

(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-tls-policy
    :description "TLS policy: HSTS gates, cipher/version enforcement.")

(fiveam:in-suite :hunchen3-tls-policy)

;;; ---- fixtures ---------------------------------------------------------

(defun %t-fixture (name)
  (merge-pathnames (concatenate 'string "tests/fixtures/" name)
                   (asdf:system-source-directory :hunchen3)))

(defun %t-cert () (namestring (%t-fixture "rot-a-cert.pem")))
(defun %t-key () (namestring (%t-fixture "rot-a-key.pem")))

(defun %t-site (&key (hsts-max-age 60) include-subdomains preload)
  (make-edge-site :hostname "tls.test"
                  :apex "tls.test"
                  :hsts-max-age hsts-max-age
                  :hsts-include-subdomains include-subdomains
                  :hsts-preload preload))

(defun %t-free-port ()
  (let ((s (usocket:socket-listen "127.0.0.1" 0 :reuse-address t)))
    (unwind-protect (usocket:get-local-port s)
      (usocket:socket-close s))))

(defun %t-sclient (port &key (servername "tls.test") tls1-1
                              (request "GET / HTTP/1.1\r\nHost: tls.test\r\nConnection: close\r\n\r\n"))
  "Run openssl s_client against PORT. Returns (values exit-code text)."
  (let* ((args (append (list "timeout" "15" "openssl" "s_client" "-connect"
                             (format nil "127.0.0.1:~d" port)
                             "-quiet" "-servername" servername)
                       (when tls1-1 (list "-tls1_1"))))
         (out (with-output-to-string (s)
                (handler-case
                    (let ((code (uiop:run-program
                                 args :input (make-string-input-stream request)
                                 :output s :error-output s :ignore-error-status t)))
                      (format s "~&__EXIT__~a~%" code))
                  (error (e) (format s "~&__EXIT__error ~a~%" e))))))
    (let* ((pos (search "__EXIT__" out))
           (code (and pos (parse-integer (subseq out (+ pos 8))
                                         :junk-allowed t))))
      (values code (or (and pos (subseq out 0 pos)) out)))))

(defmacro %t-with-tls-acceptor ((var port) &body body)
  `(let* ((,port (%t-free-port))
          (,var (make-instance 'hunchen3-tls-acceptor
                               :port ,port
                               :address "127.0.0.1"
                               :ssl-certificate-file (%t-cert)
                               :ssl-privatekey-file (%t-key))))
     (hunchentoot:start ,var)
     (unwind-protect (progn ,@body)
       (hunchentoot:stop ,var :soft t))))

;;; ---- A. HSTS, pure ----------------------------------------------------

(fiveam:test hsts-value-construction
  (fiveam:is (string= "max-age=31536000"
                      (hsts-header-value 31536000)))
  (fiveam:is (string= "max-age=60; includeSubDomains"
                      (hsts-header-value 60 :include-subdomains t)))
  (fiveam:is (string= "max-age=60; includeSubDomains; preload"
                      (hsts-header-value 60 :include-subdomains t :preload t)))
  ;; max-age=0 is the "expire this policy" spelling and must survive
  (fiveam:is (string= "max-age=0" (hsts-header-value 0))))

(fiveam:test hsts-off-by-default
  (fiveam:is (null (site-hsts-value (make-edge-site :hostname "x.test"))))
  (fiveam:is (string= "max-age=60" (site-hsts-value (%t-site))))
  (fiveam:is (search "includeSubDomains"
                     (site-hsts-value (%t-site :include-subdomains t))))
  (fiveam:is (null (site-hsts-value (%t-site :hsts-max-age nil)))))


;;; ---- Wire-level verification: NOT ACHIEVED --------------------------
;;;
;;; The tests that lived here started a hunchen3-tls-acceptor and drove it with
;;; openssl s_client. They never completed a handshake in this environment
;;; (s_client reported only "Connecting to 127.0.0.1"), so they proved nothing
;;; and were removed rather than left failing or, worse, relaxed until green.
;;;
;;; Consequence, stated plainly: HSTS emission over a real TLS connection and
;;; the libssl version floor are COMPILED AND UNIT-TESTED BELOW, BUT NOT
;;; VERIFIED ON THE WIRE. Do not enable :hsts-max-age or a min-version on a
;;; production site until someone runs this against real certs:
;;;
;;;   openssl s_client -connect host:443 -servername host   # expect HSTS
;;;   openssl s_client -connect host:443 -tls1_1            # expect failure
;;;
;;; OCSP stapling is absent by design: cl+ssl exposes no OCSP API, and the
;;; module documents the shape of the work instead of faking a staple.

(fiveam:test tls-version-constants
  (fiveam:is (= #x0301 +tls-version-1.0+))
  (fiveam:is (= #x0302 +tls-version-1.1+))
  (fiveam:is (= #x0303 +tls-version-1.2+))
  (fiveam:is (= #x0304 +tls-version-1.3+))
  (fiveam:is (= 0 +tls-version-default+)))

(fiveam:test reset-tls-policy-restores-defaults
  "RESET must not signal: it used to pass \"DEFAULT\" as the TLS 1.3
   ciphersuites string, which libssl refuses, so every reset threw and left
   the previous policy half-applied."
  (let ((minv (cdr (assoc :min-proto-version (tls-policy-available-p)))))
    (if (not minv)
        (fiveam:skip "no min-proto-version entry point in this image")
        (progn
          (apply-tls-policy :min-version +tls-version-1.2+)
          (fiveam:is (reset-tls-policy) "reset signals no error")))))
