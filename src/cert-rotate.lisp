;;; cert-rotate.lisp — hot TLS certificate rotation (nginx gap 1.2).
;;;
;;; On SBCL, Hunchentoot's ssl-acceptor does not hold one long-lived
;;; SSL context: cl+ssl's MAKE-SSL-SERVER-STREAM re-reads the
;;; certificate and key PEM files on EVERY handshake (see
;;; INSTALL-KEY-AND-CERT). So a rotation needs no restart and no
;;; connection draining — established connections own their SSL*
;;; objects and are unaffected. The actual gap is doing the file swap
;;; safely: a half-written PEM read mid-handshake fails that
;;; handshake, and a key that does not match the cert breaks every
;;; new connection until someone notices.
;;;
;;; ROTATE-SSL-FILES closes that gap: it copies the staged pair into
;;; the live directory, validates the copies (parseable X.509, not
;;; expired, public key matches the private key), then renames them
;;; over the live paths atomically. Validation failure leaves the
;;; live files untouched.
(in-package #:hunchen3)

(define-condition cert-error (error)
  ((message :initarg :message :reader cert-error-message))
  (:report (lambda (c s)
             (format s "TLS certificate error: ~a" (cert-error-message c)))))

(defvar *openssl-binary* "openssl"
  "External openssl used to validate staged PEM files. Servers that
   run certbot already have it; override per call if yours lives
   elsewhere.")

(defun cert-fail (format &rest args)
  (error 'cert-error :message (apply #'format nil format args)))

(defun run-openssl (args &key input-path)
  "Run the openssl binary with ARGS, returning stdout lines. Signals
   CERT-ERROR when openssl itself fails."
  (handler-case
      (uiop:run-program (cons *openssl-binary* args)
                        :input input-path
                        :output :lines
                        :error-output :lines
                        :ignore-error-status t)
    (error (e)
      (cert-fail "cannot run ~a: ~a" *openssl-binary* e))))

(defun openssl-ok-p (args &key input-path)
  (zerop (nth-value 2 (uiop:run-program (cons *openssl-binary* args)
                                       :input input-path
                                       :output nil :error-output nil
                                       :ignore-error-status t))))

(defun validate-pem-pair (cert-path key-path &key (openssl-binary *openssl-binary*))
  "Check that CERT-PATH parses as X.509, is not expired, KEY-PATH
   parses as a private key, and the key matches the certificate.
   Returns (values subject fingerprint not-after). Signals
   CERT-ERROR with specifics otherwise."
  (let ((*openssl-binary* openssl-binary)
        (cert (namestring cert-path))
        (key (namestring key-path)))
    (unless (probe-file cert)
      (cert-fail "certificate file missing: ~a" cert))
    (unless (probe-file key)
      (cert-fail "key file missing: ~a" key))
    (unless (openssl-ok-p (list "x509" "-in" cert "-noout"))
      (cert-fail "not a parseable X.509 certificate: ~a" cert))
    (unless (openssl-ok-p (list "pkey" "-in" key "-noout"))
      (cert-fail "not a parseable private key: ~a" key))
    (unless (openssl-ok-p (list "x509" "-in" cert "-noout" "-checkend" "0"))
      (cert-fail "certificate expired or not yet valid: ~a" cert))
    (let ((cert-pub (run-openssl (list "x509" "-in" cert "-noout" "-pubkey")))
          (key-pub (run-openssl (list "pkey" "-in" key "-pubout"))))
      (unless (and cert-pub key-pub (equal cert-pub key-pub))
        (cert-fail "private key does not match certificate ~a" cert)))
    (let ((subject (first (run-openssl
                           (list "x509" "-in" cert "-noout" "-subject"))))
          (fingerprint (first (run-openssl
                               (list "x509" "-in" cert "-noout"
                                     "-fingerprint" "-sha256"))))
          (not-after (first (run-openssl
                             (list "x509" "-in" cert "-noout"
                                   "-enddate")))))
      (values (or subject "?") (or fingerprint "?") (or not-after "?")))))

(defun stage-into-dir (source dir name)
  "Copy SOURCE into DIR under NAME (overwriting), return the new path.
   Used so validation runs on the exact bytes that will go live."
  (let ((dest (merge-pathnames name (truename dir))))
    (ignore-errors (delete-file dest))
    (uiop:copy-file source dest)
    dest))

(defun rotate-ssl-files (live-cert live-key staged-cert staged-key
                         &key (openssl-binary *openssl-binary*))
  "Validate the staged pair and atomically install it over the live
   cert/key paths (same directory, so RENAME is atomic). Returns
   (values subject fingerprint not-after) of the installed
   certificate. On SBCL/cl+ssl, handshakes after the rename serve the
   new certificate with no restart; established connections keep
   their own SSL* objects and are unaffected. Signals CERT-ERROR
   before touching the live files when validation fails.

   What is atomic, exactly: each RENAME is, so no reader ever sees a
   half-written file. The PAIR is installed with two renames (cert, then
   key), so a reader that opens both paths *across* the swap can see one
   generation's certificate next to the other's key for the microseconds
   between the two calls — measured as a rare false "pair does not match"
   in a validator hammering the pair during rotation. A caller that must
   never see a mixed pair should keep certificate and key in ONE combined
   PEM (cl+ssl accepts that) and rotate that file, which is a single
   rename."
  (let* ((tag (format nil "~a-~a" (get-universal-time) (random 1000000)))
         (live-cert-dir (truename (uiop:pathname-directory-pathname
                                   (parse-namestring live-cert))))
         (live-key-dir (truename (uiop:pathname-directory-pathname
                                  (parse-namestring live-key)))))
    (unless (equal live-cert-dir live-key-dir)
      (cert-fail "cert ~a and key ~a live in different directories; refusing"
                 live-cert live-key))
    (let ((tmp-cert (stage-into-dir staged-cert live-cert-dir
                                    (format nil ".rotate-cert-~a.pem" tag)))
          (tmp-key (stage-into-dir staged-key live-key-dir
                                   (format nil ".rotate-key-~a.pem" tag))))
      (unwind-protect
           (multiple-value-bind (subject fingerprint not-after)
               (validate-pem-pair tmp-cert tmp-key
                                  :openssl-binary openssl-binary)
             (rename-file tmp-cert (parse-namestring live-cert))
             (rename-file tmp-key (parse-namestring live-key))
             (values subject fingerprint not-after))
        (ignore-errors (delete-file tmp-cert))
        (ignore-errors (delete-file tmp-key))))))
