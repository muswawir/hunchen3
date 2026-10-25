;;; cert-rotate-test.lisp — tests for hot TLS rotation.
;;;
;;; Fixtures are committed self-signed pairs (see tests/fixtures).
;;; The expired-certificate branch of VALIDATE-PEM-PAIR is exercised
;;; only through openssl's -checkend (no faketime available to mint
;;; an expired fixture); everything else runs here hermetically.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-cert-rotate
    :description "Validated atomic TLS rotation.")

(fiveam:in-suite :hunchen3-cert-rotate)

(defun %fixture (name)
  (namestring (asdf:system-relative-pathname
               :hunchen3-tests
               (concatenate 'string "tests/fixtures/" name))))

(fiveam:test validate-accepts-good-pair
  (multiple-value-bind (subject fingerprint not-after)
      (validate-pem-pair (%fixture "rot-a-cert.pem")
                         (%fixture "rot-a-key.pem"))
    (fiveam:is (search "rot-a.local" subject))
    (fiveam:is (search "SHA256 Fingerprint=" fingerprint :test #'char-equal))
    (fiveam:is (search "notAfter=" not-after))))

(fiveam:test validate-rejects-mismatched-key
  (fiveam:signals cert-error
    (validate-pem-pair (%fixture "rot-a-cert.pem")
                       (%fixture "rot-b-key.pem"))))

(fiveam:test validate-rejects-garbage
  (fiveam:signals cert-error
    (validate-pem-pair (%fixture "garbage.pem")
                       (%fixture "rot-a-key.pem")))
  (fiveam:signals cert-error
    (validate-pem-pair (%fixture "rot-a-cert.pem")
                       (%fixture "garbage.pem"))))

(fiveam:test validate-rejects-missing-file
  (fiveam:signals cert-error
    (validate-pem-pair (%fixture "no-such-cert.pem")
                       (%fixture "rot-a-key.pem"))))

(defun %with-live-dir (thunk)
  "Call THUNK with a fresh dir holding a rot-a live pair; clean up."
  (let ((dir (uiop:ensure-directory-pathname
              (merge-pathnames
               (format nil "hunchen3-rot-~a/" (random 100000000))
               (uiop:temporary-directory)))))
    (ensure-directories-exist dir)
    (unwind-protect
         (progn
           (uiop:copy-file (%fixture "rot-a-cert.pem")
                           (merge-pathnames "live-cert.pem" dir))
           (uiop:copy-file (%fixture "rot-a-key.pem")
                           (merge-pathnames "live-key.pem" dir))
           (funcall thunk dir))
      (ignore-errors (uiop:delete-directory-tree dir :validate t)))))

(fiveam:test rotate-installs-staged-pair
  (%with-live-dir
   (lambda (dir)
     (multiple-value-bind (subject fingerprint)
         (rotate-ssl-files (merge-pathnames "live-cert.pem" dir)
                           (merge-pathnames "live-key.pem" dir)
                           (%fixture "rot-b-cert.pem")
                           (%fixture "rot-b-key.pem"))
       (declare (ignore fingerprint))
       (fiveam:is (search "rot-b.local" subject))
       ;; The live files now validate as the rot-b pair.
       (multiple-value-bind (live-subject live-fp)
           (validate-pem-pair (merge-pathnames "live-cert.pem" dir)
                              (merge-pathnames "live-key.pem" dir))
         (fiveam:is (search "rot-b.local" live-subject))
         (multiple-value-bind (staged-subject staged-fp)
             (validate-pem-pair (%fixture "rot-b-cert.pem")
                                (%fixture "rot-b-key.pem"))
           (declare (ignore staged-subject))
           (fiveam:is (equal live-fp staged-fp))))))))

(fiveam:test rotate-leaves-live-files-on-bad-staged
  (%with-live-dir
   (lambda (dir)
     (fiveam:signals cert-error
       (rotate-ssl-files (merge-pathnames "live-cert.pem" dir)
                         (merge-pathnames "live-key.pem" dir)
                         (%fixture "rot-b-cert.pem")
                         (%fixture "rot-a-key.pem")))
     ;; Still the original pair.
     (multiple-value-bind (subject)
         (validate-pem-pair (merge-pathnames "live-cert.pem" dir)
                            (merge-pathnames "live-key.pem" dir))
       (fiveam:is (search "rot-a.local" subject))))))

(fiveam:test rotate-refuses-split-directories
  (%with-live-dir
   (lambda (dir)
     (fiveam:signals cert-error
       (rotate-ssl-files (merge-pathnames "live-cert.pem" dir)
                         (%fixture "rot-a-key.pem")
                         (%fixture "rot-b-cert.pem")
                         (%fixture "rot-b-key.pem"))))))

(defun run-cert-rotate-tests ()
  "Run the cert rotation suite. Returns T when all tests pass."
  (fiveam:run! :hunchen3-cert-rotate))
