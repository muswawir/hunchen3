;;;; sni-test.lisp — server-side SNI: several certificates on one port.
;;;;
;;;; cl+ssl only wraps the client half of SNI, so this is a raw C callback
;;;; installed on libssl's global context (sni.lisp). That makes two things
;;;; worth testing and one thing worth testing HARD:
;;;;
;;;;   * the callback picks the certificate the ClientHello asked for;
;;;;   * no name, an unknown name, or SNI disabled keeps the default
;;;;     certificate rather than failing the handshake;
;;;;   * a hostile or broken hello must not take the image down. The
;;;;     callback runs inside libssl's handshake, so the way it fails is
;;;;     the difference between a served page and a dead process.
;;;;
;;;; The exchanges are real: openssl s_client against a real TLS acceptor,
;;;; comparing the SHA-256 fingerprint of the certificate the server
;;;; actually served against the fingerprint of each fixture file.

(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-sni
    :description "SNI: per-host certificate selection through a C callback.")

(fiveam:in-suite :hunchen3-sni)

;;; ---- fixtures ---------------------------------------------------------

(defparameter *sni-fixtures*
  (merge-pathnames "tests/fixtures/" (asdf:system-source-directory :hunchen3)))

(defun %sni-fix (name)
  (namestring (merge-pathnames name *sni-fixtures*)))

(defparameter *sni-default-cert* (%sni-fix "other-cert.pem"))
(defparameter *sni-default-key* (%sni-fix "other-key.pem"))
(defparameter *sni-cert-a* (%sni-fix "rot-a-cert.pem"))
(defparameter *sni-key-a* (%sni-fix "rot-a-key.pem"))
(defparameter *sni-cert-b* (%sni-fix "rot-b-cert.pem"))
(defparameter *sni-key-b* (%sni-fix "rot-b-key.pem"))

(defun %sni-free-port ()
  (let ((s (usocket:socket-listen "127.0.0.1" 0 :reuse-address t)))
    (unwind-protect (usocket:get-local-port s)
      (usocket:socket-close s))))

(defmacro %sni-with-acceptor ((var &key sni) &body body)
  "Start a TLS acceptor on an ephemeral port. SNI nil means no SNI table
   at all, which is the default singleton-certificate behaviour."
  `(let* ((port (%sni-free-port))
          (,var (make-instance 'h2-ssl-acceptor
                               :port port :address "127.0.0.1"
                               :ssl-certificate-file *sni-default-cert*
                               :ssl-privatekey-file *sni-default-key*
                               :sni-certificates ,sni)))
     (hunchentoot:start ,var)
     (unwind-protect (progn ,@body)
       (hunchentoot:stop ,var))))

;;; ---- fingerprint helpers ---------------------------------------------

(defun %sni-local-fp (cert-file)
  "SHA-256 fingerprint of CERT-FILE as openssl prints it."
  (let ((out (uiop:run-program
              (list "timeout" "15" "openssl" "x509" "-in" cert-file
                    "-noout" "-fingerprint" "-sha256")
              :output :string :error-output nil :ignore-error-status t)))
    (%sni-fp-of out)))

(defun %sni-fp-of (text)
  (let ((eq (position #\= text)))
    (and eq (string-trim '(#\Space #\Newline #\Tab)
                         (subseq text (1+ eq))))))

(defun %sni-served-fp (port &key servername)
  "Fingerprint of the certificate served on PORT for SERVERNAME.
   SERVERNAME nil sends no -servername at all, which is the fallback case."
  (let* ((server (if servername (format nil " -servername ~a" servername) ""))
         (cmd (format nil
                      "timeout 15 openssl s_client -connect 127.0.0.1:~d -showcerts~a </dev/null 2>/dev/null | timeout 15 openssl x509 -noout -fingerprint -sha256"
                      port server))
         (out (uiop:run-program (list "sh" "-c" cmd)
                                :output :string :error-output nil
                                :ignore-error-status t)))
    (%sni-fp-of out)))

;;; ---- unit: mapping construction --------------------------------------

(fiveam:test sni-mapping-downcases-and-requires-both-files
  "Names are downcased once, and an entry without a cert or key is dropped:
   a half-configured site must not become a half-installed callback."
  (let* ((good (make-edge-site :hostname "Mixed.Test"
                               :ssl-certificate-file *sni-cert-a*
                               :ssl-privatekey-file *sni-key-a*))
         (no-key (make-edge-site :hostname "nokey.test"
                                 :ssl-certificate-file *sni-cert-b*))
         (mapping (sni-mapping-from-sites (list good no-key))))
    (fiveam:is (= 1 (length mapping)))
    (fiveam:is (string= "mixed.test" (first (first mapping))))
    (fiveam:is (string= *sni-cert-a* (second (first mapping))))))

(fiveam:test sni-mapping-empty-when-no-site-has-a-certificate
  "No site opted in: no mapping, so no callback is ever installed."
  (fiveam:is (null (sni-mapping-from-sites
                    (list (make-edge-site :hostname "plain.test"))))))

(fiveam:test sni-context-is-cached-per-file-pair
  "One SSL_CTX per (cert, key): the handshake path must not rebuild and
   leak a context per connection."
  (sni-clear-context-cache)
  (let ((a (sni-context-for *sni-cert-a* *sni-key-a*))
        (b (sni-context-for *sni-cert-a* *sni-key-a*))
        (c (sni-context-for *sni-cert-b* *sni-key-b*)))
    (fiveam:is (cffi:pointer-eq a b) "same files, same context")
    (fiveam:is (not (cffi:pointer-eq a c)) "different files, different context"))
  (sni-clear-context-cache))

(fiveam:test sni-context-signals-on-a-bad-file
  "A missing certificate signals out of SNI-CONTEXT-FOR; the callback is
   the only place that swallows it."
  (fiveam:signals error
    (sni-context-for "/nonexistent/cert.pem" *sni-key-a*)))

;;; ---- live: the certificate actually served ----------------------------

(fiveam:test sni-selects-certificate-by-servername
  "Two names, two certificates, one TLS port — checked on the wire against
   the fixture fingerprints."
  (%sni-with-acceptor (acc :sni (list (list "a.test" *sni-cert-a* *sni-key-a*)
                                      (list "b.test" *sni-cert-b* *sni-key-b*)))
    (let ((port (hunchentoot:acceptor-port acc))
          (fp-a (%sni-local-fp *sni-cert-a*))
          (fp-b (%sni-local-fp *sni-cert-b*)))
      (fiveam:is (stringp fp-a) "fixture fingerprints are readable")
      (fiveam:is (string= fp-a (%sni-served-fp port :servername "a.test"))
                 "a.test gets rot-a")
      (fiveam:is (string= fp-b (%sni-served-fp port :servername "b.test"))
                 "b.test gets rot-b"))))

(fiveam:test sni-servername-is-case-insensitive
  "DNS names compare case-insensitively; a client sending capitals must not
   silently fall back to the default certificate."
  (%sni-with-acceptor (acc :sni (list (list "a.test" *sni-cert-a* *sni-key-a*)))
    (let ((port (hunchentoot:acceptor-port acc)))
      (fiveam:is (string= (%sni-local-fp *sni-cert-a*)
                          (%sni-served-fp port :servername "A.TeSt"))))))

(fiveam:test sni-unknown-name-keeps-the-default-certificate
  "An unmapped name is answered with the default certificate (NOACK), not
   with a failed handshake."
  (%sni-with-acceptor (acc :sni (list (list "a.test" *sni-cert-a* *sni-key-a*)))
    (let ((port (hunchentoot:acceptor-port acc)))
      (fiveam:is (string= (%sni-local-fp *sni-default-cert*)
                          (%sni-served-fp port :servername "unknown.test"))))))

(fiveam:test sni-with-no-servername-keeps-the-default-certificate
  "Clients that offer no SNI at all (old clients, IP literals) still get a
   certificate."
  (%sni-with-acceptor (acc :sni (list (list "a.test" *sni-cert-a* *sni-key-a*)))
    (let ((port (hunchentoot:acceptor-port acc)))
      (fiveam:is (string= (%sni-local-fp *sni-default-cert*)
                          (%sni-served-fp port))))))

(fiveam:test sni-disabled-is-byte-for-byte-the-old-behaviour
  "No SNI table: the default certificate serves every name, as before."
  (%sni-with-acceptor (acc)
    (let ((port (hunchentoot:acceptor-port acc))
          (fp (%sni-local-fp *sni-default-cert*)))
      (fiveam:is (string= fp (%sni-served-fp port :servername "a.test")))
      (fiveam:is (string= fp (%sni-served-fp port))))))

(fiveam:test sni-hostile-servername-does-not-kill-the-image
  "A ridiculous servername is answered, not fatal: the callback copies at
   most 256 bytes and returns NOACK. Afterwards a normal handshake still
   works, which is the property that matters — a client must not be able to
   end the process by what it puts in the ClientHello."
  (%sni-with-acceptor (acc :sni (list (list "a.test" *sni-cert-a* *sni-key-a*)))
    (let ((port (hunchentoot:acceptor-port acc))
          (long (format nil "~{~a~}" (make-list 250 :initial-element "x"))))
      ;; The hostile hello itself: whatever it serves, it must not throw.
      (let ((served (%sni-served-fp port :servername long)))
        (declare (ignore served)))
      (fiveam:is (string= (%sni-local-fp *sni-cert-a*)
                          (%sni-served-fp port :servername "a.test"))
                 "the acceptor still serves after the hostile hello"))))
