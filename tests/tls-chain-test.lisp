;;; tls-chain-test.lisp — the edge must send the WHOLE chain, not the leaf.
;;;
;;; Measured on the box that had run nginx: fullchain.pem held four
;;; certificates, the wire showed one ("0 s:CN = deepreed.com" and no "1 s:"
;;; line), and every client answered alert 48 / "unable to get local issuer
;;; certificate". nginx had sent the chain from that same file, because it
;;; reads the file as a chain. cl+ssl's MAKE-SSL-SERVER-STREAM installs the
;;; leaf per SSL object (INSTALL-KEY-AND-CERT -> SSL_use_certificate_file) and
;;; takes no chain argument, so the extra certificates were never loaded. The
;;; SNI path was fine — it builds its own context with
;;; SSL_CTX_use_certificate_chain_file — which is why a per-name handshake
;;; looked right while the default one did not.
;;;
;;; This suite builds a real CA -> intermediate -> leaf chain with openssl (no
;;; network) and pins the property a client actually depends on: a verifier
;;; that trusts ONLY the root accepts the connection.
;;;
;;; The openssl extension files are written from Lisp, not with shell printf:
;;; a backslash escape inside a Lisp string is a reader artifact, and a mangled
;;; extension file makes openssl emit a certificate that looks fine and does
;;; not verify — which is exactly how the first version of this suite failed.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-tls-chain
    :description "The served TLS chain reaches the client, not just the leaf.")

(fiveam:in-suite :hunchen3-tls-chain)

(defun %chain-sh (fmt &rest args)
  "Run one shell line. Callers keep every command on a single line."
  (uiop:run-program (list "sh" "-c" (apply #'format nil fmt args))
                    :output :string :error-output :output :ignore-error-status t))

(defun %chain-write-lines (path lines)
  (with-open-file (out path :direction :output :if-exists :supersede)
    (dolist (line lines)
      (write-line line out)))
  path)

(defun %chain-count (needle haystack)
  (loop with n = 0 with start = 0
        for pos = (search needle haystack :start2 start)
        while pos
        do (incf n) (setf start (+ pos (length needle)))
        finally (return n)))

(defun %chain-free-port ()
  (let ((s (usocket:socket-listen "127.0.0.1" 0 :reuse-address t)))
    (unwind-protect (usocket:get-local-port s)
      (usocket:socket-close s))))

(defun %chain-fixture (dir)
  "Write a root CA, an intermediate and a localhost leaf into DIR, then the
   fullchain in the order a server must send: leaf, intermediate, root.
   Returns a plist of :ca :chain :key. Signals when openssl failed, so a
   broken fixture can never be mistaken for a broken server."
  (let ((ca (format nil "~a/ca.pem" dir))
        (chain (format nil "~a/fullchain.pem" dir))
        (key (format nil "~a/leaf.key" dir)))
    (%chain-write-lines (format nil "~a/int.ext" dir)
                        '("basicConstraints=critical,CA:TRUE"
                          "keyUsage=critical,keyCertSign,cRLSign"
                          "subjectKeyIdentifier=hash"
                          "authorityKeyIdentifier=keyid"))
    (%chain-write-lines (format nil "~a/leaf.ext" dir)
                        '("subjectAltName=DNS:localhost"
                          "basicConstraints=CA:FALSE"
                          "keyUsage=critical,digitalSignature,keyEncipherment"
                          "extendedKeyUsage=serverAuth"
                          "authorityKeyIdentifier=keyid"))
    (flet ((must (cmd)
             (%chain-sh "cd '~a' && ~a" dir cmd)))
      (must "openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj '/CN=Chain Test Root' -addext 'basicConstraints=critical,CA:TRUE' >/dev/null 2>&1")
      (must "openssl req -newkey rsa:2048 -nodes -keyout int.key -out int.csr -subj '/CN=Chain Test Intermediate' >/dev/null 2>&1")
      (must "openssl x509 -req -in int.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out int.pem -days 2 -extfile int.ext >/dev/null 2>&1")
      (must "openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj '/CN=localhost' >/dev/null 2>&1")
      (must "openssl x509 -req -in leaf.csr -CA int.pem -CAkey int.key -CAcreateserial -out leaf.pem -days 2 -extfile leaf.ext >/dev/null 2>&1")
      (must "cat leaf.pem int.pem ca.pem > fullchain.pem"))
    (dolist (f (list ca chain key))
      (unless (and (probe-file f) (plusp (with-open-file (in f) (file-length in))))
        (error "chain fixture did not produce ~a" f)))
    (let ((n (with-open-file (in chain :external-format :latin-1)
               (loop for line = (read-line in nil) while line
                     count (search "BEGIN CERTIFICATE" line)))))
      (unless (= n 3)
        (error "chain fixture wrote ~a certificate(s), wanted 3" n)))
    (list :ca ca :chain chain :key key)))

(fiveam:test served-chain-carries-the-intermediate
  "Three certificates in the file, three on the wire — and a client that
   trusts only the root verifies the connection."
  (let* ((dir (string-trim '(#\Space #\Newline)
                           (uiop:run-program "mktemp -d /tmp/hunchen3-chain-test.XXXXXX"
                                             :output '(:string :stripped t))))
         (f (%chain-fixture dir)))
    (unwind-protect
         (let* ((port (%chain-free-port))
                (acceptor (make-instance 'h2-ssl-acceptor
                                         :port port :address "127.0.0.1"
                                         ;; s_client hangs up right after -showcerts;
                                         ;; the server's "unexpected eof" warning is
                                         ;; true and irrelevant here, and this suite
                                         ;; is part of a run that must stay quiet.
                                         :message-log-destination nil
                                         :ssl-certificate-file (getf f :chain)
                                         :ssl-privatekey-file (getf f :key))))
           (hunchentoot:start acceptor)
           (unwind-protect
                (let* ((show (%chain-sh "timeout 20 openssl s_client -connect 127.0.0.1:~d -servername localhost -showcerts </dev/null 2>/dev/null" port))
                       (served (%chain-count "BEGIN CERTIFICATE" show)))
                  (fiveam:is (>= served 3)
                             (format nil "expected leaf+intermediate+root on the wire, saw ~a cert(s). s_client said:~%~a" served show))
                  (fiveam:is (search "1 s:" show)
                             "the intermediate has to be in the served list")
                  (let ((verified (%chain-sh "timeout 20 openssl s_client -connect 127.0.0.1:~d -servername localhost -CAfile '~a' </dev/null 2>&1" port (getf f :ca))))
                    (fiveam:is (search "Verify return code: 0 (ok)" verified)
                               (format nil "a client trusting only the root must verify; it said:~%~a" verified))))
             (hunchentoot:stop acceptor)))
      (%chain-sh "rm -rf '~a'" dir))))
