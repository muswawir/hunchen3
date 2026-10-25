;;; tls-close-test.lisp — a response delimited by close must not be truncated.
;;;
;;; Hunchentoot's PROCESS-CONNECTION ends a connection with
;;; (CLOSE STREAM :ABORT T). CL+SSL's :ABORT T branch frees the SSL handle
;;; without SSL_shutdown, so the client never receives close_notify: the
;;; response arrives complete and the *read* still fails. Measured on the box
;;; that had run nginx — every https www -> apex 301 answered 301 and then
;;; "curl: (56) OpenSSL SSL_read: unexpected eof while reading", five tries
;;; out of five, while keep-alive 200s were clean (there the client closes
;;; first and never sees the abort).
;;;
;;; The suite drives a real TLS client with Connection: close and reads until
;;; EOF. Truncation shows up as an SSL error at EOF, which is exactly what a
;;; browser's or a monitor's client sees.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-tls-close
    :description "Server-initiated closes must send close_notify.")

(fiveam:in-suite :hunchen3-tls-close)

(defun %close-sh (fmt &rest args)
  (uiop:run-program (list "sh" "-c" (apply #'format nil fmt args))
                    :output :string :error-output :output :ignore-error-status t))

(defun %close-free-port ()
  (let ((s (usocket:socket-listen "127.0.0.1" 0 :reuse-address t)))
    (unwind-protect (usocket:get-local-port s)
      (usocket:socket-close s))))

(defun %close-fixture (dir)
  "A self-signed localhost certificate: this suite is about the shutdown, not
   about chains, so it deliberately shares no fixture with that one."
  (%close-sh "cd '~a' && openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' >/dev/null 2>&1" dir)
  (let ((cert (format nil "~a/c.pem" dir)) (key (format nil "~a/k.pem" dir)))
    (unless (and (probe-file cert) (probe-file key))
      (error "close fixture did not produce a certificate"))
    (list :cert cert :key key)))

(defun %close-probe (port dir)
  "One TLS request with Connection: close, read to EOF by s_client.
   Returns (values TEXT TRUNCATED-P). s_client reports a missing close_notify
   as \"unexpected eof while reading\" on stderr, which is the same verdict
   prod produced for the www redirect."
  (let ((req (format nil "~a/req.txt" dir)))
    (with-open-file (out req :direction :output :if-exists :supersede)
      ;; CR/LF are characters here, and both encodings SBCL might pick write
      ;; them as 0x0D 0x0A: the request must go out with wire line endings.
      (write-string (format nil "GET / HTTP/1.1~C~CHost: localhost~C~CConnection: close~C~C~C~C"
                            #\Return #\Newline #\Return #\Newline
                            #\Return #\Newline #\Return #\Newline)
                    out))
    (let ((text (%close-sh "timeout 25 openssl s_client -connect 127.0.0.1:~d -quiet < '~a' 2>&1" port req)))
      (values text (and (search "unexpected eof" text) t)))))

(fiveam:test server-initiated-close-ends-with-close-notify
  "Two connections in a row: the reply arrives, and the read after it reaches
   EOF cleanly instead of failing with an unexplained-eof SSL error."
  (let* ((dir (string-trim '(#\Space #\Newline)
                           (uiop:run-program "mktemp -d /tmp/hunchen3-close-test.XXXXXX"
                                             :output '(:string :stripped t))))
         (f (%close-fixture dir)))
    (unwind-protect
         (let* ((port (%close-free-port))
                (acceptor (make-instance 'h2-ssl-acceptor
                                         :port port :address "127.0.0.1"
                                         :message-log-destination nil
                                         :ssl-certificate-file (getf f :cert)
                                         :ssl-privatekey-file (getf f :key))))
           (hunchentoot:start acceptor)
           (unwind-protect
                (dotimes (i 2)
                  (multiple-value-bind (text truncated) (%close-probe port dir)
                    (fiveam:is (search "HTTP/1.1" text)
                               (format nil "connection ~a got no reply:~%~a" (1+ i) text))
                    (fiveam:is (not truncated)
                               (format nil "connection ~a: the server closed without close_notify:~%~a"
                                       (1+ i) text))))
             (hunchentoot:stop acceptor)))
      (%close-sh "rm -rf '~a'" dir))))
