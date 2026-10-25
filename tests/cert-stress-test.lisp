;;; cert-stress-test.lisp — stress hot TLS rotation without restart.
;;;
;;; ROTATE-SSL-FILES swaps live cert/key files atomically; these tests
;;; hammer that promise: dozens of alternating rotations with a live
;;; validation after every one (including failed garbage attempts),
;;; concurrent validators reading the live pair mid-rotation (rename
;;; atomicity means they must never observe a half-written pair),
;;; concurrent rotators racing each other, and finally a live
;;; Hunchentoot ssl-acceptor serving real handshakes while rotations
;;; land — new connections must serve the NEW cert with no restart,
;;; and a connection established before the rotations must stay up.
(in-package #:hunchen3)

(fiveam:in-suite :hunchen3-cert-rotate)

(defparameter *rotate-stress-rounds* 24
  "Alternating rotations in the sequential stress test.")

(defparameter *rotate-stress-validate-rounds* 120
  "Live-pair validations the background validator performs while the
   main thread rotates.")

(defparameter *rotate-stress-racer-rounds* 15
  "Rotations per thread in the concurrent-rotator test.")

(defun %live-subject (dir)
  "Subject of the currently live pair in DIR."
  (multiple-value-bind (subject fingerprint not-after)
      (validate-pem-pair (merge-pathnames "live-cert.pem" dir)
                         (merge-pathnames "live-key.pem" dir))
    (declare (ignore fingerprint not-after))
    subject))

(defun %live-fingerprint (dir)
  (nth-value 1 (validate-pem-pair (merge-pathnames "live-cert.pem" dir)
                                 (merge-pathnames "live-key.pem" dir))))

(fiveam:test rotate-stress-alternating
  "24 alternating a/b rotations, a garbage attempt every 7th, live
   pair validated after every step (failures must leave live files
   untouched)."
  (%with-live-dir
   (lambda (dir)
     (let ((live-cert (merge-pathnames "live-cert.pem" dir))
           (live-key (merge-pathnames "live-key.pem" dir))
           (ok 0)
           (cur :a))
       (declare (type fixnum ok))
       (dotimes (i *rotate-stress-rounds*)
         (if (zerop (mod (1+ i) 7))
             ;; Garbage staged pair: must signal, live untouched.
             (let ((before-subject (%live-subject dir))
                   (before-fp (%live-fingerprint dir)))
               (fiveam:signals cert-error
                 (rotate-ssl-files live-cert live-key
                                   (%fixture "garbage.pem")
                                   (%fixture "rot-a-key.pem")))
               (fiveam:is (search (if (eq cur :b) "rot-b.local" "rot-a.local")
                                  before-subject))
               (fiveam:is (equal before-fp (%live-fingerprint dir))))
             ;; Rotate to the other side; track it explicitly since
             ;; garbage rounds do not flip the live side.
             (let ((want-b (eq cur :a)))
               (multiple-value-bind (subject fingerprint)
                   (rotate-ssl-files live-cert live-key
                                     (%fixture (if want-b "rot-b-cert.pem"
                                                   "rot-a-cert.pem"))
                                     (%fixture (if want-b "rot-b-key.pem"
                                                   "rot-a-key.pem")))
                 (declare (ignore fingerprint))
                 (fiveam:is (search (if want-b "rot-b.local" "rot-a.local")
                                    subject))
                 (setf cur (if want-b :b :a))
                 (incf ok)))))
       ;; 21 clean rotations from :a land on :b.
       (fiveam:is (search "rot-b.local" (%live-subject dir)))
         (format t "~&[rotate] ~D clean rotations, garbage attempts rejected~%" ok)))))

(fiveam:test rotate-stress-concurrent-validate
  "A validator thread hammers the live pair while the main thread rotates 20x:
   no reader ever observes a broken pair. Each rename is atomic, so a
   half-written file is impossible; the two-file swap can pair two
   generations for microseconds, which the validator retries once — a
   mismatch that persists is the failure."
  (%with-live-dir
   (lambda (dir)
     (let ((live-cert (merge-pathnames "live-cert.pem" dir))
           (live-key (merge-pathnames "live-key.pem" dir))
           (failures 0)
           (reads 0)
           (stop nil))
       (declare (type fixnum failures reads))
       (let ((validator
               (bt:make-thread
                (lambda ()
                  (dotimes (i *rotate-stress-validate-rounds*)
                    (when stop (return))
                    (handler-case
                        (progn
                          (validate-pem-pair live-cert live-key)
                          (incf reads))
                      (cert-error ()
                        ;; The pair is two renames, not one: a read that spans
                        ;; the swap can pair one generation's cert with the
                        ;; other's key. That window is microseconds and never
                        ;; survives, so retry once — only a mismatch that
                        ;; PERSISTS is a real failure (a half-written or
                        ;; corrupt file, which is what this test is for).
                        (handler-case
                            (progn
                              (validate-pem-pair live-cert live-key)
                              (incf reads))
                          (cert-error () (incf failures)))))))
                :name "hunchen3/rotate-validate")))
         (dotimes (i 20)
           (rotate-ssl-files live-cert live-key
                             (%fixture (if (evenp i) "rot-b-cert.pem" "rot-a-cert.pem"))
                             (%fixture (if (evenp i) "rot-b-key.pem" "rot-a-key.pem"))))
         (setf stop t)
         (bt:join-thread validator)
         (fiveam:is (> reads 0))
         (fiveam:is (zerop failures))
         (format t "~&[rotate] ~D concurrent validations, ~D failures~%"
                 reads failures))))))

(fiveam:test rotate-stress-concurrent-rotations
  "Two rotators race (15 installs each, fixed sides): last writer
   wins, and the final live pair always validates."
  (%with-live-dir
   (lambda (dir)
     (let ((live-cert (merge-pathnames "live-cert.pem" dir))
           (live-key (merge-pathnames "live-key.pem" dir))
           (errors nil))
       (labels ((racer (cert key)
                  (lambda ()
                    (dotimes (i *rotate-stress-racer-rounds*)
                      (handler-case
                          (rotate-ssl-files live-cert live-key
                                            (%fixture cert) (%fixture key))
                        (error (e)
                          (push e errors)))))))
         (let ((a (bt:make-thread (racer "rot-a-cert.pem" "rot-a-key.pem")
                                  :name "hunchen3/rotate-racer-a"))
               (b (bt:make-thread (racer "rot-b-cert.pem" "rot-b-key.pem")
                                  :name "hunchen3/rotate-racer-b")))
           (bt:join-thread a)
           (bt:join-thread b)))
       (fiveam:is (null errors))
       (let ((subject (%live-subject dir)))
         (fiveam:is (or (search "rot-a.local" subject)
                        (search "rot-b.local" subject)))
         (format t "~&[rotate] racers done, live pair is ~a~%"
                 (if (search "rot-a.local" subject) "rot-a" "rot-b")))))))

;;; ---- live server: new certs served with no restart ----

(hunchentoot:define-easy-handler (rot-probe-hello :uri "/rot-probe") ()
  (setf (hunchentoot:content-type*) "text/plain")
  "rot-probe-ok")

(defclass ssl-easy-acceptor (hunchentoot:easy-acceptor
                            hunchentoot:ssl-acceptor)
  ()
  (:documentation "TLS acceptor with easy-handler dispatch
   (ssl-acceptor alone inherits the base 404 dispatcher)."))

(defun %sclient-lines (port &rest extra-args)
  "One-shot s_client handshake: return stdout lines (chain + PEM)."
  (uiop:run-program (append (list "openssl" "s_client" "-connect"
                                  (format nil "127.0.0.1:~D" port))
                            extra-args)
                    :input "" :output :lines :error-output nil
                    :ignore-error-status t :timeout 30))

(defun %served-fingerprint (port)
  "SHA256 fingerprint of the certificate a fresh handshake serves."
  (let ((lines (%sclient-lines port "-showcerts"))
        (pem nil) (collecting nil))
    (dolist (line lines)
      (cond ((search "BEGIN CERTIFICATE" line)
             (setf collecting t)
             (push line pem))
            (collecting
             (push line pem)
             (when (search "END CERTIFICATE" line)
               (return)))))
    (fiveam:is (not (null pem)))
    (let ((tmp (merge-pathnames "hunchen3-served-cert.pem"
                                (uiop:temporary-directory))))
      (unwind-protect
           (progn
             (with-open-file (o tmp :direction :output :if-exists :supersede)
               (dolist (line (nreverse pem))
                 (write-line line o)))
             (let ((out (uiop:run-program (list "openssl" "x509" "-noout"
                                                "-fingerprint" "-sha256"
                                                "-in" (namestring tmp))
                                          :output :lines :error-output nil
                                          :ignore-error-status t :timeout 30)))
               (fiveam:is (= (length out) 1))
               (first out)))
        (ignore-errors (delete-file tmp))))))

(defun %sclient-get (in out path)
  "HTTP/1.1 GET over a held-open s_client channel; returns (status
   body). Framed reads only, so a silent server fails the test
   instead of hanging it."
  (write-string (format nil "GET ~A HTTP/1.1~C~CHost: x~C~C~C~C"
                        path #\Return #\Linefeed #\Return #\Linefeed #\Return #\Linefeed)
                in)
  (force-output in)
  (let ((status (read-line out nil nil)))
    (fiveam:is (not (null status)))
    (let ((headers nil))
      (loop for line = (read-line out nil nil)
            for stripped = (and line (string-trim '(#\Space #\Tab #\Return) line))
            while (and stripped (plusp (length stripped)))
            do (push stripped headers))
      (let* ((cl-line (find "Content-Length:" headers :test #'search))
             (cl (or (and cl-line
                          (parse-integer (string-trim '(#\Space #\Tab)
                                                      (subseq cl-line
                                                              (length "Content-Length:")))
                                         :junk-allowed t))
                     0)))
        (let ((body (make-string cl)))
          (dotimes (i cl)
            (setf (char body i) (read-char out)))
          (values status body))))))

(fiveam:test rotate-stress-no-restart-live-tls
  "Live ssl-acceptor: rotate 6x with no restart. New handshakes serve
   the new cert (fingerprint match); a pre-rotation connection keeps
   working."
  (%with-live-dir
   (lambda (dir)
     (let* ((live-cert (merge-pathnames "live-cert.pem" dir))
            (live-key (merge-pathnames "live-key.pem" dir))
            (acc (make-instance 'ssl-easy-acceptor
                                 :port 0 :address "127.0.0.1"
                                 :ssl-certificate-file (namestring live-cert)
                                 :ssl-privatekey-file (namestring live-key))))
       (hunchentoot:start acc)
       (unwind-protect
            (let ((port (hunchentoot:acceptor-port acc)))
              (fiveam:is (plusp port))
              ;; Keep-alive connection established BEFORE rotations.
              (let ((proc (uiop:launch-program
                           (list "openssl" "s_client" "-quiet"
                                 "-connect" (format nil "127.0.0.1:~D" port))
                           :input :stream :output :stream :error-output nil)))
                (unwind-protect
                     (let ((in (uiop:process-info-input proc))
                           (out (uiop:process-info-output proc)))
                       (multiple-value-bind (status body)
                           (%sclient-get in out "/rot-probe")
                         (fiveam:is (search "200" status))
                         (fiveam:is (equal body "rot-probe-ok")))
                       ;; Six rotations land while the connection sits open.
                       (dotimes (i 6)
                         (let ((want-b (evenp i)))
                           (multiple-value-bind (subject fingerprint)
                               (rotate-ssl-files live-cert live-key
                                                 (%fixture (if want-b "rot-b-cert.pem"
                                                               "rot-a-cert.pem"))
                                                 (%fixture (if want-b "rot-b-key.pem"
                                                               "rot-a-key.pem")))
                             (declare (ignore fingerprint))
                             (fiveam:is (search (if want-b "rot-b.local" "rot-a.local")
                                                subject)))))
                       ;; Fresh handshakes serve the NEW (rot-a) cert.
                       (fiveam:is (equal (%served-fingerprint port)
                                         (%live-fingerprint dir)))
                       ;; The pre-rotation connection still works.
                       (multiple-value-bind (status body)
                           (%sclient-get in out "/rot-probe")
                         (fiveam:is (search "200" status))
                         (fiveam:is (equal body "rot-probe-ok")))
                       (format t "~&[rotate] 6 live rotations, new cert served, old conn alive~%"))
                  (ignore-errors (uiop:close-streams proc))
                  (ignore-errors (uiop:terminate-process proc)))))
         (hunchentoot:stop acc))))))

(defun run-cert-stress-tests ()
  "Run just the rotation stress tests."
  (fiveam:run! :hunchen3-cert-rotate))
