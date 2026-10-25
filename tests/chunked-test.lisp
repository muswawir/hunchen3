;;; chunked-test.lisp — tests for bounded chunked normalization.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-chunked
    :description "Bounded chunked -> Content-Length.")

(fiveam:in-suite :hunchen3-chunked)

(defun %octets (string)
  (flexi-streams:string-to-octets string :external-format :latin-1))

(defun %wire (string)
  "Octets of STRING with every #D#A read as one CRLF (keeps the
   chunked wire fixtures readable)."
  (%octets (cl-ppcre:regex-replace-all
            "#D#A" string
            (coerce (list #\Return #\Linefeed) 'string))))

(defun %dechunk (string &optional (max 1048576))
  (dechunk-stream (flexi-streams:make-in-memory-input-stream (%wire string))
                  max))

(fiveam:test dechunk-basic
  (fiveam:is (equalp (%dechunk "5#D#AHELLO#D#A0#D#A#D#A")
                     (%octets "HELLO"))))

(fiveam:test dechunk-empty-body
  (fiveam:is (equalp (%dechunk "0#D#A#D#A") #())))

(fiveam:test dechunk-extensions-and-trailers
  (fiveam:is (equalp (%dechunk "5;ext=x#D#AHELLO#D#A2#D#AAB#D#A0#D#AX-T: v#D#A#D#A")
                     (%octets "HELLOAB"))))

(fiveam:test dechunk-keeps-stream-positioned
  (let* ((raw (concatenate '(simple-array (unsigned-byte 8) (*))
                           (%wire "3#D#AABC#D#A0#D#A#D#A")
                           (%octets "NEXT"))))
    (let ((in (flexi-streams:make-in-memory-input-stream raw)))
      (fiveam:is (equalp (dechunk-stream in 100) (%octets "ABC")))
      (fiveam:is (eql (read-byte in) (char-code #\N)))
      (fiveam:is (eql (read-byte in) (char-code #\E))))))

(fiveam:test dechunk-exact-cap-passes
  (fiveam:is (equalp (%dechunk "3#D#AABC#D#A0#D#A#D#A" 3)
                     (%octets "ABC"))))

(fiveam:test dechunk-over-cap-signals
  (fiveam:signals body-too-large
    (%dechunk "4#D#AABCD#D#A0#D#A#D#A" 3)))

(fiveam:test dechunk-huge-claim-does-not-allocate
  ;; A 4GB claim with no data behind it must fail on truncation, fast.
  (fiveam:signals chunk-error
    (%dechunk "FFFFFFFF#D#A" 1048576)))

(fiveam:test dechunk-malformed
  (fiveam:signals chunk-error (%dechunk "ZZ#D#A" 100))
  (fiveam:signals chunk-error (%dechunk "" 100))
  (fiveam:signals chunk-error (%dechunk "5#D#AHEL" 100))
  (fiveam:signals chunk-error (%dechunk "5#D#AHELLOXX0#D#A#D#A" 100)))

(fiveam:test chunked-request-detection
  (fiveam:is-true (chunked-request-p '((:transfer-encoding . "chunked"))))
  (fiveam:is-true (chunked-request-p '((:transfer-encoding . "gzip, chunked"))))
  (fiveam:is-true (chunked-request-p '((:transfer-encoding . "Chunked"))))
  (fiveam:is-false (chunked-request-p '((:transfer-encoding . "chunked, gzip"))))
  (fiveam:is-false (chunked-request-p '((:host . "x")))))

(fiveam:test normalize-rewrites-headers-and-body
  (let* ((acc (make-instance 'chunked-normalizing-mixin
                             :max-normalized-body 100))
         (sock-stream (flexi-streams:make-in-memory-input-stream
                       (%wire "5#D#AHELLO#D#A0#D#A#D#A")))
         (headers '((:host . "x") (:transfer-encoding . "chunked"))))
    (multiple-value-bind (eff-headers body-stream)
        (maybe-normalize-chunked-body acc headers sock-stream)
      (fiveam:is (equal (cdr (assoc :content-length eff-headers :test #'eq)) "5"))
      (fiveam:is-false (assoc :transfer-encoding eff-headers :test #'eq))
      (fiveam:is (equal (cdr (assoc :host eff-headers :test #'eq)) "x"))
      (let ((got (make-array 5 :element-type '(unsigned-byte 8))))
        (read-sequence got body-stream)
        (fiveam:is (equalp got (%octets "HELLO")))))))

(fiveam:test normalize-leaves-plain-requests-alone
  (let* ((acc (make-instance 'chunked-normalizing-mixin))
         (sock-stream (flexi-streams:make-in-memory-input-stream #()))
         (headers '((:host . "x") (:content-length . "3"))))
    (multiple-value-bind (eff-headers eff-stream)
        (maybe-normalize-chunked-body acc headers sock-stream)
      (fiveam:is (eq eff-headers headers))
      (fiveam:is (eq eff-stream sock-stream)))))

(fiveam:test normalize-disabled-passes-through
  (let* ((acc (make-instance 'chunked-normalizing-mixin
                             :normalize-chunked-p nil))
         (sock-stream (flexi-streams:make-in-memory-input-stream #()))
         (headers '((:transfer-encoding . "chunked"))))
    (multiple-value-bind (eff-headers eff-stream)
        (maybe-normalize-chunked-body acc headers sock-stream)
      (fiveam:is (eq eff-headers headers))
      (fiveam:is (eq eff-stream sock-stream)))))

(fiveam:test error-response-shape
  (let ((out (flexi-streams:make-in-memory-output-stream)))
    (respond-body-error out 413 "Request Entity Too Large")
    (let ((txt (flexi-streams:octets-to-string
                (flexi-streams:get-output-stream-sequence out)
                :external-format :latin-1)))
      (fiveam:is (search "HTTP/1.1 413" txt))
      (fiveam:is (search "Connection: close" txt)))))

(defun run-chunked-tests ()
  "Run the chunked suite. Returns T when all tests pass."
  (fiveam:run! :hunchen3-chunked))
