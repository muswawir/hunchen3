;;; h2-stream-test.lisp — H2 responses stream instead of being captured.
;;;
;;; The dispatch path (DISPATCH-H2-STREAM-STREAMING, src/h2-stream.lisp) runs
;;; Hunchentoot's pipeline with a binary sink underneath: the sink emits
;;; HEADERS at the blank line, then DATA frames as bytes arrive, stripping
;;; chunked framing. There is no full H2 wire harness in the repo (unlike
;;; h3's pipe-transport), so this suite drives the dispatch function directly
;;; with an in-memory connection stream and reads the frames back with
;;; READ-FRAME — the same bytes a peer would see.
;;;
;;; What is pinned:
;;;   * Non-ASCII text (U+2019, U+00E9, CJK) arrives as exact UTF-8, both as
;;;     a returned string body and as text FORMATted to the reply stream
;;;     after SEND-HEADERS: a latin-1 stream folded these to lone bytes or
;;;     question marks (or errored and sent an empty body).
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-h2-stream
    :description "H2 responses stream (HEADERS then DATA per write).")

(fiveam:in-suite :hunchen3-h2-stream)

(defparameter *h2s-unicode-text*
  (concatenate 'string "caf" (string (code-char #xE9)) " it"
               (string (code-char #x2019)) "s done "
               (string (code-char #x4E2D)) (string (code-char #x6587)))
  "Non-ASCII body: U+00E9 (latin-1-encodable, so a latin-1 stream emits it
   as one lone invalid byte), U+2019 and CJK (not latin-1-encodable at all).
   Under the old :latin-1 stream even writing this text signalled an
   encoding error; the reply went out with an empty body.")

(defun %h2s-unicode-expected ()
  "The wire bytes *H2S-UNICODE-TEXT* must arrive as: its UTF-8 encoding."
  (flexi-streams:string-to-octets *h2s-unicode-text* :external-format :utf-8))

(hunchentoot:define-easy-handler (h2s-unicode-return :uri "/h2s-unicode-return") ()
  "Returns the non-ASCII text as a string body. Hunchentoot UTF-8-encodes
   string bodies itself, so this shape survived even the latin-1 stream;
   it pins that the fix keeps the working path working."
  (setf (hunchentoot:content-type*) "text/plain; charset=utf-8")
  *h2s-unicode-text*)

(hunchentoot:define-easy-handler (h2s-unicode-direct :uri "/h2s-unicode-direct") ()
  "FORMATs the non-ASCII text straight to the reply stream after
   SEND-HEADERS — the character-write path the latin-1 stream corrupted.
   Content-Length is set so Hunchentoot skips chunking and SEND-HEADERS
   returns the reply stream itself; the FORMAT below then writes CHARACTERS
   through it, and the stream's external format decides the bytes."
  (setf (hunchentoot:content-type*) "text/plain; charset=utf-8")
  (let ((octets (%h2s-unicode-expected)))
    (setf (hunchentoot:header-out :content-length) (length octets))
    (let ((s (hunchentoot:send-headers)))
      (format s "~a" *h2s-unicode-text*)
      (finish-output s)))
  nil)

(defun %h2s-request-headers (path)
  `((":method" . "GET") (":path" . ,path)
    (":scheme" . "http") (":authority" . "example.com")))

(hunchentoot:define-easy-handler (h2s-cookie-echo :uri "/h2s-cookie-echo") ()
  "Echo what Hunchentoot sees for Cookie: the raw combined field and the
   parsed auth-style cookie. Split Cookie fields must arrive combined."
  (setf (hunchentoot:content-type*) "text/plain")
  (format nil "~a|~a"
          (or (hunchentoot:header-in* :cookie) "-")
          (or (hunchentoot:cookie-in "b") "-")))

(defun %h2s-serve-headers (acc headers)
  "Drive one request with explicit HEADERS through
   DISPATCH-H2-STREAM-STREAMING with an in-memory connection stream;
   read the frames back the way a peer would. Returns (status headers
   body)."
  (let ((out (flexi-streams:make-in-memory-output-stream
              :element-type '(unsigned-byte 8))))
    (let ((conn (make-h2-conn :acceptor acc :socket nil :stream out
                              :remote '("127.0.0.1" 9999)
                              :local '("127.0.0.1" 443))))
      (dispatch-h2-stream-streaming conn 1 headers nil 0)
      (let* ((bytes (flexi-streams:get-output-stream-sequence out))
             (in (flexi-streams:make-in-memory-input-stream bytes))
             (dctx (make-hpack-context))
             (fragments (make-ub8 64))
             (status nil)
             (headers nil)
             (body (make-ub8 64)))
        (loop for f = (read-frame in) while f do
          (case (frame-type f)
            (#.+frame-headers+
             (ub8-append fragments (frame-payload f))
             (when (logbitp 2 (frame-flags f))
               (setf headers (hpack-decode-block dctx (ub8-finish fragments))
                     status (cdr (assoc ":status" headers :test #'string=)))
               (setf fragments (make-ub8 64))))
            (#.+frame-continuation+
             (ub8-append fragments (frame-payload f))
             (when (logbitp 2 (frame-flags f))
               (setf headers (hpack-decode-block dctx (ub8-finish fragments))
                     status (cdr (assoc ":status" headers :test #'string=)))
               (setf fragments (make-ub8 64))))
            (#.+frame-data+
             (ub8-append body (frame-payload f)))
            (otherwise nil)))
        (values status headers (ub8-finish body))))))

(defun %h2s-serve-one (acc path)
  "Drive one request through DISPATCH-H2-STREAM-STREAMING with an
   in-memory connection stream; read the frames back the way a peer
   would. Returns (status headers body)."
  (%h2s-serve-headers acc (%h2s-request-headers path)))

(defmacro %with-h2s-acceptor ((acc) &body body)
  "Easy acceptor on an OS-assigned port; nothing listens on it during
   these tests (dispatch writes to memory), so the port is only a formality."
  `(let ((,acc (make-instance 'hunchentoot:easy-acceptor
                              :port 0 :address "127.0.0.1")))
     (hunchentoot:start ,acc)
     (unwind-protect (progn ,@body)
       (ignore-errors (hunchentoot:stop ,acc)))))

(fiveam:test h2-unicode-returned-string-is-utf8
  "A returned non-ASCII string body arrives as its exact UTF-8 bytes."
  (%with-h2s-acceptor (acc)
    (multiple-value-bind (status headers body)
        (%h2s-serve-one acc "/h2s-unicode-return")
      (declare (ignore headers))
      (let ((expected (%h2s-unicode-expected)))
        (fiveam:is (equal status "200"))
        (fiveam:is (equalp body expected)
                   "body is the UTF-8 encoding of the text")
        (fiveam:is (null (find 63 body))
                   "no 0x3F substitution byte anywhere")
        (format t "~&h2-unicode-return len=~a~%" (length body))))))

(fiveam:test h2-unicode-direct-write-is-utf8
  "Text FORMATted to the reply stream after SEND-HEADERS arrives as its
   exact UTF-8 bytes. Under the old latin-1 stream this signalled an
   encoding error inside the handler and the body went out empty."
  (%with-h2s-acceptor (acc)
    (multiple-value-bind (status headers body)
        (%h2s-serve-one acc "/h2s-unicode-direct")
      (declare (ignore headers))
      (let ((expected (%h2s-unicode-expected)))
        (fiveam:is (equal status "200"))
        (fiveam:is (equalp body expected)
                   "body is the UTF-8 encoding of the text")
        (fiveam:is (null (find 63 body))
                   "no 0x3F substitution byte anywhere")
        (format t "~&h2-unicode-direct len=~a~%" (length body))))))

(fiveam:test h2-merge-split-cookies-keeps-order
  "Only :COOKIE merges, into one entry where the first one was."
  (fiveam:is (equal (merge-split-cookies '((:x . "1")))
                    '((:x . "1"))))
  (fiveam:is (equal (merge-split-cookies '((:x . "1") (:cookie . "a=1")))
                    '((:x . "1") (:cookie . "a=1"))))
  (fiveam:is (equal (merge-split-cookies '((:x . "1") (:cookie . "a=1")
                                            (:other . "z") (:cookie . "b=2")))
                    '((:x . "1") (:cookie . "a=1; b=2") (:other . "z")))))

(fiveam:test h2-split-cookie-fields-are-combined
  "Split Cookie fields arrive as one \"; \"-joined field, auth cookie last."
  (%with-h2s-acceptor (acc)
    (let ((headers (append (%h2s-request-headers "/h2s-cookie-echo")
                           '(("cookie" . "a=1") ("cookie" . "b=2")))))
      (multiple-value-bind (status resp-headers body)
          (%h2s-serve-headers acc headers)
        (declare (ignore resp-headers))
        (fiveam:is (equal status "200"))
        (fiveam:is (equal (flexi-streams:octets-to-string body :external-format :utf-8)
                          "a=1; b=2|2")
                   "handler sees the combined field and finds cookie b: ~a"
                   (flexi-streams:octets-to-string body :external-format :utf-8))))))

(defun run-h2-stream-tests ()
  "Run the H2 streaming suite. Returns T when all tests pass."
  (fiveam:run! :hunchen3-h2-stream))
