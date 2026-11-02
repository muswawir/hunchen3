;;; h3-stream-test.lisp — H3 responses stream instead of arriving in one lump.
;;;
;;; The old H3 path ran Hunchentoot's request through SERVE-HEADERS-VIA-H1,
;;; collected the WHOLE HTTP/1.1 reply, and framed it as one HEADERS plus one
;;; DATA frame: an SSE turn arrived at the end, all at once. The streaming
;;; path (src/h3-stream.lisp, mirroring the working h2 sink) emits HEADERS at
;;; the blank line and a DATA frame per handler write, with the last DATA
;;; carrying END.
;;;
;;; What is pinned (all in-process over PIPE-TRANSPORT: no network, no root):
;;;   * SSE over h3: the first DATA frame reaches the transport BEFORE the
;;;     handler has finished producing the stream (arrival TIMESTAMPS of
;;;     successive frames, not just the concatenated body), with inter-frame
;;;     gaps matching the handler's sleeps. The gaps are printed so a run
;;;     shows the delivery shape, not just pass/fail.
;;;   * Same body over h3 streaming vs the buffered path: identical bytes
;;;     after de-chunking (sha256 compare), for a plain (Content-Length) body
;;;     and for a chunked-framed body fed in small slices.
;;;   * A multi-write reply actually produces MULTIPLE DATA frames (a single
;;;     DATA frame means the capture path is back).
;;;   * Non-ASCII text (U+2019, U+00E9, CJK) arrives as exact UTF-8, both as
;;;     a returned string body and as text FORMATted to the reply stream
;;;     after SEND-HEADERS, over streaming and over the capture path
;;;     (SERVE-HEADERS-VIA-H1): a latin-1 stream folded these to lone bytes
;;;     or question marks (or errored and sent an empty body).
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-h3-stream
    :description "H3 responses stream (HEADERS then DATA per write).")

(fiveam:in-suite :hunchen3-h3-stream)

(defun %h3s-octets (string)
  (flexi-streams:string-to-octets string :external-format :latin-1))

(defun %h3s-sha256-hex (octets)
  (ironclad:byte-array-to-hex-string
   (ironclad:digest-sequence :sha256 octets)))

(defun %h3s-now ()
  (/ (float (get-internal-real-time)) internal-time-units-per-second))

(defvar *h3s-handler-done* nil
  "Arrival-stamped by the SSE handler when its last tick is written.")

(hunchentoot:define-easy-handler (h3s-sse :uri "/h3s-sse") ()
  "Three SSE ticks 0.4 s apart, written straight to the reply stream with
   a flush per tick — exactly the shape that used to arrive in one lump.

   SEND-HEADERS first is Hunchentoot's streaming contract: without it the
   ticks would go out before the status line (headers are otherwise sent
   after the handler returns), and with it the reply is chunked-framed,
   which the h3 sink strips."
  (setf (hunchentoot:content-type*) "text/event-stream")
  (setf (hunchentoot:header-out :cache-control) "no-cache")
  ;; SEND-HEADERS returns the BINARY chunked stream — see compress-test.lisp
  ;; and Deepreed's SESS-STREAM-BYTES. Writing a string here signals
  ;; "no applicable method" for STREAM-WRITE-STRING and the reply goes out
  ;; empty with a 200, which is exactly how the first cut of this test failed.
  (let ((bin (hunchentoot:send-headers)))
    (dotimes (i 3)
      (write-sequence
       (flexi-streams:string-to-octets
        (format nil "data: tick~a~C~C" (1+ i) #\Newline #\Newline)
        :external-format :utf-8)
       bin)
      (finish-output bin)
      (unless (= i 2) (sleep 0.4))))
  (setf *h3s-handler-done* (%h3s-now))
  nil)

(hunchentoot:define-easy-handler (h3s-plain :uri "/h3s-plain") ()
  "Fixed 32 KB body (Content-Length framing on the H1 side)."
  (setf (hunchentoot:content-type*) "text/plain")
  (make-string 32768 :initial-element #\x))

(defun %with-h3s-acceptor (thunk &key (port 18083))
  (let ((acc (make-instance 'hunchentoot:easy-acceptor
                            :port port :address "127.0.0.1")))
    (hunchentoot:start acc)
    (unwind-protect (funcall thunk acc)
      (hunchentoot:stop acc))))

(defun %h3s-request-headers (path)
  `((":method" . "GET") (":path" . ,path)
    (":scheme" . "http") (":authority" . "example.com")))

(defun %h3s-read-timed (transport stream-id)
  "Read S2C chunks until END. Returns a list of (frame-type payload end-p
   arrival-time), one entry per H3 frame (each TRANSPORT-SEND is one chunk,
   so one chunk is one frame here)."
  (let ((t0 (%h3s-now))
        (out nil))
    (loop
      (multiple-value-bind (chunk end-p)
          (transport-recv transport stream-id :direction :s2c)
        (let ((at (- (%h3s-now) t0)))
          (dolist (f (h3-split-frames chunk))
            (push (list (car f) (cdr f) end-p at) out)))
        (when end-p (return (nreverse out)))))))

(defun %h3s-data-payloads (frames)
  "Concatenated payload of every DATA frame (the response body)."
  (let ((v (make-ub8 64)))
    (dolist (f frames)
      (when (= (first f) +h3-frame-data+)
        (ub8-append v (second f))))
    (ub8-finish v)))

(fiveam:test h3-streams-sse-incrementally
  "SSE over h3: DATA frames arrive as the handler writes, not in one lump."
  (%with-h3s-acceptor
   (lambda (acc)
     (setf *h3s-handler-done* nil)
     (let ((tp (make-instance 'pipe-transport)))
       (let ((server (bt:make-thread
                      (lambda () (h3-serve-transport acc tp :count 1))
                      :name "hunchen3/h3s-test-serve")))
         ;; Client side: open a stream and GET the SSE endpoint.
         (let ((sid (transport-open-stream tp)))
           (transport-send
            tp sid
            (h3-encode-frame +h3-frame-headers+
                             (qpack-encode-block (%h3s-request-headers
                                                  "/h3s-sse")))
            :end t)
           (let ((frames (%h3s-read-timed tp sid)))
             (bt:join-thread server)
             (let* ((headers (find +h3-frame-headers+ frames :key #'first))
                    (data (remove-if-not (lambda (f)
                                           (= (first f) +h3-frame-data+))
                                         frames))
                    (payload-data (remove-if (lambda (f)
                                               (zerop (length (second f))))
                                             data))
                    (gaps (loop for a in payload-data
                                for b in (rest payload-data)
                                collect (- (fourth b) (fourth a)))))
               (fiveam:is (not (null headers)) "HEADERS arrived")
               (fiveam:is (= 3 (length payload-data))
                         "three payload DATA frames, one per tick —
                          a single DATA frame means the capture path is back")
               (fiveam:is (not (null *h3s-handler-done*)))
               ;; The first tick lands ~at once, well before the handler
               ;; is done (~0.8 s of sleeps); each later tick lands ~0.4 s
               ;; after the previous one.
               (fiveam:is (< (fourth (first payload-data)) 0.7)
                           "first DATA arrives before the stream is done")
               (dolist (g gaps)
                 (fiveam:is (<= 0.2 g 1.5)
                            "inter-tick gap matches the handler sleep"))
               (format t "~&h3-sse arrival times (s): ~{~,3f ~} gaps: ~{~,3f ~}~%"
                       (mapcar #'fourth payload-data) gaps)))))))))

(fiveam:test h3-streaming-plain-body-matches-buffered
  "Same plain body over h3 streaming vs the buffered path: sha256-identical."
  (%with-h3s-acceptor
   (lambda (acc)
     (let* ((req-headers (%h3s-request-headers "/h3s-plain"))
            (req-body (make-array 0 :element-type '(unsigned-byte 8)))
            ;; The buffered path: whole reply first, then split + frame.
            (raw (serve-headers-via-h1 acc nil '("127.0.0.1" 9999)
                                      '("127.0.0.1" 443) req-headers req-body))
            (sep (search #(13 10 13 10) raw))
            (buf-head (subseq raw 0 sep))
            (buf-body (subseq raw (+ sep 4))))
       (multiple-value-bind (buf-status buf-alist) (parse-h1-head buf-head)
         (declare (ignore buf-alist))
         (fiveam:is (equal buf-status "200"))
         (let ((buf-sha (%h3s-sha256-hex buf-body)))
           ;; The streaming path: serve through the pipe, concat DATA.
           (let ((tp (make-instance 'pipe-transport)))
             (let ((server (bt:make-thread
                            (lambda () (h3-serve-transport acc tp :count 1))
                            :name "hunchen3/h3s-test-plain")))
               (let ((sid (transport-open-stream tp)))
                 (transport-send
                  tp sid
                  (h3-encode-frame +h3-frame-headers+
                                   (qpack-encode-block req-headers))
                  :end t)
                 (let* ((frames (%h3s-read-timed tp sid))
                        (stream-body (%h3s-data-payloads frames))
                        (stream-sha (%h3s-sha256-hex stream-body)))
                   (bt:join-thread server)
                   (fiveam:is (equal stream-sha buf-sha)
                              "streaming sha256 = buffered sha256")
                   (format t "~&h3-plain sha256 streaming=~a buffered=~a len=~a~%"
                           stream-sha buf-sha (length stream-body))
                   ;; HEADERS still carries the capture path's shape.
                   (let ((hblock (second (find +h3-frame-headers+ frames
                                               :key #'first))))
                     (fiveam:is (equal (cdr (assoc ":status"
                                                   (qpack-decode-block
                                                    (make-qpack-context)
                                                    (coerce hblock
                                                            '(simple-array
                                                              (unsigned-byte 8)
                                                              (*))))
                                                   :test #'string=))
                                        "200")))))))))))))

(fiveam:test h3-sink-strips-chunked-identically
  "Chunked-framed H1 bytes through the h3 sink, fed in 3-byte slices:
   body bytes stream as MULTIPLE DATA frames, sha256-identical to DECHUNK
   of the same input (the buffered path's answer)."
  (let* ((head (%h3s-octets
                "HTTP/1.1 200 OK#D#ATransfer-Encoding: chunked#D#AContent-Type: text/plain#D#A#D#A"))
         (chunked-body (%h3s-octets "5#D#AHELLO#D#A2#D#AAB#D#A0#D#A#D#A"))
         ;; The repo's #D#A convention is test-only; the sink eats real CRLF.
         (crlf (coerce '(13 10) '(simple-array (unsigned-byte 8) (*))))
         (head (byte-replace head crlf))
         (chunked-body (byte-replace chunked-body crlf))
         (full (concat-octets head chunked-body))
         ;; Buffered answer: split head from body, dechunk the body part.
         (sep (search #(13 10 13 10) full))
         (buf-body (dechunk (subseq full (+ sep 4))))
         (buf-sha (%h3s-sha256-hex buf-body))
         ;; Streaming answer: the h3 sink fed 3 bytes at a time.
         (tp (make-instance 'pipe-transport))
         (sid (transport-open-stream tp))
         (sink (make-instance 'h3-sink :transport tp :stream-id sid)))
    (loop for i from 0 below (length full) by 3 do
      (h3-sink-feed sink full i (min (length full) (+ i 3))))
    (h3-sink-end sink)
    (let* ((frames (%h3s-read-timed tp sid))
           (data (remove-if-not (lambda (f) (= (first f) +h3-frame-data+))
                                frames)))
      (let* ((stream-body (%h3s-data-payloads frames))
             (stream-sha (%h3s-sha256-hex stream-body))
             (payload-data (remove-if (lambda (f)
                                        (zerop (length (second f))))
                                      data)))
        (fiveam:is (equal stream-sha buf-sha)
                   "streamed sha256 = dechunk sha256")
        (fiveam:is (equalp stream-body (%h3s-octets "HELLOAB")))
        (fiveam:is (<= 2 (length payload-data))
                   "chunked body arrives as multiple DATA frames")
        (format t "~&h3-chunked sha256 streaming=~a buffered=~a data-frames=~a~%"
                stream-sha buf-sha (length payload-data))))))

(fiveam:test h3-sink-plain-body-multiple-frames
  "Plain (Content-Length) H1 bytes through the h3 sink in 2-byte slices:
   one HEADERS, the whole body back byte-identical, over several DATA."
  (let* ((full (concat-octets
                (%h3s-octets "HTTP/1.1 200 OK#D#AContent-Length: 5#D#A#D#A")
                (%h3s-octets "HELLO")))
         (full (byte-replace full (coerce '(13 10)
                                          '(simple-array (unsigned-byte 8) (*)))))
         (tp (make-instance 'pipe-transport))
         (sid (transport-open-stream tp))
         (sink (make-instance 'h3-sink :transport tp :stream-id sid)))
    (loop for i from 0 below (length full) by 2 do
      (h3-sink-feed sink full i (min (length full) (+ i 2))))
    (h3-sink-end sink)
    (let ((frames (%h3s-read-timed tp sid)))
      (fiveam:is (= 1 (count +h3-frame-headers+ frames :key #'first))
                 "exactly one HEADERS frame")
      (let ((data (remove-if-not (lambda (f) (= (first f) +h3-frame-data+))
                                 frames)))
        (fiveam:is (equalp (%h3s-data-payloads frames)
                           (%h3s-octets "HELLO")))
        (fiveam:is (<= 2 (length (remove-if (lambda (f)
                                              (zerop (length (second f))))
                                            data)))
                   "body arrives as multiple DATA frames")))))

(defun byte-replace (octets marker)
  "Replace every #D#A pair in OCTETS (test-fixture spelling) with MARKER."
  (let ((v (make-ub8 (length octets))))
    (loop with i = 0 while (< i (length octets)) do
      (if (and (< (1+ i) (length octets))
               (= (aref octets i) (char-code #\#))
               (= (aref octets (1+ i)) (char-code #\D))
               (< (+ i 3) (length octets))
               (= (aref octets (+ i 2)) (char-code #\#))
               (= (aref octets (+ i 3)) (char-code #\A)))
          (progn (ub8-append v marker) (incf i 4))
          (progn (ub8-push v (aref octets i)) (incf i))))
    (ub8-finish v)))

(defun concat-octets (&rest parts)
  (let ((v (make-ub8 64)))
    (dolist (p parts) (ub8-append v p))
    (ub8-finish v)))

(defparameter *h3s-unicode-text*
  (concatenate 'string "caf" (string (code-char #xE9)) " it"
               (string (code-char #x2019)) "s done "
               (string (code-char #x4E2D)) (string (code-char #x6587)))
  "Non-ASCII body: U+00E9 (latin-1-encodable, so a latin-1 stream emits it
   as one lone invalid byte), U+2019 and CJK (not latin-1-encodable at all).
   Under the old :latin-1 stream even writing this text signalled an
   encoding error; the reply went out with an empty body.")

(defun %h3s-unicode-expected ()
  "The wire bytes *H3S-UNICODE-TEXT* must arrive as: its UTF-8 encoding."
  (flexi-streams:string-to-octets *h3s-unicode-text* :external-format :utf-8))

(hunchentoot:define-easy-handler (h3s-unicode-return :uri "/h3s-unicode-return") ()
  "Returns the non-ASCII text as a string body. Hunchentoot UTF-8-encodes
   string bodies itself, so this shape survived even the latin-1 stream;
   it pins that the fix keeps the working path working."
  (setf (hunchentoot:content-type*) "text/plain; charset=utf-8")
  *h3s-unicode-text*)

(hunchentoot:define-easy-handler (h3s-unicode-direct :uri "/h3s-unicode-direct") ()
  "FORMATs the non-ASCII text straight to the reply stream after
   SEND-HEADERS — the character-write path the latin-1 stream corrupted.
   Content-Length is set so Hunchentoot skips chunking and SEND-HEADERS
   returns the reply stream itself; the FORMAT below then writes CHARACTERS
   through it, and the stream's external format decides the bytes."
  (setf (hunchentoot:content-type*) "text/plain; charset=utf-8")
  (let ((octets (%h3s-unicode-expected)))
    (setf (hunchentoot:header-out :content-length) (length octets))
    (let ((s (hunchentoot:send-headers)))
      (format s "~a" *h3s-unicode-text*)
      (finish-output s)))
  nil)

(hunchentoot:define-easy-handler (h3s-cookie-echo :uri "/h3s-cookie-echo") ()
  "Echo what Hunchentoot sees for Cookie: the raw combined field and the
   parsed auth-style cookie. Split Cookie fields must arrive combined."
  (setf (hunchentoot:content-type*) "text/plain")
  (format nil "~a|~a"
          (or (hunchentoot:header-in* :cookie) "-")
          (or (hunchentoot:cookie-in "b") "-")))

(defun %h3s-get-headers (acc headers)
  "One request with explicit HEADERS over a fresh pipe-transport.
   Returns (status headers body)."
  (let ((tp (make-instance 'pipe-transport)))
    (let ((server (bt:make-thread (lambda () (h3-serve-transport acc tp :count 1))
                                  :name "hunchen3/h3s-test-get")))
      (let ((sid (transport-open-stream tp)))
        (transport-send tp sid
                        (h3-encode-frame +h3-frame-headers+
                                         (qpack-encode-block headers))
                        :end t)
        (let* ((frames (%h3s-read-timed tp sid))
               (hblock (second (find +h3-frame-headers+ frames :key #'first)))
               (decoded (qpack-decode-block (make-qpack-context)
                                            (coerce hblock '(simple-array
                                                             (unsigned-byte 8)
                                                             (*)))))
               (status (cdr (assoc ":status" decoded :test #'string=)))
               (body (%h3s-data-payloads frames)))
          (bt:join-thread server)
          (values status decoded body))))))

(fiveam:test h3-unicode-returned-string-is-utf8
  "A returned non-ASCII string body arrives as its exact UTF-8 bytes."
  (%with-h3s-acceptor
   (lambda (acc)
     (multiple-value-bind (status headers body) (%h3s-get acc "/h3s-unicode-return")
       (declare (ignore headers))
       (let ((expected (%h3s-unicode-expected)))
         (fiveam:is (equal status "200"))
         (fiveam:is (equalp body expected)
                    "body is the UTF-8 encoding of the text")
         (fiveam:is (null (find 63 body))
                    "no 0x3F substitution byte anywhere")
         (format t "~&h3-unicode-return len=~a~%" (length body)))))))

(fiveam:test h3-unicode-direct-write-is-utf8
  "Text FORMATted to the reply stream after SEND-HEADERS arrives as its
   exact UTF-8 bytes. Under the old latin-1 stream this signalled an
   encoding error inside the handler and the body went out empty."
  (%with-h3s-acceptor
   (lambda (acc)
     (multiple-value-bind (status headers body) (%h3s-get acc "/h3s-unicode-direct")
       (declare (ignore headers))
       (let ((expected (%h3s-unicode-expected)))
         (fiveam:is (equal status "200"))
         (fiveam:is (equalp body expected)
                    "body is the UTF-8 encoding of the text")
         (fiveam:is (null (find 63 body))
                    "no 0x3F substitution byte anywhere")
         (format t "~&h3-unicode-direct len=~a~%" (length body)))))))

(defun %h3s-get (acc path)
  "One GET over a fresh pipe-transport. Returns (status headers body)."
  (%h3s-get-headers acc (%h3s-request-headers path)))

(fiveam:test h3-split-cookie-fields-are-combined
  "Split Cookie fields arrive as one \"; \"-joined field, auth cookie last."
  (%with-h3s-acceptor
   (lambda (acc)
     (let ((headers (append (%h3s-request-headers "/h3s-cookie-echo")
                            '(("cookie" . "a=1") ("cookie" . "b=2")))))
       (multiple-value-bind (status resp-headers body)
           (%h3s-get-headers acc headers)
         (declare (ignore resp-headers))
         (fiveam:is (equal status "200"))
         (fiveam:is (equal (flexi-streams:octets-to-string body :external-format :utf-8)
                           "a=1; b=2|2")
                    "handler sees the combined field and finds cookie b: ~a"
                    (flexi-streams:octets-to-string body :external-format :utf-8)))))))

(fiveam:test h3-capture-unicode-is-utf8
  "The capture path (CAPTURE-H1-RESPONSE) encodes both shapes as UTF-8:
   a returned string and text FORMATted after SEND-HEADERS with chunking
   off. Same stream fix, whole-reply framing."
  (%with-h3s-acceptor
   (lambda (acc)
     (dolist (path '("/h3s-unicode-return" "/h3s-unicode-direct"))
       (let* ((raw (serve-headers-via-h1 acc nil '("127.0.0.1" 9999)
                                         '("127.0.0.1" 443)
                                         (%h3s-request-headers path)
                                         (make-array 0 :element-type '(unsigned-byte 8))))
              (sep (search #(13 10 13 10) raw))
              (head (subseq raw 0 sep))
              (body (subseq raw (+ sep 4)))
              (expected (%h3s-unicode-expected)))
         (multiple-value-bind (status alist) (parse-h1-head head)
           (declare (ignore alist))
           (fiveam:is (equal status "200") "~a: status" path)
           (fiveam:is (equalp body expected) "~a: body is exact UTF-8" path)
           (fiveam:is (null (find 63 body)) "~a: no 0x3F substitution" path)))))))

(defun run-h3-stream-tests ()
  "Run the H3 streaming suite. Returns T when all tests pass."
  (fiveam:run! :hunchen3-h3-stream))
