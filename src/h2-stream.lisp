;;;; h2-stream.lisp — stream an HTTP/2 response instead of capturing it.
;;;;
;;;; The old path ran Hunchentoot's request through CAPTURE-H1-RESPONSE and
;;;; re-framed the finished bytes. That works for a whole document and is
;;;; useless for a token stream: an SSE turn reached the client as one lump at
;;;; the end (measured: the three tick events of a 3 s stream all arrived at
;;;; 3.02 s, against 0.01 / 1.01 / 2.01 s over HTTP/1.1), and a reply with no
;;;; Content-Length — i.e. every chunked reply Hunchentoot makes — failed
;;;; outright with "bad chunk header", because the capture path has to parse
;;;; the chunked body it just captured.
;;;;
;;;; This file puts a binary output stream under Hunchentoot instead. Hunchentoot
;;;; keeps writing its reply exactly as it always does (status line, headers,
;;;; then body or chunked body); the sink parses the head as soon as it has the
;;;; blank line, emits HEADERS, then forwards body bytes as DATA frames as they
;;;; arrive. Nothing is buffered beyond one head and one chunk-size line, so a
;;;; response of any length streams, and the last DATA frame carries
;;;; END_STREAM.
;;;;
;;;; Two things this deliberately does NOT do:
;;;;   * It does not reimplement Hunchentoot's reply logic. The head still comes
;;;;     from Hunchentoot (cookies, defaults, error pages), so h2 and h1 replies
;;;;     agree by construction.
;;;;   * It does not switch on HTTP/2 anywhere. Callers decide (SERVE-H2-*), and
;;;;     the H3 path still captures.

(in-package #:hunchen3)

(defclass h2-sink (trivial-gray-streams:fundamental-binary-output-stream)
  ((conn :initarg :conn :reader sink-conn)
   (stream-id :initarg :stream-id :reader sink-stream-id)
   ;; The head, until the blank line arrives. Bounded in practice by
   ;; Hunchentoot's header count; a hostile handler could grow it, so the
   ;; ceiling is checked rather than assumed.
   (head :initform (make-ub8 2048) :accessor sink-head)
   ;; One chunk-size line at a time when the reply is chunked.
   (line :initform (make-ub8 32) :accessor sink-line)
   (state :initform :head :accessor sink-state)
   (chunked :initform nil :accessor sink-chunked)
   (chunk-left :initform 0 :accessor sink-chunk-left)
   (ended :initform nil :accessor sink-ended))
  (:documentation "Writes Hunchentoot's HTTP/1.1 reply out as HTTP/2 frames."))

(defparameter *max-sink-head* (* 128 1024)
  "Ceiling on a response head held before the blank line. A reply head larger
   than this is a handler bug, not something to buffer without limit.")

;; STREAM-ELEMENT-TYPE is a CL symbol (the Gray proposal keeps it in CL);
;; TRIVIAL-GRAY-STREAMS only re-exports the stream-* extensions.
(defmethod stream-element-type ((stream h2-sink))
  '(unsigned-byte 8))

(defun sink-send-head (sink head-bytes)
  "Emit HEADERS for a parsed HTTP/1.1 response head."
  (multiple-value-bind (status headers) (parse-h1-head head-bytes)
    (setf (sink-chunked sink)
          (not (null (assoc "transfer-encoding" headers :test #'string=))))
    ;; Transfer-Encoding/Connection/Keep-Alive/Upgrade are HTTP/1.1 framing
    ;; facts: sending them over h2 would be a protocol error (RFC 9113 §8.2.2).
    (let* ((filtered (loop for (name . value) in headers
                           unless (member name '("transfer-encoding" "connection"
                                                 "keep-alive" "upgrade")
                                         :test #'string=)
                           collect (cons name value)))
           (conn (sink-conn sink))
           (block (with-conn-lock (conn)
                    (hpack-encode-block (h2-conn-encode-ctx conn)
                                        (cons (cons ":status" status) filtered)))))
      ;; END_STREAM stays off: the body is still to come, even when it turns
      ;; out to be empty (SINK-END sends the terminator).
      (write-headers-frames conn (sink-stream-id sink) block nil))))

(defun sink-send-data (sink bytes)
  (when (plusp (length bytes))
    (write-data-frames (sink-conn sink) (sink-stream-id sink) bytes nil)))

(defun sink-end (sink)
  "Finish the stream exactly once."
  (unless (sink-ended sink)
    (setf (sink-ended sink) t)
    (let ((conn (sink-conn sink))
          (id (sink-stream-id sink)))
      (cond
        ;; The chunked terminator already ended the stream.
        ((and (sink-chunked sink) (eq (sink-state sink) :done)) nil)
        ;; Nothing was written: a stream cannot end without a status.
        ((eq (sink-state sink) :head)
         (sink-send-head sink
                         (sb-ext:string-to-octets
                          (format nil "HTTP/1.1 500 Internal Server Error~C~C~
                                       Content-Length: 0~C~C~C~C"
                                  #\Return #\Linefeed #\Return #\Linefeed
                                  #\Return #\Linefeed)))
         (write-data-frames conn id (make-array 0 :element-type '(unsigned-byte 8)) t))
        (t (write-data-frames conn id (make-array 0 :element-type '(unsigned-byte 8)) t))))))

(defun sink-append-octets (target bytes start end)
  (let ((piece (make-array (- end start) :element-type '(unsigned-byte 8))))
    (replace piece bytes :start2 start :end2 end)
    (ub8-append target piece)))

(defun sink-feed (sink bytes start end)
  "Run BYTES[START,END) through the response state machine."
  (let ((i start))
    (loop while (< i end)
          do (case (sink-state sink)
               (:head
                (sink-append-octets (sink-head sink) bytes i end)
                (setf i end)
                (when (> (fill-pointer (sink-head sink)) *max-sink-head*)
                  (error 'frame-error
                         :message "response head exceeds the sink ceiling"))
                (let ((sep (search #(13 10 13 10) (sink-head sink))))
                  (when sep
                    (let* ((buf (sink-head sink))
                           (head (coerce (subseq buf 0 sep)
                                         '(simple-array (unsigned-byte 8) (*))))
                           (rest (coerce (subseq buf (+ sep 4))
                                         '(simple-array (unsigned-byte 8) (*)))))
                      (sink-send-head sink head)
                      (setf (sink-head sink) (make-ub8 0))
                      (setf (sink-state sink) :body)
                      (when (plusp (length rest))
                        (sink-feed sink rest 0 (length rest)))))))
               (:body
                (if (sink-chunked sink)
                    ;; Chunked: the bytes are framed, so they cannot be
                    ;; forwarded as-is — the framing is not the body.
                    (setf (sink-state sink) :chunk-size)
                    (let ((piece (coerce (subseq bytes i end)
                                         '(simple-array (unsigned-byte 8) (*)))))
                      (sink-send-data sink piece)
                      (setf i end))))
               (:chunk-size
                ;; The line the parser wants is the hex size only: Hunchentoot
                ;; writes "1f\r\n", so the CR must be trimmed before parsing
                ;; (PARSE-CHUNK-SIZE stops at #\; and signals on anything
                ;; else — the first attempt died with "bad chunked framing"
                ;; on the CR).
                (let ((lf (position 10 bytes :start i :end end)))
                  (if (not lf)
                      (progn (sink-append-octets (sink-line sink) bytes i end)
                             (setf i end))
                      (progn
                        (sink-append-octets (sink-line sink) bytes i lf)
                        (setf i (1+ lf))
                        (let* ((line (sink-line sink))
                               (n (fill-pointer line)))
                          (loop while (and (plusp n) (= 13 (aref line (1- n))))
                                do (decf n))
                          (setf (fill-pointer line) n)
                          (let ((size (parse-chunk-size line)))
                            (setf (sink-line sink) (make-ub8 32))
                            (if (zerop size)
                                ;; Last chunk: the response is complete. A
                                ;; trailer section may follow; it is not body
                                ;; and needs no reading.
                                (progn (setf (sink-state sink) :done)
                                       (sink-end sink))
                                (progn (setf (sink-chunk-left sink) size)
                                       (setf (sink-state sink) :chunk-data)))))))))
               (:chunk-data
                (let* ((n (min (sink-chunk-left sink) (- end i)))
                       (piece (coerce (subseq bytes i (+ i n))
                                      '(simple-array (unsigned-byte 8) (*)))))
                  (sink-send-data sink piece)
                  (decf (sink-chunk-left sink) n)
                  (incf i n)
                  (when (zerop (sink-chunk-left sink))
                    (setf (sink-state sink) :chunk-crlf))))
               (:chunk-crlf
                ;; CR LF after the chunk body. Handled as states rather than
                ;; "skip two bytes": a flush can end between the CR and the LF,
                ;; and skipping blindly would then eat the next size digit.
                (let ((b (aref bytes i)))
                  (cond
                    ((and (= b 13) (< (1+ i) end) (= 10 (aref bytes (1+ i))))
                     (incf i 2)
                     (setf (sink-state sink) :chunk-size))
                    ((= b 10)
                     (incf i)
                     (setf (sink-state sink) :chunk-size))
                    ((and (= b 13) (= (1+ i) end))
                     (incf i)
                     (setf (sink-state sink) :chunk-crlf-lf))
                    (t (error 'frame-error
                              :message "chunked response: expected CRLF")))))
               (:chunk-crlf-lf
                (if (= 10 (aref bytes i))
                    (progn (incf i) (setf (sink-state sink) :chunk-size))
                    (error 'frame-error
                           :message "chunked response: expected LF after CR")))
               (:done
                ;; Bytes after the terminator are trailers; nothing to send.
                (setf i end)))))
  nil)

(defmethod trivial-gray-streams:stream-write-byte ((sink h2-sink) byte)
  (let ((one (make-array 1 :element-type '(unsigned-byte 8))))
    (setf (aref one 0) byte)
    (sink-feed sink one 0 1))
  byte)

(defmethod trivial-gray-streams:stream-write-sequence
    ((sink h2-sink) sequence start end &key)
  (let ((octets (if (typep sequence '(simple-array (unsigned-byte 8) (*)))
                    sequence
                    (coerce (subseq sequence start end)
                            '(simple-array (unsigned-byte 8) (*))))))
    (if (eq octets sequence)
        (sink-feed sink octets start end)
        (sink-feed sink octets 0 (length octets))))
  sequence)

;; FINISH-OUTPUT is a FLUSH, not an end. Treating it as the end cut every
;; streaming reply off at the first flush (measured: a 3 s SSE turn answered
;; 200 with an empty body in 0.30 s). The frames are already flushed per
;; DATA frame inside WRITE-DATA-FRAMES, so there is nothing to do here.
(defmethod trivial-gray-streams:stream-finish-output ((sink h2-sink))
  (declare (ignore sink))
  nil)

(defmethod trivial-gray-streams:stream-force-output ((sink h2-sink))
  (declare (ignore sink))
  nil)

(defmethod cl:close ((sink h2-sink) &key abort)
  (unless abort
    (ignore-errors (sink-end sink)))
  t)

(defun dispatch-h2-stream-streaming (conn stream-id headers body-pieces body-len)
  "Serve one h2 request through Hunchentoot, streaming the reply out.

   Hunchentoot sees an ordinary character stream (UTF-8 over the sink,
   exactly like the capture path), so the head it writes is the head it would
   write over HTTP/1.1. UTF-8 because that is Hunchentoot's reply encoding:
   characters written to the stream (FORMAT output, text after SEND-HEADERS)
   encode as UTF-8, while octet writes (already-encoded bodies, chunked
   framing) pass through unchanged."
  (let* ((acceptor (h2-conn-acceptor conn))
         (sink (make-instance 'h2-sink :conn conn :stream-id stream-id))
         (out (flexi-streams:make-flexi-stream sink
                                               :external-format +utf8-external-format+)))
    ;; *ACCEPTOR* must be bound while the request object is BUILT, not just
    ;; while it is processed: HUNCHENTOOT::ACCEPTOR-MAKE-REQUEST reads it, and an
    ;; unbound read here took the whole image down (measured, --disable-debugger).
    (let ((hunchentoot::*acceptor* acceptor)
          (hunchentoot::*reply*
            (make-instance (hunchentoot:acceptor-reply-class acceptor)))
          (hunchentoot::*hunchentoot-stream* out))
      (hunchentoot:process-request
       (make-h1-request acceptor (h2-conn-socket conn)
                        (h2-conn-remote conn) (h2-conn-local conn)
                        headers (assemble-body body-pieces body-len))))
    (sink-end sink))
  nil)
