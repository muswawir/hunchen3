;;;; h3-stream.lisp — stream an HTTP/3 response instead of capturing it.
;;;;
;;;; The old path ran Hunchentoot's request through CAPTURE-H1-RESPONSE and
;;;; re-framed the finished bytes: one HEADERS frame plus one DATA frame with
;;;; the whole body. That works for a whole document and is useless for a token
;;;; stream: an SSE turn reached the client as one lump at the end. This file
;;;; mirrors the WORKING h2 streaming design (h2-stream.lisp): Hunchentoot
;;;; writes into a sink; the sink emits HEADERS at the blank line, then DATA
;;;; frames as bytes arrive, stripping chunked framing, and the final DATA
;;;; carries END. Nothing is buffered beyond one head and one chunk-size line.
;;;;
;;;; The wire format does not change: the response head is still parsed with
;;;; PARSE-H1-HEAD into (CONS (CONS ":status" STATUS) HEAD-ALIST) — the same
;;;; shape the capture path framed — and QPACK-encoded the same way. Only the
;;;; framing granularity changes: N DATA frames as the handler writes instead
;;;; of one DATA frame at the end.
;;;;
;;;; Deliberately NOT shared with the h2 sink: the h2 sink must keep working
;;;; byte-for-byte, so the chunked-stripping state machine is duplicated here
;;;; rather than refactored into a shared abstraction.
(in-package #:hunchen3)

(defclass h3-sink (trivial-gray-streams:fundamental-binary-output-stream)
  ((transport :initarg :transport :reader h3-sink-transport)
   (stream-id :initarg :stream-id :reader h3-sink-stream-id)
   ;; The head, until the blank line arrives. Bounded in practice by
   ;; Hunchentoot's header count; a hostile handler could grow it, so the
   ;; ceiling is checked rather than assumed (same ceiling as the h2 sink).
   (head :initform (make-ub8 2048) :accessor h3-sink-head)
   ;; One chunk-size line at a time when the reply is chunked.
   (line :initform (make-ub8 32) :accessor h3-sink-line)
   (state :initform :head :accessor h3-sink-state)
   (chunked :initform nil :accessor h3-sink-chunked)
   (chunk-left :initform 0 :accessor h3-sink-chunk-left)
   (ended :initform nil :accessor h3-sink-ended))
  (:documentation "Writes Hunchentoot's HTTP/1.1 reply out as HTTP/3 frames."))

;; STREAM-ELEMENT-TYPE is a CL symbol (the Gray proposal keeps it in CL);
;; TRIVIAL-GRAY-STREAMS only re-exports the stream-* extensions.
(defmethod stream-element-type ((stream h3-sink))
  '(unsigned-byte 8))

(defun h3-sink-send-head (sink head-bytes)
  "Emit HEADERS for a parsed HTTP/1.1 response head.

   The header shape is the capture path's shape — (CONS (CONS \":status\"
   STATUS) HEAD-ALIST) with no filtering — so the wire format does not
   change; only the framing granularity does."
  (multiple-value-bind (status headers)
      (handler-case (parse-h1-head head-bytes)
        (frame-error ()
          (error 'h3-error :message "bad H1 status")))
    (setf (h3-sink-chunked sink)
          (not (null (assoc "transfer-encoding" headers :test #'string=))))
    ;; Transfer-Encoding/Connection/Keep-Alive/Upgrade are HTTP/1.1 framing
    ;; facts and are forbidden on h3 exactly as on h2 (RFC 9114 §4.1, by way
    ;; of RFC 9113 §8.2.2). The capture path forwarded them verbatim, so this
    ;; IS a wire change — the one the old path got wrong: a client that sees
    ;; `transfer-encoding: chunked` in H3 HEADERS must treat the response as
    ;; malformed. SINK-CHUNKED is set above from the unfiltered list, which is
    ;; what tells the state machine to strip the framing.
    (let ((filtered (loop for (name . value) in headers
                          unless (member name '("transfer-encoding" "connection"
                                                "keep-alive" "upgrade")
                                        :test #'string=)
                          collect (cons name value))))
      (transport-send (h3-sink-transport sink) (h3-sink-stream-id sink)
                      (h3-encode-frame +h3-frame-headers+
                                       (qpack-encode-block
                                        (cons (cons ":status" status) filtered)))
                      :end nil :direction :s2c))))

(defun h3-sink-send-data (sink bytes)
  (when (plusp (length bytes))
    (transport-send (h3-sink-transport sink) (h3-sink-stream-id sink)
                    (h3-encode-frame +h3-frame-data+ bytes)
                    :end nil :direction :s2c)))

(defun h3-sink-end (sink)
  "Finish the stream exactly once: one empty DATA with END.

   The capture path always ended its single DATA frame, so the streaming
   path always ends its last one — including for a chunked reply, whose
   zero-size terminator arrives here via the :CHUNK-SIZE branch below.
   The ENDED guard keeps the terminator-triggered end and the
   dispatch-triggered end from sending END twice."
  (unless (h3-sink-ended sink)
    (setf (h3-sink-ended sink) t)
    ;; Nothing was written: a stream cannot end without a status.
    (when (eq (h3-sink-state sink) :head)
      (h3-sink-send-head
       sink
       (sb-ext:string-to-octets
        (format nil "HTTP/1.1 500 Internal Server Error~C~C~
                     Content-Length: 0~C~C~C~C"
                #\Return #\Linefeed #\Return #\Linefeed
                #\Return #\Linefeed))))
    (transport-send (h3-sink-transport sink) (h3-sink-stream-id sink)
                    (h3-encode-frame +h3-frame-data+
                                     (make-array 0
                                                 :element-type
                                                 '(unsigned-byte 8)))
                    :end t :direction :s2c)))

(defun h3-sink-append-octets (target bytes start end)
  (let ((piece (make-array (- end start) :element-type '(unsigned-byte 8))))
    (replace piece bytes :start2 start :end2 end)
    (ub8-append target piece)))

(defun h3-sink-feed (sink bytes start end)
  "Run BYTES[START,END) through the response state machine.

   Same machine as the h2 sink-feed: :HEAD buffers until the blank line,
   :BODY forwards as-is (or enters :CHUNK-SIZE when the reply is chunked),
   and the chunked states strip framing so only body bytes become DATA.
   Duplicated, not shared, so the h2 sink keeps working byte-for-byte."
  (let ((i start))
    (loop while (< i end)
          do (case (h3-sink-state sink)
               (:head
                (h3-sink-append-octets (h3-sink-head sink) bytes i end)
                (setf i end)
                (when (> (fill-pointer (h3-sink-head sink)) *max-sink-head*)
                  (error 'frame-error
                         :message "response head exceeds the sink ceiling"))
                (let ((sep (search #(13 10 13 10) (h3-sink-head sink))))
                  (when sep
                    (let* ((buf (h3-sink-head sink))
                           (head (coerce (subseq buf 0 sep)
                                         '(simple-array (unsigned-byte 8) (*))))
                           (rest (coerce (subseq buf (+ sep 4))
                                         '(simple-array (unsigned-byte 8) (*)))))
                      (h3-sink-send-head sink head)
                      (setf (h3-sink-head sink) (make-ub8 0))
                      (setf (h3-sink-state sink) :body)
                      (when (plusp (length rest))
                        (h3-sink-feed sink rest 0 (length rest)))))))
               (:body
                (if (h3-sink-chunked sink)
                    ;; Chunked: the bytes are framed, so they cannot be
                    ;; forwarded as-is — the framing is not the body.
                    (setf (h3-sink-state sink) :chunk-size)
                    (let ((piece (coerce (subseq bytes i end)
                                         '(simple-array (unsigned-byte 8) (*)))))
                      (h3-sink-send-data sink piece)
                      (setf i end))))
               (:chunk-size
                ;; The line the parser wants is the hex size only: Hunchentoot
                ;; writes "1f\r\n", so the CR must be trimmed before parsing
                ;; (PARSE-CHUNK-SIZE stops at #\; and signals on anything
                ;; else — the first attempt died with "bad chunked framing"
                ;; on the CR).
                (let ((lf (position 10 bytes :start i :end end)))
                  (if (not lf)
                      (progn (h3-sink-append-octets (h3-sink-line sink)
                                                    bytes i end)
                             (setf i end))
                      (progn
                        (h3-sink-append-octets (h3-sink-line sink) bytes i lf)
                        (setf i (1+ lf))
                        (let* ((line (h3-sink-line sink))
                               (n (fill-pointer line)))
                          (loop while (and (plusp n) (= 13 (aref line (1- n))))
                                do (decf n))
                          (setf (fill-pointer line) n)
                          (let ((size (parse-chunk-size line)))
                            (setf (h3-sink-line sink) (make-ub8 32))
                            (if (zerop size)
                                ;; Last chunk: the response is complete. A
                                ;; trailer section may follow; it is not body
                                ;; and needs no reading.
                                (progn (setf (h3-sink-state sink) :done)
                                       (h3-sink-end sink))
                                (progn (setf (h3-sink-chunk-left sink) size)
                                       (setf (h3-sink-state sink)
                                             :chunk-data)))))))))
               (:chunk-data
                (let* ((n (min (h3-sink-chunk-left sink) (- end i)))
                       (piece (coerce (subseq bytes i (+ i n))
                                      '(simple-array (unsigned-byte 8) (*)))))
                  (h3-sink-send-data sink piece)
                  (decf (h3-sink-chunk-left sink) n)
                  (incf i n)
                  (when (zerop (h3-sink-chunk-left sink))
                    (setf (h3-sink-state sink) :chunk-crlf))))
               (:chunk-crlf
                ;; CR LF after the chunk body. Handled as states rather than
                ;; "skip two bytes": a flush can end between the CR and the LF,
                ;; and skipping blindly would then eat the next size digit.
                (let ((b (aref bytes i)))
                  (cond
                    ((and (= b 13) (< (1+ i) end) (= 10 (aref bytes (1+ i))))
                     (incf i 2)
                     (setf (h3-sink-state sink) :chunk-size))
                    ((= b 10)
                     (incf i)
                     (setf (h3-sink-state sink) :chunk-size))
                    ((and (= b 13) (= (1+ i) end))
                     (incf i)
                     (setf (h3-sink-state sink) :chunk-crlf-lf))
                    (t (error 'frame-error
                              :message "chunked response: expected CRLF")))))
               (:chunk-crlf-lf
                (if (= 10 (aref bytes i))
                    (progn (incf i) (setf (h3-sink-state sink) :chunk-size))
                    (error 'frame-error
                           :message "chunked response: expected LF after CR")))
               (:done
                ;; Bytes after the terminator are trailers; nothing to send.
                (setf i end)))))
  nil)

(defmethod trivial-gray-streams:stream-write-byte ((sink h3-sink) byte)
  (let ((one (make-array 1 :element-type '(unsigned-byte 8))))
    (setf (aref one 0) byte)
    (h3-sink-feed sink one 0 1))
  byte)

(defmethod trivial-gray-streams:stream-write-sequence
    ((sink h3-sink) sequence start end &key)
  (let ((octets (if (typep sequence '(simple-array (unsigned-byte 8) (*)))
                    sequence
                    (coerce (subseq sequence start end)
                            '(simple-array (unsigned-byte 8) (*))))))
    (if (eq octets sequence)
        (h3-sink-feed sink octets start end)
        (h3-sink-feed sink octets 0 (length octets))))
  sequence)

;; FINISH-OUTPUT is a FLUSH, not an end: a streaming reply ends at CLOSE
;; (or at the chunked terminator), never at a flush. Treating it as the end
;; would cut every streaming reply off at the first flush — the failure the
;; h2 sink documents. Frames are already on the transport per DATA frame, so
;; there is nothing to do here.
(defmethod trivial-gray-streams:stream-finish-output ((sink h3-sink))
  (declare (ignore sink))
  nil)

(defmethod trivial-gray-streams:stream-force-output ((sink h3-sink))
  (declare (ignore sink))
  nil)

(defmethod cl:close ((sink h3-sink) &key abort)
  (unless abort
    (ignore-errors (h3-sink-end sink)))
  t)

(defun dispatch-h3-stream-streaming (conn stream-id headers body)
  "Serve one h3 request through Hunchentoot, streaming the reply out.

   Hunchentoot sees an ordinary character stream (UTF-8 over the sink,
   exactly like the capture path), so the head it writes is the head it would
   write over HTTP/1.1. UTF-8 because that is Hunchentoot's reply encoding:
   characters written to the stream (FORMAT output, text after SEND-HEADERS)
   encode as UTF-8, while octet writes (already-encoded bodies, chunked
   framing) pass through unchanged. BODY is the already-collected request
   body: requests are still read whole; only the RESPONSE streams."
  (let* ((acceptor (h3-conn-acceptor conn))
         (sink (make-instance 'h3-sink
                              :transport (h3-conn-transport conn)
                              :stream-id stream-id))
         (out (flexi-streams:make-flexi-stream sink
                                               :external-format +utf8-external-format+)))
    ;; *ACCEPTOR* must be bound while the request object is BUILT, not just
    ;; while it is processed: HUNCHENTOOT::ACCEPTOR-MAKE-REQUEST reads it, and
    ;; an unbound read there took the whole image down in --disable-debugger
    ;; mode on the h2 path.
    (let ((hunchentoot::*acceptor* acceptor)
          (hunchentoot::*reply*
            (make-instance (hunchentoot:acceptor-reply-class acceptor)))
          (hunchentoot::*hunchentoot-stream* out))
      (hunchentoot:process-request
       (make-h1-request acceptor nil
                        (h3-conn-remote conn) (h3-conn-local conn)
                        headers body)))
    (h3-sink-end sink))
  nil)
