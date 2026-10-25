;;; chunked.lisp — bounded chunked -> Content-Length normalization.
;;;
;;; Hunchentoot with :input-chunking-p nil refuses chunked request
;;; bodies; with it on, an unknown-length body grows an adjustable
;;; vector without bound. This file is the nginx middle ground: accept
;;; chunked framing, but de-chunk it ourselves with a hard byte cap,
;;; then hand Hunchentoot an in-memory body plus a Content-Length, so
;;; the rest of the pipeline (including keep-alive) is untouched.
;;; Over-cap bodies get a direct 413; malformed framing gets a 400.
;;; Trailers are parsed (and the stream positioned past them) then
;;; dropped. H2 needs nothing: DATA frames already carry lengths.
(in-package #:hunchen3)

(define-condition chunk-error (error)
  ((message :initarg :message :reader chunk-error-message))
  (:report (lambda (c s)
             (format s "HTTP/1.1 chunked body error: ~a"
                     (chunk-error-message c)))))

(define-condition body-too-large (chunk-error)
  ((limit :initarg :limit :reader body-too-large-limit))
  (:report (lambda (c s)
             (format s "HTTP/1.1 chunked body exceeds ~a octets"
                     (body-too-large-limit c)))))

(defvar *max-chunk-framing* 1048576
  "Cap on non-data framing bytes (chunk lines, CRLFs, trailers) per
   de-chunked body. Bounds CPU spent on adversarial framing.")

(defun chunk-fail (format &rest args)
  (error 'chunk-error :message (apply #'format nil format args)))

(defun read-chunk-line (stream framing)
  "Read one CRLF-terminated line of octets from STREAM, returned as an
   octet vector. A bare LF also terminates. Counts bytes into the
   FRAMING counter (a cons cell); signals CHUNK-ERROR on EOF or when
   *MAX-CHUNK-FRAMING* is exceeded."
  (declare (optimize (speed 3) (safety 1)))
  (let ((out (make-array 32 :element-type '(unsigned-byte 8)
                            :adjustable t :fill-pointer 0)))
    (loop
      (let ((b (read-byte stream nil nil)))
        (declare (type (or null (unsigned-byte 8)) b))
        (unless b
          (chunk-fail "truncated chunked body"))
        (incf (car framing))
        (when (> (car framing) *max-chunk-framing*)
          (chunk-fail "chunk framing exceeds ~a octets" *max-chunk-framing*))
        (cond ((= b 10) (return out))
              ((= b 13)
               (let ((n (read-byte stream nil nil)))
                 (unless n (chunk-fail "truncated chunked body"))
                 (incf (car framing))
                 (unless (= n 10)
                   (chunk-fail "bare CR in chunked framing"))
                 (return out)))
              (t (vector-push-extend b out)))))))

(declaim (ftype (function ((vector (unsigned-byte 8))) fixnum)
               parse-chunk-size))

(defun parse-chunk-size (line)
  "Parse the hex size at the start of a chunk-size LINE (an octet
   vector; extensions after #\\; are ignored). Byte arithmetic, no
   string decoding. Signals CHUNK-ERROR on empty/invalid."
  (declare (type (vector (unsigned-byte 8)) line)
           (optimize (speed 3) (safety 1)))
  (let ((n 0) (digits 0) (stop (length line)))
    (declare (type fixnum n digits stop))
    (loop for i of-type fixnum from 0 below stop
          for b = (aref line i) do
            (cond ((= b 59) (return)) ; #\;
                  ((and (>= b 48) (<= b 57))
                   (setf n (+ (* n 16) (- b 48)))
                   (incf digits))
                  ((and (>= b 97) (<= b 102))
                   (setf n (+ (* n 16) (+ 10 (- b 97))))
                   (incf digits))
                  ((and (>= b 65) (<= b 70))
                   (setf n (+ (* n 16) (+ 10 (- b 65))))
                   (incf digits))
                  (t (chunk-fail "bad chunked framing"))))
    (when (zerop digits)
      (chunk-fail "empty chunk size"))
    n))

(defun read-exactly (stream n)
  "Read exactly N octets or signal CHUNK-ERROR on early EOF."
  (declare (type fixnum n)
           (optimize (speed 3) (safety 1)))
  (let ((out (make-array n :element-type '(unsigned-byte 8)))
        (pos 0))
    (declare (type fixnum pos))
    (loop while (< pos n) do
      ;; READ-SEQUENCE returns the end index, not a byte count.
      (let ((got (- (read-sequence out stream :start pos) pos)))
        (when (zerop got)
          (chunk-fail "truncated chunk data"))
        (incf pos got)))
    out))

(defun dechunk-stream (stream max-bytes)
  "Read one chunked body (RFC 9110 §7.1) from binary STREAM, return
   the data as an octet vector. At most MAX-BYTES of data are kept;
   more signals BODY-TOO-LARGE. Malformed framing signals
   CHUNK-ERROR. Data is streamed in fixed pieces, never allocating
   an attacker-chosen size up front."
  (declare (type fixnum max-bytes)
           (optimize (speed 3) (safety 1)))
  (let ((framing (list 0))
        ;; Reusable SIMPLE scratch: gray-stream reads into it take
        ;; the optimized vector path (adjustable targets force the
        ;; SLOW-HAIRY accessors and an ADJUST-ARRAY storm on growth).
        ;; Exact-size pieces per fill, one final copy-out: ~2x total
        ;; traffic, zero doubling waste, no fill-pointer games.
        (scratch (make-array 16384 :element-type '(unsigned-byte 8)))
        (pieces nil)
        (total 0))
    (declare (type ub8-vector scratch)
             (type fixnum total))
    (loop
      (let ((size (parse-chunk-size (read-chunk-line stream framing))))
        (when (zerop size)
          ;; Trailers: parse and drop, then the stream sits exactly at
          ;; the start of the next request (keep-alive safe).
          (loop (let ((line (read-chunk-line stream framing)))
                  (when (zerop (length line)) (return))))
          (let ((out (make-array total :element-type '(unsigned-byte 8)))
                (pos 0))
            (declare (type fixnum pos))
            (dolist (p (nreverse pieces))
              (declare (type ub8-vector p))
              (replace out p :start1 pos)
              (incf pos (length p)))
            (return out)))
        ;; Up-front cap check: fail before reading, and never let an
        ;; attacker-chosen SIZE drive allocation (the scratch stays
        ;; a fixed 16K; pieces are exact got-byte counts).
        (when (> (+ total size) max-bytes)
          (error 'body-too-large :limit max-bytes
                 :message (format nil "chunked body exceeds ~a octets"
                                    max-bytes)))
        ;; Stream the chunk through SCRATCH, copying out exact-size
        ;; pieces per fill (drip feeds coalesce; full reads copy once).
        ;; READ-SEQUENCE returns the end INDEX, not a count.
        (loop with left = size and fill = 0
              while (plusp left) do
                (let* ((want (min left (- 16384 fill)))
                       (got (- (read-sequence scratch stream
                                               :start fill
                                               :end (+ fill want))
                                 fill)))
                  (declare (type fixnum want got))
                  (when (zerop got)
                    (chunk-fail "truncated chunk data"))
                  (incf fill got)
                  (incf total got)
                  (decf left got)
                  (when (or (zerop left) (= fill 16384))
                    (push (subseq scratch 0 fill) pieces)
                    (setf fill 0))))
        ;; Each chunk's data is followed by exactly one CRLF.
        (let ((cr (read-byte stream nil nil))
              (lf (read-byte stream nil nil)))
          (incf (car framing) 2)
          (unless (and (eql cr 13) (eql lf 10))
            (chunk-fail "missing CRLF after ~a-octet chunk" size)))))))

(defun chunked-request-p (headers)
  "True when HEADERS (Hunchentoot's keyword alist) declare a
   Transfer-Encoding whose final coding is chunked. Scans the raw
   string (the old code ran a CL-PPCRE split per request)."
  (declare (optimize (speed 3) (safety 1)))
  (let ((te (cdr (assoc :transfer-encoding headers :test #'eq))))
    (when te
      (transfer-coding-final-chunked-p te))))

(defun transfer-coding-final-chunked-p (te)
  "True when the last comma-separated token of TE is 'chunked'
   (case-insensitive), ignoring optional whitespace. Zero garbage."
  (declare (type string te)
           (optimize (speed 3) (safety 1)))
  (let ((end (length te)))
    (declare (type fixnum end))
    ;; Trim trailing OWS.
    (loop while (and (plusp end)
                     (let ((c (char te (1- end))))
                       (or (eql c #\Space) (eql c #\Tab))))
          do (decf end))
    (let ((tok (1+ (or (position #\, te :end end :from-end t) -1))))
      (declare (type fixnum tok))
      ;; Skip leading OWS of the final token.
      (loop while (and (< tok end)
                       (let ((c (char te tok)))
                         (or (eql c #\Space) (eql c #\Tab))))
            do (incf tok))
      (and (= (- end tok) 7)
           (string-equal te "chunked" :start1 tok :end1 end)))))

(defclass chunked-normalizing-mixin ()
  ((normalize-chunked-p :initarg :normalize-chunked-p
                        :accessor normalize-chunked-p
                        :initform t)
   (max-normalized-body :initarg :max-normalized-body
                        :accessor max-normalized-body
                        :initform (* 64 1024 1024)))
  (:documentation "Accept chunked request bodies up to MAX-NORMALIZED-BODY
octets by de-chunking them into memory and presenting Content-Length
to the Hunchentoot pipeline."))

(defun without-body-headers (headers)
  "HEADERS minus any framing that described the (now replaced) body."
  (remove-if (lambda (h) (member (car h) '(:transfer-encoding :content-length)
                                 :test #'eq))
             headers))

(defun maybe-normalize-chunked-body (acceptor headers stream)
  "If ACCEPTOR normalizes and HEADERS declare chunked, drain the body
   from STREAM (capped) and return (values new-headers body-stream).
   Otherwise returns HEADERS and STREAM unchanged. Signals
   BODY-TOO-LARGE / CHUNK-ERROR."
  (if (and (slot-exists-p acceptor 'normalize-chunked-p)
           (normalize-chunked-p acceptor)
           (chunked-request-p headers))
      (let* ((body (dechunk-stream stream (max-normalized-body acceptor)))
             (fixed (append (without-body-headers headers)
                            (list (cons :content-length
                                        (princ-to-string (length body)))))))
        (values fixed (flexi-streams:make-in-memory-input-stream body)))
      (values headers stream)))

(defun respond-body-error (stream code text)
  "Write a minimal bare response for a rejected body. The caller
   closes the connection: after a 413/400 we owe the client nothing
   more, and the stream position is indeterminate."
  (write-sequence
   (flexi-streams:string-to-octets
    (format nil "HTTP/1.1 ~a ~a~C~CContent-Length: 0~C~CConnection: close~C~C~C~C"
            code text #\Return #\Linefeed #\Return #\Linefeed
            #\Return #\Linefeed #\Return #\Linefeed)
    :external-format :latin-1)
   stream)
  (finish-output stream))
