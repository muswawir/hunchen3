;;; h3.lisp — HTTP/3 framing + session over an abstract transport
;;; (RFC 9114). QUIC itself needs a UDP/TLS-1.3 stack no Quicklisp
;;; library provides; this file implements everything above it: the
;;; varint frame codec (DATA/HEADERS/SETTINGS/GOAWAY), QPACK field
;;; sections on request streams, and dispatch that reuses Hunchentoot's
;;; pipeline via SERVE-HEADERS-VIA-H1. Transports: an in-process pipe
;;; (deterministic tests + a working H3 round trip today) and a seam
;;; for a future real QUIC backend. Static-only QPACK is RFC-legal:
;;; both dynamic capacities default to 0, so no encoder/decoder
;;; streams are required.
(in-package #:hunchen3)

(define-condition h3-error (error)
  ((message :initarg :message :reader h3-error-message))
  (:report (lambda (c s) (format s "HTTP/3 error: ~a"
                                (h3-error-message c)))))

;;; ---- frame types (RFC 9114 §7.2) ----

(defconstant +h3-frame-data+ 0)
(defconstant +h3-frame-headers+ 1)
(defconstant +h3-frame-cancel-push+ 3)
(defconstant +h3-frame-settings+ 4)
(defconstant +h3-frame-push-promise+ 5)
(defconstant +h3-frame-goaway+ 7)
(defconstant +h3-frame-max-push-id+ 13)

(defconstant +h3-settings-qpack-max-table-capacity+ 1)
(defconstant +h3-settings-max-field-section-size+ 6)
(defconstant +h3-settings-qpack-blocked-streams+ 7)

(defconstant +h3-stream-control+ 0)
(defconstant +h3-stream-push+ 1)
(defconstant +h3-stream-qpack-encoder+ 2)
(defconstant +h3-stream-qpack-decoder+ 3)

(defun h3-encode-frame (type payload)
  "Single allocation sized from varint lengths (was: 2 varint vectors
   + 2 COERCE copies + CONCATENATE)."
  (declare (type (integer 0 #x3fffffffffffffff) type)
           (type (vector (unsigned-byte 8)) payload)
           (optimize (speed 3) (safety 1)))
  (let* ((nt (quic-varint-length type))
         (nl (quic-varint-length (length payload)))
         (v (make-ub8 (+ nt nl (length payload)))))
    (declare (type fixnum nt nl))
    (ub8-emit-varint v type)
    (ub8-emit-varint v (length payload))
    (ub8-append v payload)
    (ub8-finish v)))

(defun h3-split-frames (octets)
  "Parse all complete frames in OCTETS. Signals H3-ERROR on truncation."
  (let ((pos 0) (end (length octets)) (frames nil))
    (loop while (< pos end) do
      (multiple-value-bind (type p1) (quic-varint-decode octets :start pos)
        (multiple-value-bind (len p2) (quic-varint-decode octets :start p1)
          (when (> (+ p2 len) end)
            (error 'h3-error :message "truncated H3 frame"))
          (push (cons type (subseq octets p2 (+ p2 len))) frames)
          (setf pos (+ p2 len)))))
    (nreverse frames)))

;;; ---- abstract transport ----

(defgeneric transport-open-stream (transport)
  (:documentation "Open a client-initiated bidi stream; returns its id."))
(defgeneric transport-send (transport stream-id bytes &key end direction)
  (:documentation "Queue BYTES on STREAM-ID; END marks stream end.
   DIRECTION is :C2S (client to server) or :S2C (server to client)."))
(defgeneric transport-accept (transport)
  (:documentation "Block until a peer opens a stream; returns its id."))
(defgeneric transport-recv (transport stream-id &key direction)
  (:documentation "Block until bytes/end arrive; returns (bytes end-p)."))

(defstruct (pipe-stream (:conc-name ps-))
  (id 0) (lock) (cv) (c2s nil) (s2c nil) (c2s-ended nil) (s2c-ended nil))

(defclass pipe-transport ()
  ((streams :initform (make-hash-table) :reader pipe-streams)
   (lock :initform (bt:make-lock "pipe") :reader pipe-lock)
   (new-cv :initform (bt:make-condition-variable) :reader pipe-new-cv)
   (pending :initform nil :accessor pipe-pending)
   (next-id :initform 0 :accessor pipe-next-id))
  (:documentation "Deterministic in-process H3 transport. Even ids are
client-initiated bidi streams; the server accepts them in order."))

(defun %pipe-ensure-stream (transport id)
  "Lock-free: caller must hold the transport lock."
  (with-slots (streams) transport
    (or (gethash id streams)
        (let ((s (make-pipe-stream :id id :lock (bt:make-lock "ps")
                                   :cv (bt:make-condition-variable))))
          (setf (gethash id streams) s)
          s))))

(defun pipe-ensure-stream (transport id)
  (bt:with-lock-held ((pipe-lock transport))
    (%pipe-ensure-stream transport id)))

(defmethod transport-open-stream ((transport pipe-transport))
  (bt:with-lock-held ((pipe-lock transport))
    (let ((id (pipe-next-id transport)))
      (incf (pipe-next-id transport) 4)
      (%pipe-ensure-stream transport id)
      (setf (pipe-pending transport)
            (nconc (pipe-pending transport) (list id)))
      (bt:condition-notify (pipe-new-cv transport))
      id)))

(defmethod transport-send ((transport pipe-transport) stream-id bytes
                             &key end (direction :c2s))
  (let ((s (pipe-ensure-stream transport stream-id)))
    (bt:with-lock-held ((ps-lock s))
      (if (eq direction :s2c)
          (progn
            (setf (ps-s2c s)
                  (nconc (ps-s2c s) (list (cons (copy-seq bytes) end))))
            (when end (setf (ps-s2c-ended s) t)))
          (progn
            (setf (ps-c2s s)
                  (nconc (ps-c2s s) (list (cons (copy-seq bytes) end))))
            (when end (setf (ps-c2s-ended s) t))))
      (bt:condition-notify (ps-cv s)))))

(defmethod transport-accept ((transport pipe-transport))
  (bt:with-lock-held ((pipe-lock transport))
    (loop while (null (pipe-pending transport)) do
      (bt:condition-wait (pipe-new-cv transport) (pipe-lock transport)))
    (pop (pipe-pending transport))))

(defmethod transport-recv ((transport pipe-transport) stream-id
                              &key (direction :c2s))
  (let ((s (pipe-ensure-stream transport stream-id)))
    (flet ((queue () (if (eq direction :s2c) (ps-s2c s) (ps-c2s s)))
           ((setf queue) (v) (if (eq direction :s2c)
                                 (setf (ps-s2c s) v)
                                 (setf (ps-c2s s) v)))
           (ended () (if (eq direction :s2c)
                         (ps-s2c-ended s) (ps-c2s-ended s))))
      (bt:with-lock-held ((ps-lock s))
        (let ((item (loop (cond ((queue) (return (pop (queue))))
                              ((ended) (return nil))
                              (t (bt:condition-wait (ps-cv s)
                                                    (ps-lock s)))))))
          (if (null item)
              (values #() t)
              (values (car item) (cdr item))))))))

;;; ---- H3 session ----

(defstruct h3-conn
  (acceptor nil) (transport nil)
  (remote '("pipe" 0)) (local '("pipe" 443))
  (qpack-ctx (make-qpack-context)))

(defun h3-read-stream-frames (transport stream-id &key (direction :c2s))
  "Collect H3 frames on STREAM-ID until END."
  (let ((buf (make-array 0 :element-type '(unsigned-byte 8)
                           :adjustable t :fill-pointer 0))
        (frames nil) (done nil))
    (loop until done do
      (multiple-value-bind (chunk end-p)
          (transport-recv transport stream-id :direction direction)
        (loop for b across chunk do (vector-push-extend b buf))
        (setf done end-p)))
    ;; Incremental parse: keep unconsumed tail (should be empty at END).
    (setf frames (h3-split-frames buf))
    frames))

(defun h3-handle-stream (conn stream-id)
  (handler-case
      (let ((frames (h3-read-stream-frames (h3-conn-transport conn) stream-id))
            (headers nil) (body (make-array 0 :element-type '(unsigned-byte 8)
                                              :adjustable t :fill-pointer 0)))
        (dolist (f frames)
          (case (car f)
            (#.+h3-frame-headers+
             (setf headers (qpack-decode-block (h3-conn-qpack-ctx conn)
                                              (cdr f))))
            (#.+h3-frame-data+
             (ub8-append body (cdr f)))
            (otherwise nil)))
        (unless headers
          (error 'h3-error :message "H3 stream without HEADERS"))
        (let* ((raw (serve-headers-via-h1
                     (h3-conn-acceptor conn) nil
                     (h3-conn-remote conn) (h3-conn-local conn)
                     headers body))
               (sep (search #(13 10 13 10) raw))
               (h1-head (subseq raw 0 sep))
               (h1-body (subseq raw (+ sep 4))))
          ;; Shared byte-level head parser (was: two CL-PPCRE passes
          ;; recompiled per response here).
          (multiple-value-bind (status head-alist)
              (handler-case (parse-h1-head h1-head)
                (frame-error ()
                  (error 'h3-error :message "bad H1 status")))
            (let ((resp-headers (cons (cons ":status" status)
                                      head-alist)))
              (transport-send
               (h3-conn-transport conn) stream-id
               (h3-encode-frame +h3-frame-headers+
                                (qpack-encode-block resp-headers))
               :end nil :direction :s2c)
              (transport-send
               (h3-conn-transport conn) stream-id
               (h3-encode-frame +h3-frame-data+ h1-body)
               :end t :direction :s2c)))))
    (error (e)
      (ignore-errors
       (format *error-output* "hunchen3 h3 stream ~a: ~a~%" stream-id e)))))

(defun h3-serve-transport (acceptor transport &key (count nil) remote local)
  "Serve H3 request streams from TRANSPORT through ACCEPTOR's pipeline.
   COUNT limits streams (nil = forever). Streams are dispatched to
   the acceptor's worker pool if available, else a thread is spawned."
  (let ((conn (make-h3-conn :acceptor acceptor :transport transport
                             :remote (or remote '("pipe" 0))
                             :local (or local '("pipe" 443))))
        (pool (when (and (typep acceptor 'standard-object)
                         (slot-exists-p acceptor 'h2-pool)
                         (slot-boundp acceptor 'h2-pool))
                (slot-value acceptor 'h2-pool)))
        (n 0))
    (loop (when (and count (>= n count)) (return))
          (let ((sid (handler-case (transport-accept transport)
                       ;; A closed connection (e.g. QUIC close) ends
                       ;; serving quietly instead of dumping a backtrace.
                       (quic-conn-error () (return)))))
            (incf n)
            (if pool
                (h2-worker-pool-push pool (lambda () (h3-handle-stream conn sid)))
                (bt:make-thread (lambda () (h3-handle-stream conn sid))
                                :name (format nil "hunchen3/h3-~a" sid)))))))

(defun h3-client-get (transport authority path &key (scheme "http"))
  "One-shot H3 GET over TRANSPORT. Returns (status headers body)."
  (let ((sid (transport-open-stream transport))
        (qctx (make-qpack-context)))
    (transport-send
     transport sid
     (h3-encode-frame +h3-frame-headers+
                      (qpack-encode-block
                       `((":method" . "GET") (":path" . ,path)
                         (":scheme" . ,scheme)
                         (":authority" . ,authority))))
     :end t)
    (let ((frames (h3-read-stream-frames transport sid :direction :s2c))
          (headers nil)
          (body (make-array 0 :element-type '(unsigned-byte 8)
                              :adjustable t :fill-pointer 0)))
      (dolist (f frames)
        (case (car f)
          (#.+h3-frame-headers+
           (setf headers (qpack-decode-block qctx (cdr f))))
          (#.+h3-frame-data+
           (loop for b across (cdr f) do (vector-push-extend b body)))
          (otherwise nil)))
      (values (cdr (assoc ":status" headers :test #'string=))
              headers body))))
