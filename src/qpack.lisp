;;; qpack.lisp — QPACK field compression (RFC 9204), static subset.
;;; Our encoder uses the static table + literals only (no dynamic
;;; table: legal, since peers advertise capacity 0 by default). Our
;;; decoder handles the full field-section syntax including dynamic
;;; references, fed by an encoder-stream processor, so a future
;;; dynamic-table-using peer still decodes. Huffman strings are the
;;; same code as HPACK (RFC 9204 §4.2), shared from hpack.lisp.
(in-package #:hunchen3)

;;; ---- tables ----

(defstruct qpack-context
  ;; Decoder dynamic table, absolute indices: entry ABS-COUNT-1 is
  ;; newest. ABSOLUTE oldest = INSERT-COUNT - length(TABLE).
  (table nil) (size 0) (max-size 4096) (protocol-max 65536)
  (insert-count 0))

(defstruct qpack-encoder
  (table nil) (size 0) (max-size 0) (protocol-max 4096)
  (insert-count 0))

(defun qpack-static-entry (index)
  (if (<= 0 index 98)
      (aref +qpack-static-table+ index)
      (error 'frame-error :message "qpack static index out of range")))

;;; ---- O(1) static-table lookup (replaces 99-entry string= scans) ----

(defun %build-qpack-static-full-index ()
  (let ((outer (make-hash-table :test #'equal)))
    (loop for i from 0 to 98
          for e = (qpack-static-entry i)
          for n = (first e) for v = (second e)
          for sub = (or (gethash n outer)
                         (setf (gethash n outer)
                               (make-hash-table :test #'equal)))
          do (unless (gethash v sub)
               (setf (gethash v sub) i)))
    outer))

(defun %build-qpack-static-name-index ()
  (let ((h (make-hash-table :test #'equal)))
    (loop for i from 0 to 98
          for n = (first (qpack-static-entry i))
          do (unless (gethash n h)
               (setf (gethash n h) i)))
    h))

(defparameter +qpack-static-full-index+ (%build-qpack-static-full-index))
(defparameter +qpack-static-name-index+ (%build-qpack-static-name-index))

(defun qpack-static-full (name value)
  (declare (type string name value)
           (optimize (speed 3) (safety 1)))
  (let ((sub (gethash name +qpack-static-full-index+)))
    (and sub (gethash value sub))))

(defun qpack-static-name (name)
  (declare (type string name)
           (optimize (speed 3) (safety 1)))
  (gethash name +qpack-static-name-index+))

(defun qpack-evict (ctx)
  (loop while (> (qpack-context-size ctx) (qpack-context-max-size ctx))
        for entry = (car (last (qpack-context-table ctx)))
        do (setf (qpack-context-table ctx)
                 (butlast (qpack-context-table ctx)))
           (decf (qpack-context-size ctx) (hpack-entry-size entry))))

(defun qpack-insert (ctx name value)
  (let ((size (entry-octet-size name value)))
    (if (> size (qpack-context-max-size ctx))
        (setf (qpack-context-table ctx) nil
              (qpack-context-size ctx) 0)
        (progn
          (loop while (> (+ (qpack-context-size ctx) size)
                         (qpack-context-max-size ctx))
                for entry = (car (last (qpack-context-table ctx)))
                do (setf (qpack-context-table ctx)
                         (butlast (qpack-context-table ctx)))
                   (decf (qpack-context-size ctx)
                         (hpack-entry-size entry)))
          (push (make-hpack-entry :name name :value value :size size)
                (qpack-context-table ctx))
          (incf (qpack-context-size ctx) size)))
    (incf (qpack-context-insert-count ctx))))

(defun qpack-dynamic-resolve (ctx abs-index)
  (let* ((oldest (- (qpack-context-insert-count ctx)
                    (length (qpack-context-table ctx))))
         (pos (- (qpack-context-insert-count ctx) 1 abs-index)))
    (unless (and (>= abs-index oldest)
                 (< abs-index (qpack-context-insert-count ctx)))
      (error 'frame-error :message "qpack dynamic index out of range"))
    (let ((e (nth pos (qpack-context-table ctx))))
      (cons (hpack-entry-name e) (hpack-entry-value e)))))

;;; ---- string literals (shared shape with HPACK, §4.1.2) ----

(defun qpack-decode-string (octets pos)
  (hpack-decode-string octets pos))

(defun qpack-encode-string (string)
  (hpack-encode-string string))

;;; ---- encoder-stream instructions (§4.3, decoder side) ----

(defun qpack-process-encoder-stream (ctx octets)
  "Apply encoder-stream instructions (insert/capacity/duplicate)."
  (let ((pos 0) (end (length octets)))
    (loop while (< pos end) do
      (let ((b (aref octets pos)))
        (cond
          ((logbitp 7 b) ; insert with name reference: 1|T|idx(6+)
           (multiple-value-bind (idx p1)
               (hpack-decode-integer octets 6 :start pos)
             (multiple-value-bind (name p2)
                 (if (logbitp 6 (aref octets pos))
                     (values (first (qpack-static-entry idx)) p1)
                     (values (car (qpack-dynamic-resolve
                                   ctx (- (qpack-context-insert-count ctx)
                                          idx 1)))
                             p1))
               (multiple-value-bind (value p3)
                   (qpack-decode-string octets p2)
                 (setf pos p3)
                 (qpack-insert ctx name value)))))
          ((logbitp 6 b) ; insert with literal name: 01|H|len(5+)
           (multiple-value-bind (nlen p1)
               (hpack-decode-integer octets 5 :start pos)
             (let ((h-p (logbitp 5 (aref octets pos)))
                   (nend (+ p1 nlen)))
               (multiple-value-bind (value p3)
                   (qpack-decode-string octets nend)
                 (setf pos p3)
                 (qpack-insert
                  ctx
                  (if h-p
                      (utf8-octets-to-string
                       (huffman-decode octets :start p1 :end nend))
                      (utf8-octets-to-string
                       octets :start p1 :end nend))
                  value)))))
          ((logbitp 5 b) ; capacity: 001|value(5+)
           (multiple-value-bind (cap p1)
               (hpack-decode-integer octets 5 :start pos)
             (setf pos p1)
             (when (> cap (qpack-context-protocol-max ctx))
               (error 'frame-error :message "qpack capacity too large"))
             (setf (qpack-context-max-size ctx) cap)
             (qpack-evict ctx)))
          (t ; duplicate: 000|idx(5+)
           (multiple-value-bind (idx p1)
               (hpack-decode-integer octets 5 :start pos)
             (setf pos p1)
             (let ((abs-idx (- (qpack-context-insert-count ctx) idx 1)))
               (let ((e (qpack-dynamic-resolve ctx abs-idx)))
                 (qpack-insert ctx (car e) (cdr e)))))))))))

;;; ---- field sections (§4.5) ----

(defun qpack-decode-block (ctx octets)
  "Decode one encoded field section. Dynamic state must already
   reflect the declared Required Insert Count (our pipe transport
   delivers encoder bytes first; live blocking decoders would wait).
   OCTETS must be a simple octet vector (freeze adjustable builders
   first); every byte below is then an open-coded aref."
  (declare (type ub8-vector octets)
           (optimize (speed 3) (safety 1)))
  (multiple-value-bind (enc-ric p0)
      (hpack-decode-integer octets 8 :start 0)
    (declare (type fixnum enc-ric p0))
    (multiple-value-bind (delta p1)
        (hpack-decode-integer octets 7 :start p0)
      (declare (type fixnum delta p1))
      (let* ((sign (logbitp 7 (aref octets p0)))
             (ric (if (zerop enc-ric) 0 enc-ric))
             (base (the fixnum (if sign
                                   (the fixnum (- (the fixnum (- ric delta)) 1))
                                   (the fixnum (+ ric delta)))))
             (pos p1)
             (end (length octets))
             (headers nil))
        (declare (type fixnum ric base pos end))
        (when (> ric (the fixnum (qpack-context-insert-count ctx)))
          (error 'frame-error :message "qpack blocked: insert count not met"))
        (loop while (< pos end) do
          (let ((b (aref octets pos)))
            (declare (type (unsigned-byte 8) b))
            (cond
              ((logbitp 7 b)
               (multiple-value-bind (idx next)
                   (hpack-decode-integer octets 6 :start pos)
                 (declare (type fixnum idx next))
                 (setf pos next)
                 (if (logbitp 6 b)
                     (let ((e (qpack-static-entry idx)))
                       (push (cons (first e) (second e)) headers))
                     (push (qpack-dynamic-resolve ctx (the fixnum (- (the fixnum (- ric idx)) 1)))
                           headers))))
              ((and (not (logbitp 6 b)) (not (logbitp 5 b)) (logbitp 4 b))
               (multiple-value-bind (pidx next)
                   (hpack-decode-integer octets 4 :start pos)
                 (declare (type fixnum pidx next))
                 (setf pos next)
                 (push (qpack-dynamic-resolve ctx (the fixnum (+ base pidx))) headers)))
              ((logbitp 6 b)
               (multiple-value-bind (idx q1)
                   (hpack-decode-integer octets 4 :start pos)
                 (declare (type fixnum idx q1))
                 (multiple-value-bind (nm q2)
                     (if (logbitp 4 (aref octets pos))
                         (values (first (qpack-static-entry idx)) q1)
                         (values (car (qpack-dynamic-resolve
                                       ctx (the fixnum (- (the fixnum (- ric idx)) 1))))
                                 q1))
                   (multiple-value-bind (value q3)
                       (qpack-decode-string octets q2)
                     (declare (type fixnum q3))
                     (setf pos q3)
                     (push (cons nm value) headers)))))
              ((and (not (logbitp 6 b)) (not (logbitp 5 b)) (not (logbitp 4 b)))
               (multiple-value-bind (pidx q1)
                   (hpack-decode-integer octets 3 :start pos)
                 (declare (type fixnum pidx q1))
                 (multiple-value-bind (value q2)
                     (qpack-decode-string octets q1)
                   (declare (type fixnum q2))
                   (setf pos q2)
                   (push (cons (car (qpack-dynamic-resolve
                                     ctx (the fixnum (+ base pidx))))
                               value)
                         headers))))
              (t
               (multiple-value-bind (nlen q1)
                   (hpack-decode-integer octets 3 :start pos)
                 (declare (type fixnum nlen q1))
                 (let ((h-p (logbitp 2 (aref octets pos)))
                       (nend (the fixnum (+ q1 nlen))))
                   (declare (type fixnum nend))
                   (multiple-value-bind (value q2)
                       (qpack-decode-string octets nend)
                     (declare (type fixnum q2))
                     (setf pos q2)
                     (push (cons (if h-p
                                     (utf8-octets-to-string
                                      (huffman-decode octets :start q1 :end nend))
                                     (utf8-octets-to-string
                                      octets :start q1 :end nend))
                                 value)
                           headers))))))))
        (nreverse headers)))))

(defun qpack-encode-block (headers)
  "Static-only field section (prefix 0x00 0x00: no dynamic state).
   Sensitive names use N=1 literals. Single-buffer emission: no APPEND
   chains, no COERCE copies, one static-table lookup per header."
  (declare (optimize (speed 3) (safety 1)))
  (let ((v (make-ub8 128)))
    (ub8-push v 0) (ub8-push v 0)
    (dolist (h headers)
      (destructuring-bind (name . value) h
        (declare (type string name value))
        (let ((full (qpack-static-full name value))
              (nidx (qpack-static-name name))
              (sens (gethash name +never-index-set+)))
          (cond
            (full
             (ub8-emit-int v full 6 #xc0))
            (nidx
             (ub8-emit-int v nidx 4 (if sens #x70 #x50))
             (ub8-append v (qpack-encode-string value)))
            (t
             (let* ((raw (utf8-string-to-octets name))
                    (hlen (huffman-encoded-length raw))
                    (n-huffman (< hlen (* 8 (length raw)))))
               (when n-huffman
                 (setf raw (huffman-encode raw)))
               (ub8-emit-int v (length raw) 3
                              (logior #x20 (if sens #x10 0)
                                      (if n-huffman #x08 0)))
               (ub8-append v raw)
               (ub8-append v (qpack-encode-string value))))))))
    (ub8-finish v)))
