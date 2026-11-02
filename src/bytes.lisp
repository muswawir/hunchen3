;;; bytes.lisp — zero-garbage octet emission helpers.
;;;
;;; The hot encode paths (HPACK, QPACK, QUIC frames, H3 frames) used to
;;; build wire bytes as Lisp lists with APPEND, then COERCE to a vector:
;;; O(n^2) copying plus a full traversal of garbage per header block.
;;; Everything here appends into a single adjustable octet vector with a
;;; fill pointer (amortized O(1) per byte, one final copy out), with
;;; fixnum-typed internals so the disassembly shows no GENERIC-+/-.
(in-package #:hunchen3)

(deftype ub8-vector ()
  '(simple-array (unsigned-byte 8) (*)))

(declaim (inline make-ub8 ub8-push ub8-append ub8-length ub8-ensure ub8-finish
                 ub8-emit-int ub8-emit-varint utf8-length
                 utf8-octets-to-string utf8-string-to-octets))

(defun make-ub8 (&optional (capacity 64))
  "Fresh adjustable octet buffer."
  (declare (type fixnum capacity)
           (optimize (speed 3) (safety 1)))
  (make-array capacity :element-type '(unsigned-byte 8)
                       :adjustable t :fill-pointer 0))

(defun ub8-length (v)
  (declare (type (array (unsigned-byte 8) (*)) v)
           (optimize (speed 3) (safety 1)))
  (fill-pointer v))

(defun ub8-ensure (v extra)
  "Grow V so EXTRA more bytes fit. Doubling amortizes to O(1)/byte."
  (declare (type (array (unsigned-byte 8) (*)) v)
           (type fixnum extra)
           (optimize (speed 3) (safety 1)))
  (let ((need (+ (fill-pointer v) extra)))
    (when (> need (array-dimension v 0))
      (adjust-array v (max need (* 2 (array-dimension v 0)))
                    :element-type '(unsigned-byte 8)
                    :fill-pointer (fill-pointer v))))
  v)

(defun ub8-push (v byte)
  (declare (type (array (unsigned-byte 8) (*)) v)
           (type (unsigned-byte 8) byte)
           (optimize (speed 3) (safety 1)))
  (vector-push-extend byte v)
  v)

(defun ub8-append (v seq)
  "Bulk-copy SEQ (any octet sequence) into V. One REPLACE, no per-byte loop.
   NOTE: REPLACE validates indices against the FILL POINTER and silently
   copies nothing when :START1 is at/past it, so the full dimension is
   exposed for the copy and the fill pointer restored after."
  (declare (type (array (unsigned-byte 8) (*)) v)
           (optimize (speed 3) (safety 1)))
  (let ((n (length seq)))
    (declare (type fixnum n))
    (unless (zerop n)
      (ub8-ensure v n)
      (let ((fp (fill-pointer v)))
        (setf (fill-pointer v) (array-dimension v 0))
        (replace v seq :start1 fp :end1 (+ fp n))
        (setf (fill-pointer v) (+ fp n)))))
  v)

(defun ub8-append-from (v seq start)
  "Bulk-copy SEQ[START:] into V. One REPLACE, no per-byte loop (same
   fill-pointer dance as UB8-APPEND)."
  (declare (type (array (unsigned-byte 8) (*)) v)
           (type fixnum start)
           (optimize (speed 3) (safety 1)))
  (let ((n (- (length seq) start)))
    (declare (type fixnum n))
    (when (plusp n)
      (ub8-ensure v n)
      (let ((fp (fill-pointer v)))
        (setf (fill-pointer v) (array-dimension v 0))
        (replace v seq :start1 fp :end1 (+ fp n) :start2 start)
        (setf (fill-pointer v) (+ fp n)))))
  v)

(defun ub8-finish (v)
  "Freeze V as a fresh simple octet vector (the single copy-out)."
  (declare (type (array (unsigned-byte 8) (*)) v)
           (optimize (speed 3) (safety 1)))
  (let* ((n (fill-pointer v))
         (out (make-array n :element-type '(unsigned-byte 8))))
    (replace out v)
    out))

(defun ub8-emit-int (v value prefix-bits first-byte)
  "HPACK/QPACK §5.1 integer representation straight into V."
  (declare (type (array (unsigned-byte 8) (*)) v)
           (type fixnum value prefix-bits first-byte)
           (optimize (speed 3) (safety 1)))
  (let ((max-first (1- (ash 1 prefix-bits))))
    (declare (type fixnum max-first))
    (if (< value max-first)
        (ub8-push v (logior first-byte value))
        (progn
          (ub8-push v (logior first-byte max-first))
          (let ((rest (- value max-first)))
            (declare (type fixnum rest))
            (loop
              (let ((b (ldb (byte 7 0) rest)))
                (declare (type (unsigned-byte 8) b))
                (setf rest (ash rest -7))
                (if (zerop rest)
                    (progn (ub8-push v b) (return))
                    (ub8-push v (logior b 128)))))))))
  v)

(defun ub8-emit-varint (v value)
  "QUIC variable-length integer (RFC 9000 §16) straight into V."
  (declare (type (array (unsigned-byte 8) (*)) v)
           (type (integer 0 #x3fffffffffffffff) value)
           (optimize (speed 3) (safety 1)))
  (cond ((< value #x40)
         (ub8-push v value))
        ((< value #x4000)
         (ub8-push v (logior #x40 (ldb (byte 6 8) value)))
         (ub8-push v (ldb (byte 8 0) value)))
        ((< value #x40000000)
         (ub8-push v (logior #x80 (ldb (byte 6 24) value)))
         (ub8-push v (ldb (byte 8 16) value))
         (ub8-push v (ldb (byte 8 8) value))
         (ub8-push v (ldb (byte 8 0) value)))
        (t
         (ub8-push v (logior #xc0 (ldb (byte 6 56) value)))
         (ub8-push v (ldb (byte 8 48) value))
         (ub8-push v (ldb (byte 8 40) value))
         (ub8-push v (ldb (byte 8 32) value))
         (ub8-push v (ldb (byte 8 24) value))
         (ub8-push v (ldb (byte 8 16) value))
         (ub8-push v (ldb (byte 8 8) value))
         (ub8-push v (ldb (byte 8 0) value))))
  v)

(defun utf8-length (string)
  "Octet count of STRING as UTF-8, without encoding it. ASCII (the
   near-universal case for header names) is one pass, zero garbage."
  (declare (type string string)
           (optimize (speed 3) (safety 1)))
  (let ((n 0))
    (declare (type fixnum n))
    (loop for ch across string do
      (let ((c (char-code ch)))
        (declare (type fixnum c))
        (incf n (cond ((< c #x80) 1)
                      ((< c #x800) 2)
                      ((< c #x10000) 3)
                      (t 4)))))
    n))

(defparameter +utf8-external-format+
  (flexi-streams:make-external-format :utf-8)
  "Shared UTF-8 codec object. Passing the object instead of the
   :UTF-8 keyword skips flexi's per-call keyword-to-object
   conversion (MAKE-EXTERNAL-FORMAT, class-name lookup, koi8/ascii/
   code-page name checks) on every header string.")

(defun utf8-octets-to-string (octets &key (start 0) end)
  "Decode UTF-8 OCTETS[START,END) to a string. ASCII fast path (the
   near-universal case for headers): one pass, one allocation, no
   codec dispatch. Falls back to flexi on the first non-ASCII byte."
  (declare (type ub8-vector octets)
           (type fixnum start)
           (type (or null fixnum) end)
           (optimize (speed 3) (safety 1)))
  (let* ((end (or end (length octets)))
         (len (- end start))
         (out (make-string len)))
    (declare (type fixnum end len)
             (type simple-string out))
    (loop for i of-type fixnum from start below end
          for j of-type fixnum from 0
          for b of-type (unsigned-byte 8) = (aref octets i)
          do (if (< b 128)
                 (setf (schar out j) (code-char b))
                 (return-from utf8-octets-to-string
                   (flexi-streams:octets-to-string octets
                                                    :start start :end end
                                                    :external-format +utf8-external-format+))))
    out))

(defun utf8-string-to-octets (string)
  "Encode STRING as UTF-8 octets. ASCII fast path: one pass, one
   allocation, no codec dispatch. Falls back to flexi on the first
   non-ASCII character."
  (declare (type string string)
           (optimize (speed 3) (safety 1)))
  (let* ((n (length string))
         (out (make-array n :element-type '(unsigned-byte 8))))
    (declare (type fixnum n)
             (type ub8-vector out))
    (loop for ch across string
          for i of-type fixnum from 0
          for c of-type fixnum = (char-code ch)
          do (if (< c 128)
                 (setf (aref out i) c)
                 (return-from utf8-string-to-octets
                   (flexi-streams:string-to-octets string
                                                    :external-format +utf8-external-format+))))
    out))
