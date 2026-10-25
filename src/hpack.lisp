;;; hpack.lisp — HPACK integer codec, Huffman decoder, dynamic table
;;; (RFC 7541). The decoder handles everything real clients send:
;;; indexed fields, all three literal forms, table-size updates,
;;; Huffman strings, and a persistent per-connection dynamic table.
;;; The encoder emits the minimal valid subset (static indexed +
;;; literal without indexing), which is all our response path needs.
(in-package #:hunchen3)

(declaim (ftype (function (ub8-vector fixnum &key (:start fixnum))
                          (values fixnum fixnum))
                hpack-decode-integer))

(defparameter +hpack-static-table+
  #(nil
    (":authority" "") (":method" "GET") (":method" "POST")
    (":path" "/") (":path" "/index.html") (":scheme" "http")
    (":scheme" "https") (":status" "200") (":status" "204")
    (":status" "206") (":status" "304") (":status" "400")
    (":status" "404") (":status" "500") ("accept-charset" "")
    ("accept-encoding" "gzip, deflate") ("accept-language" "")
    ("accept-ranges" "") ("accept" "") ("access-control-allow-origin" "")
    ("age" "") ("allow" "") ("authorization" "")
    ("cache-control" "") ("content-disposition" "")
    ("content-encoding" "") ("content-language" "")
    ("content-length" "") ("content-location" "")
    ("content-range" "") ("content-type" "") ("cookie" "")
    ("date" "") ("etag" "") ("expect" "") ("expires" "")
    ("from" "") ("host" "") ("if-match" "")
    ("if-modified-since" "") ("if-none-match" "")
    ("if-range" "") ("if-unmodified-since" "") ("last-modified" "")
    ("link" "") ("location" "") ("max-forwards" "")
    ("proxy-authenticate" "") ("proxy-authorization" "")
    ("range" "") ("referer" "") ("refresh" "") ("retry-after" "")
    ("server" "") ("set-cookie" "") ("strict-transport-security" "")
    ("transfer-encoding" "") ("user-agent" "") ("vary" "")
    ("via" "") ("www-authenticate" "")))

;;; ---- O(1) static-table lookup (replaces 61-entry string= scans) ----
;;; FULL maps name -> (value -> first index); NAME maps name -> first
;;; index. Nested hashes so lookups allocate nothing (no cons keys).

(defun %build-hpack-static-full-index ()
  (let ((outer (make-hash-table :test #'equal)))
    (loop for i from 1 to 61
          for e = (aref +hpack-static-table+ i)
          for n = (first e) for v = (second e)
          for sub = (or (gethash n outer)
                         (setf (gethash n outer)
                               (make-hash-table :test #'equal)))
          do (unless (gethash v sub)
               (setf (gethash v sub) i)))
    outer))

(defun %build-hpack-static-name-index ()
  (let ((h (make-hash-table :test #'equal)))
    (loop for i from 1 to 61
          for n = (first (aref +hpack-static-table+ i))
          do (unless (gethash n h)
               (setf (gethash n h) i)))
    h))

(defparameter +hpack-static-full-index+ (%build-hpack-static-full-index))
(defparameter +hpack-static-name-index+ (%build-hpack-static-name-index))

(defun hpack-static-full-lookup (name value)
  "First static index with NAME and VALUE, or nil. Zero garbage."
  (declare (type string name value)
           (optimize (speed 3) (safety 1)))
  (let ((sub (gethash name +hpack-static-full-index+)))
    (and sub (gethash value sub))))

(defun hpack-static-name-lookup (name)
  "First static index with NAME, or nil. Zero garbage."
  (declare (type string name)
           (optimize (speed 3) (safety 1)))
  (gethash name +hpack-static-name-index+))

;;; ---- raw Huffman code vectors (no cons cells on the hot path) ----

(defparameter +huffman-code-bits+
  (let ((v (make-array 257 :element-type 'fixnum)))
    (dotimes (i 257 v) (setf (aref v i) (car (aref +huffman-codes+ i)))))
  "Code bits per symbol, LSB-aligned (RFC 7541 Appendix B).")

(defparameter +huffman-code-lens+
  (let ((v (make-array 257 :element-type '(unsigned-byte 8))))
    (dotimes (i 257 v) (setf (aref v i) (cdr (aref +huffman-codes+ i)))))
  "Code lengths per symbol.")

;; Declared so hot loops get direct (non-hairy) refs and inline fixnum
;; arithmetic instead of generic ASH/IOR. The builders above establish
;; exactly these types.
(declaim (type (simple-array fixnum (257)) +huffman-code-bits+)
         (type (simple-array (unsigned-byte 8) (257)) +huffman-code-lens+))

(defparameter +never-index-set+
  (let ((h (make-hash-table :test #'equal :size 8)))
    (dolist (n '("cookie" "set-cookie" "authorization"
                 "proxy-authorization" "proxy-authenticate") h)
      (setf (gethash n h) t)))
  "Sensitive fields (RFC 7541 §7.1.2): never index these.")

(defstruct hpack-context
  (table nil) (size 0) (max-size 4096) (protocol-max 4096))

(defun static-table-entry (index)
  (if (<= 1 index 61)
      (aref +hpack-static-table+ index)
      (error 'frame-error :message "static table index out of range")))

(defun hpack-decode-integer (octets prefix-bits &key (start 0))
  (declare (type ub8-vector octets)
           (type fixnum prefix-bits start)
           (optimize (speed 3) (safety 1)))
  (let ((max-first (the fixnum (1- (the fixnum (ash 1 prefix-bits)))))
        (first (ldb (byte prefix-bits 0) (aref octets start))))
    (declare (type fixnum max-first first))
    (if (< first max-first)
        (values first (the fixnum (1+ start)))
        (let ((value max-first) (shift 0) (pos (the fixnum (1+ start))))
          (declare (type fixnum value shift pos))
          (loop (let ((b (aref octets pos)))
                  (declare (type (unsigned-byte 8) b))
                  (incf pos)
                  (setf value (the fixnum (+ value (the fixnum (ash (ldb (byte 7 0) b) shift))))
                        shift (the fixnum (+ shift 7)))
                  (when (zerop (ldb (byte 1 7) b)) (return))))
          (values value pos)))))

(defun hpack-encode-integer (value prefix-bits first-byte)
  (declare (type fixnum value prefix-bits first-byte)
           (optimize (speed 3) (safety 1)))
  (let ((max-first (the fixnum (1- (the fixnum (ash 1 prefix-bits))))))
    (declare (type fixnum max-first))
    (if (< value max-first)
        (list (logior first-byte value))
        (let ((out (list (logior first-byte max-first))))
          (decf value max-first)
          (loop (let ((b (ldb (byte 7 0) value)))
                  (declare (type (unsigned-byte 8) b))
                  (setf value (ash value -7))
                  (push (if (zerop value) b (logior b 128)) out)
                  (when (zerop value) (return))))
          (nreverse out)))))

(defstruct hpack-entry
  "One dynamic-table entry. SIZE is cached at insert so eviction never
   re-encodes the strings (the old code ran two UTF-8 encodes per
   evicted entry, per insert)."
  (name "" :type string)
  (value "" :type string)
  (size 32 :type fixnum))

(defun entry-octet-size (name value)
  (+ (utf8-length name) (utf8-length value) 32))

(defun hpack-evict (ctx)
  (loop while (> (hpack-context-size ctx) (hpack-context-max-size ctx))
        for entry = (car (last (hpack-context-table ctx)))
        do (setf (hpack-context-table ctx)
                 (butlast (hpack-context-table ctx)))
           (decf (hpack-context-size ctx) (hpack-entry-size entry))))

(defun hpack-insert (ctx name value)
  (let ((size (entry-octet-size name value)))
    (if (> size (hpack-context-max-size ctx))
        (setf (hpack-context-table ctx) nil (hpack-context-size ctx) 0)
        (progn
          (loop while (> (+ (hpack-context-size ctx) size)
                         (hpack-context-max-size ctx))
                for entry = (car (last (hpack-context-table ctx)))
                do (setf (hpack-context-table ctx)
                         (butlast (hpack-context-table ctx)))
                   (decf (hpack-context-size ctx)
                         (hpack-entry-size entry)))
          (push (make-hpack-entry :name name :value value :size size)
                (hpack-context-table ctx))
          (incf (hpack-context-size ctx) size)))))

(defun hpack-resolve (ctx index)
  (cond ((<= 1 index 61)
         (let ((e (static-table-entry index)))
           (cons (first e) (second e))))
        (t (let ((dyn (nth (- index 62) (hpack-context-table ctx))))
             (unless dyn (error 'frame-error :message "bad dynamic index"))
             (cons (hpack-entry-name dyn) (hpack-entry-value dyn))))))

(defun make-huffman-tree ()
  (let ((root (vector nil nil nil)))
    (dotimes (sym 257)
      (destructuring-bind (code . nbits) (aref +huffman-codes+ sym)
        (let ((node root))
          (loop for i from (1- nbits) downto 0 do
            (let ((bit (ldb (byte 1 i) code)))
              (unless (aref node bit)
                (setf (aref node bit) (vector nil nil nil)))
              (setf node (aref node bit))))
          (setf (aref node 2) sym))))
    root))

(defparameter +huffman-root+ (make-huffman-tree))

(defun huffman-decode (octets &key (start 0) end)
  "Decode the Huffman string in OCTETS[START,END) to fresh octets.
   Tree-walk into a pre-sized buffer: the longest RFC 7541 code is
   30 bits, the shortest 5, so output is under 2x input — one
   allocation, no per-byte extend calls, no COERCE copy."
  (declare (type ub8-vector octets)
           (type fixnum start)
           (optimize (speed 3) (safety 1)))
  (let* ((end (or end (length octets)))
         (out (make-array (max 16 (* 2 (- end start)))
                            :element-type '(unsigned-byte 8)))
         (node +huffman-root+)
         (pending 0)
         (all-ones t)
         (pos 0))
    (declare (type fixnum end pending pos)
             (type simple-vector node))
    (loop for j of-type fixnum from start below end do
      (let ((byte (aref octets j)))
        (declare (type (unsigned-byte 8) byte))
        (loop for i of-type fixnum from 7 downto 0 do
          (let ((bit (ldb (byte 1 i) byte)))
            (declare (type (unsigned-byte 8) bit))
            (setf node (aref node bit)
                  pending (1+ pending))
            (unless node (error 'frame-error :message "bad huffman code"))
            (if (aref node 2)
                (let ((sym (aref node 2)))
                  (declare (type fixnum sym))
                  (when (= sym 256)
                    (error 'frame-error :message "EOS in huffman string"))
                  (setf (aref out pos) sym)
                  (incf pos)
                  (setf node +huffman-root+ pending 0 all-ones t))
                (unless (= bit 1) (setf all-ones nil)))))))
    (when (plusp pending)
      (unless (and (<= pending 7) all-ones)
        (error 'frame-error :message "bad huffman padding")))
    (let ((result (make-array pos :element-type '(unsigned-byte 8))))
      (declare (type fixnum pos))
      (replace result out)
      result)))

(defun hpack-decode-string (octets pos)
  (declare (type ub8-vector octets)
           (type fixnum pos)
           (optimize (speed 3) (safety 1)))
  (let* ((first (aref octets pos))
         (huffman-p (logbitp 7 first)))
    (multiple-value-bind (len next) (hpack-decode-integer octets 7 :start pos)
      (let ((end (+ next len)))
        (declare (type fixnum len next end))
        (values (if huffman-p
                    (utf8-octets-to-string
                     (huffman-decode octets :start next :end end))
                    (utf8-octets-to-string octets :start next :end end))
                end)))))

(defun hpack-decode-block (ctx octets)
  "Decode one HPACK block. OCTETS must be a simple octet vector
   (freeze adjustable builders with UB8-FINISH first); every byte
   below is then an open-coded aref instead of hairy dispatch."
  (declare (type ub8-vector octets)
           (optimize (speed 3) (safety 1)))
  (let ((pos 0) (end (length octets)) (headers nil) (saw-field nil))
    (declare (type fixnum pos end))
    (loop while (< pos end) do
      (let ((b (aref octets pos)))
        (declare (type (unsigned-byte 8) b))
        (cond
          ((logbitp 7 b)
           (multiple-value-bind (idx next) (hpack-decode-integer octets 7 :start pos)
             (declare (type fixnum idx next))
             (setf pos next saw-field t)
             (push (hpack-resolve ctx idx) headers)))
          ((logbitp 6 b)
           (multiple-value-bind (name-idx p1) (hpack-decode-integer octets 6 :start pos)
             (declare (type fixnum name-idx p1))
             (multiple-value-bind (name p2)
                 (if (zerop name-idx)
                     (hpack-decode-string octets p1)
                     (values (car (hpack-resolve ctx name-idx)) p1))
               (multiple-value-bind (value p3) (hpack-decode-string octets p2)
                 (declare (type fixnum p3))
                 (setf pos p3 saw-field t)
                 (push (cons name value) headers)
                 (hpack-insert ctx name value)))))
          ((logbitp 5 b)
           (when saw-field
             (error 'frame-error :message "size update after header field"))
           (multiple-value-bind (new-max next)
               (hpack-decode-integer octets 5 :start pos)
             (declare (type fixnum new-max next))
             (setf pos next)
             (when (> new-max (the fixnum (hpack-context-protocol-max ctx)))
               (error 'frame-error :message "size update exceeds maximum"))
             (setf (hpack-context-max-size ctx) new-max)
             (hpack-evict ctx)))
          (t
           (let ((prefix (if (logbitp 4 b) 4 4)))
             (multiple-value-bind (name-idx p1)
                 (hpack-decode-integer octets prefix :start pos)
               (declare (type fixnum name-idx p1))
               (multiple-value-bind (name p2)
                   (if (zerop name-idx)
                       (hpack-decode-string octets p1)
                       (values (car (hpack-resolve ctx name-idx)) p1))
                 (multiple-value-bind (value p3) (hpack-decode-string octets p2)
                   (declare (type fixnum p3))
                   (setf pos p3 saw-field t)
                   (push (cons name value) headers)))))))))
    (nreverse headers)))

(defun hpack-decode (octets &optional (ctx (make-hpack-context)))
  (hpack-decode-block ctx octets))

;;; ---- encoder: Huffman + dynamic table (response path) ----

(defstruct hpack-encoder
  (table nil) (size 0) (max-size 4096) (protocol-max 65536))

(defun hpack-encoder-evict (enc)
  (loop while (> (hpack-encoder-size enc) (hpack-encoder-max-size enc))
        for entry = (car (last (hpack-encoder-table enc)))
        do (setf (hpack-encoder-table enc)
                 (butlast (hpack-encoder-table enc)))
           (decf (hpack-encoder-size enc) (hpack-entry-size entry))))

(defun hpack-encoder-insert (enc name value)
  (let ((size (entry-octet-size name value)))
    (if (> size (hpack-encoder-max-size enc))
        (setf (hpack-encoder-table enc) nil (hpack-encoder-size enc) 0)
        (progn
          (loop while (> (+ (hpack-encoder-size enc) size)
                         (hpack-encoder-max-size enc))
                for entry = (car (last (hpack-encoder-table enc)))
                do (setf (hpack-encoder-table enc)
                         (butlast (hpack-encoder-table enc)))
                   (decf (hpack-encoder-size enc)
                         (entry-octet-size (car entry) (cdr entry))))
          (push (make-hpack-entry :name name :value value :size size)
                (hpack-encoder-table enc))
          (incf (hpack-encoder-size enc) size)))))

(defun huffman-encode (octets)
  "Huffman-encode OCTETS (RFC 7541 §5.2); pad the tail with EOS 1-bits.
   Whole-code emission into an exactly pre-sized buffer: no closures,
   no per-bit calls, one allocation."
  (declare (type ub8-vector octets)
           (optimize (speed 3) (safety 1)))
  (let* ((total-bits (huffman-encoded-length octets))
         (out (make-array (ceiling total-bits 8)
                            :element-type '(unsigned-byte 8)))
         (acc 0) (nbits 0) (pos 0))
    (declare (type fixnum total-bits acc nbits pos))
    (loop for byte of-type (unsigned-byte 8) across octets do
      (let ((code (aref +huffman-code-bits+ byte))
            (len (aref +huffman-code-lens+ byte)))
        (declare (type fixnum code len))
        (setf acc (logior (ash acc len) code)
              nbits (+ nbits len))
        (loop while (>= nbits 8) do
          (decf nbits 8)
          (setf (aref out pos) (ldb (byte 8 nbits) acc))
          (incf pos))
        ;; Drop the emitted bits: acc must hold exactly NBITS bits or
        ;; it grows without bound (the old code reset acc to 0 here).
        (setf acc (ldb (byte nbits 0) acc))))
    ;; Pad with EOS 1-bits up to the next byte boundary. A fixed REPEAT
    ;; count: emitting the 8th bit resets nbits to 0, still < 8.
    (unless (zerop nbits)
      (setf acc (logior (ash acc (- 8 nbits)) (1- (ash 1 (- 8 nbits)))))
      (setf (aref out pos) (ldb (byte 8 0) acc)))
    out))

(defun huffman-encoded-length (octets)
  (declare (type ub8-vector octets)
           (optimize (speed 3) (safety 1)))
  (let ((total 0))
    (declare (type fixnum total))
    (loop for byte of-type (unsigned-byte 8) across octets do
      (incf total (aref +huffman-code-lens+ byte)))
    total))

(defun hpack-encode-string (string)
  "A QPACK/HPACK string: H bit + length + bytes, Huffman iff shorter.
   Returns a fresh simple octet vector."
  (declare (optimize (speed 3) (safety 1)))
  (let* ((raw (utf8-string-to-octets string))
         (hlen (huffman-encoded-length raw))
         (v (make-ub8 (+ (length raw) 6))))
    (declare (type string string))
    (if (< hlen (* 8 (length raw)))
        (let ((enc (huffman-encode raw)))
          (ub8-emit-int v (length enc) 7 #x80)
          (ub8-append v enc))
        (progn
          (ub8-emit-int v (length raw) 7 #x00)
          (ub8-append v raw)))
    (ub8-finish v)))

(defun hpack-encoder-static-name (name)
  (hpack-static-name-lookup name))

(defun hpack-encoder-static-full (name value)
  (hpack-static-full-lookup name value))

(defun hpack-encode-literal (name value)
  (declare (type string name value)
           (optimize (speed 3) (safety 1)))
  (let ((v (make-ub8 64))
        (name-idx (hpack-static-name-lookup name)))
    (ub8-emit-int v (or name-idx 0) 4 #x00)
    (unless name-idx
      (let ((nb (utf8-string-to-octets name)))
        (ub8-emit-int v (length nb) 7 #x00)
        (ub8-append v nb)))
    (let ((vb (utf8-string-to-octets value)))
      (ub8-emit-int v (length vb) 7 #x00)
      (ub8-append v vb))
    (ub8-finish v)))

(defun hpack-encode (headers)
  (declare (optimize (speed 3) (safety 1)))
  (let ((v (make-ub8 128)))
    (dolist (h headers)
      (let ((static-idx (hpack-static-full-lookup (car h) (cdr h))))
        (if static-idx
            (ub8-emit-int v static-idx 7 #x80)
            (ub8-append v (hpack-encode-literal (car h) (cdr h))))))
    (ub8-finish v)))

(defun hpack-encode-block (enc headers)
  "Encode HEADERS with the stateful encoder ENC. Policy: static /
   dynamic full matches -> indexed; sensitive fields -> never-indexed;
   'server' and repeats of table names -> incremental indexing;
   everything else -> literal without indexing. Strings use Huffman
   when it saves bytes."
  (declare (optimize (speed 3) (safety 1)))
  (let ((v (make-ub8 128)))
    (dolist (h headers)
      (destructuring-bind (name . value) h
        (declare (type string name value))
        (let ((sidx (hpack-static-full-lookup name value)))
          (cond
            (sidx (ub8-emit-int v sidx 7 #x80))
            (t
             ;; One dynamic-table pass: full match and name match.
             (let ((dfull nil) (dname nil))
               (declare (type (or null fixnum) dfull dname))
               (loop for e in (hpack-encoder-table enc)
                     for i of-type fixnum from 62 do
                       (when (string= (hpack-entry-name e) name)
                         (unless dname (setf dname i))
                         (when (string= (hpack-entry-value e) value)
                           (setf dfull i)
                           (return))))
               (cond
                 (dfull (ub8-emit-int v dfull 7 #x80))
                 ((gethash name +never-index-set+)
                  ;; never-indexed literal (0001, 4-bit name index)
                  (let ((nidx (hpack-static-name-lookup name)))
                    (ub8-emit-int v (or nidx 0) 4 #x10)
                    (unless nidx (ub8-append v (hpack-encode-string name)))
                    (ub8-append v (hpack-encode-string value))))
                 (t
                  ;; incremental indexing for 'server' + table repeats,
                  ;; else literal without indexing.
                  (let* ((nidx (hpack-static-name-lookup name))
                         (incremental-p (or (string= name "server") dname)))
                    (if incremental-p
                        (progn
                          ;; 01 + 6-bit name index (static preferred)
                          (ub8-emit-int v (or nidx dname 0) 6 #x40)
                          (unless (or nidx dname)
                            (ub8-append v (hpack-encode-string name)))
                          (ub8-append v (hpack-encode-string value))
                          (hpack-encoder-insert enc name value))
                        (progn
                          ;; 0000 + 4-bit name index
                          (ub8-emit-int v (or nidx 0) 4 #x00)
                          (unless nidx
                            (ub8-append v (hpack-encode-string name)))
                          (ub8-append v (hpack-encode-string value)))))))))))))
    (ub8-finish v)))
