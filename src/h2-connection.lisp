;;; h2-connection.lisp — HTTP/2 connection state machine (RFC 9113).
;;; One TCP connection, many streams. The calling thread reads frames;
;;; each completed HEADERS stream is dispatched to Hunchentoot's normal
;;; handler pipeline on its own worker thread. Replies are captured as
;;; HTTP/1.1 bytes and reframed as HEADERS + DATA.
(in-package #:hunchen3)

(defparameter +client-preface+
  (flexi-streams:string-to-octets
   (format nil "PRI * HTTP/2.0~C~C~C~CSM~C~C~C~C"
           #\Return #\Linefeed #\Return #\Linefeed
           #\Return #\Linefeed #\Return #\Linefeed)
   :external-format :latin-1))

(defstruct (h2-worker-pool (:constructor %make-h2-worker-pool))
  (queue nil)
  (queue-tail nil)
  (lock (bt:make-lock "h2-pool-lock"))
  (cv (bt:make-condition-variable :name "h2-pool-cv"))
  (workers nil)
  (stop-p nil))

(defun make-h2-worker-pool (&key (size 16))
  (let ((pool (%make-h2-worker-pool)))
    (setf (h2-worker-pool-workers pool)
          (loop for i below size collect
                (bt:make-thread
                 (lambda ()
                   (loop
                     (let ((task nil))
                       (bt:with-lock-held ((h2-worker-pool-lock pool))
                         (loop while (and (null (h2-worker-pool-queue pool))
                                          (not (h2-worker-pool-stop-p pool)))
                               do (bt:condition-wait (h2-worker-pool-cv pool)
                                                     (h2-worker-pool-lock pool)))
                         (when (h2-worker-pool-stop-p pool)
                           (return))
                         (setf task (pop (h2-worker-pool-queue pool)))
                         (when (null (h2-worker-pool-queue pool))
                           (setf (h2-worker-pool-queue-tail pool) nil)))
                       (when task
                         (funcall task)))))
                 :name (format nil "hunchen3/h2-worker-~D" i))))
    pool))

(defun h2-worker-pool-push (pool thunk)
  (bt:with-lock-held ((h2-worker-pool-lock pool))
    (let ((cell (list thunk)))
      (if (null (h2-worker-pool-queue pool))
          (setf (h2-worker-pool-queue pool) cell
                (h2-worker-pool-queue-tail pool) cell)
          (progn
            (setf (cdr (h2-worker-pool-queue-tail pool)) cell
                  (h2-worker-pool-queue-tail pool) cell))))
    (bt:condition-notify (h2-worker-pool-cv pool))))

(defun stop-h2-worker-pool (pool)
  (when pool
    (bt:with-lock-held ((h2-worker-pool-lock pool))
      (setf (h2-worker-pool-stop-p pool) t))
    (dotimes (i (length (h2-worker-pool-workers pool)))
      (bt:condition-notify (h2-worker-pool-cv pool)))
    (dolist (w (h2-worker-pool-workers pool))
      (ignore-errors (bt:join-thread w)))))

(defstruct h2-conn
  (acceptor nil) (socket nil) (stream nil)
  (lock (bt:make-lock "h2-write"))
  (remote nil) (local nil) (decode-ctx (make-hpack-context))
  (encode-ctx (make-hpack-encoder))
  (send-cv (bt:make-condition-variable))
  (table (make-hash-table)) (last-id 0)
  (send-window +h2-default-window+)
  (send-max-frame +h2-default-max-frame+)
  (stream-init-window +h2-default-window+)
  (max-streams 100)
  (worker-pool nil))

(defun h2-preface-p (first-24-octets)
  (and (= (length first-24-octets) 24)
       (every #'= first-24-octets +client-preface+)))

(defun read-preface (stream)
  (let ((buf (make-array 24 :element-type '(unsigned-byte 8))))
    (read-sequence buf stream)
    buf))

(defun log-connection-error (acceptor context e)
  "Report a per-connection failure without being able to kill the image.

   HUNCHENTOOT:LOG-MESSAGE* reads HUNCHENTOOT:*ACCEPTOR*, which Hunchentoot
   binds only around request handling. A frame error happens on the connection
   thread before any request exists, so the variable is unbound there and the
   call signalled UNBOUND-VARIABLE *inside the handler* — in --disable-debugger
   mode that took the whole server down one second after the handshake, and the
   original error was never printed. Bind it, and keep a second net under it."
  (handler-case
      (if acceptor
          (let ((hunchentoot::*acceptor* acceptor))
            (hunchentoot:log-message* :warning "hunchen3: ~a" e))
          (format *error-output* "~&hunchen3: ~a: ~a~%" context e))
    (error (e2)
      (format *error-output* "~&hunchen3: ~a: ~a (logging it failed too: ~a)~%"
              context e e2)))
  (ignore-errors (finish-output *error-output*))
  nil)

(defmacro with-conn-lock ((conn) &body body)
  (let ((l (gensym "LOCK")) (c (gensym "CONN")))
    `(let* ((,c ,conn) (,l (h2-conn-lock ,c)))
       (bt:with-lock-held (,l) ,@body))))

(defun send-server-settings (conn)
  (with-conn-lock (conn)
    (write-frame (settings-frame nil) (h2-conn-stream conn))
    (finish-output (h2-conn-stream conn))))

(defun send-settings-ack (conn)
  (with-conn-lock (conn)
    (write-frame (settings-frame t) (h2-conn-stream conn))
    (finish-output (h2-conn-stream conn))))

(defun send-ping-ack (conn payload)
  (with-conn-lock (conn)
    (write-frame (ping-frame payload :ack-p t) (h2-conn-stream conn))
    (finish-output (h2-conn-stream conn))))

(defun send-goaway (conn code)
  (with-conn-lock (conn)
    (ignore-errors
     (write-frame (goaway-frame (h2-conn-last-id conn) code)
                  (h2-conn-stream conn)))))

(defun conn-error (conn code)
  "Connection error: GOAWAY, then unwind the frame loop."
  (send-goaway conn code)
  (throw 'h2-done nil))

(defun send-window-update (conn stream-id increment)
  (when (plusp increment)
    (when (and (plusp stream-id)
               (not (gethash stream-id (h2-conn-table conn))))
      ;; Stream already dispatched/closed: connection credit is
      ;; enough; a WINDOW_UPDATE for a dead stream is noise.
      (setf stream-id 0)
      (when (zerop increment) (return-from send-window-update nil)))
    (with-conn-lock (conn)
      (write-frame (make-frame :type +frame-window-update+ :flags 0
                               :stream-id stream-id
                               :payload (make-array 4 :element-type '(unsigned-byte 8)
                                                      :initial-contents
                                                      (list (ldb (byte 1 31) increment)
                                                            (ldb (byte 8 16) increment)
                                                            (ldb (byte 8 8) increment)
                                                            (ldb (byte 8 0) increment))))
                   (h2-conn-stream conn))
      (finish-output (h2-conn-stream conn)))))

(defun apply-peer-setting (conn id value &key (lenient nil))
  "Apply one peer SETTINGS value. LENIENT skips validation for the
   HTTP2-Settings header (the preface SETTINGS re-checks strictly)."
  (flet ((fail (code)
           (if lenient
               (return-from apply-peer-setting nil)
               (conn-error conn code))))
    (case id
      (1 ;; header-table-size: caps our encoder table
       (setf (hpack-encoder-max-size (h2-conn-encode-ctx conn))
             (min value 65536))
       (hpack-encoder-evict (h2-conn-encode-ctx conn)))
      (3 ;; max-concurrent-streams
       (setf (h2-conn-max-streams conn) value))
      (4 ;; initial-window-size
       (when (> value +h2-max-window+) (fail +h2-flow-control-error+))
       (let ((delta (- value (h2-conn-stream-init-window conn))))
         (setf (h2-conn-stream-init-window conn) value)
         (maphash (lambda (sid st)
                    (declare (ignore sid))
                    (let ((w (+ (h2-stream-state-send-window st) delta)))
                      (when (> w +h2-max-window+)
                        (fail +h2-flow-control-error+))
                      (setf (h2-stream-state-send-window st) w)))
                  (h2-conn-table conn))))
      (5 ;; max-frame-size
       (unless (<= 16384 value 16777215)
         (fail +h2-protocol-error+))
       (setf (h2-conn-send-max-frame conn) value))
      (otherwise nil)))
  (bt:condition-notify (h2-conn-send-cv conn)))

(defun apply-peer-settings (conn payload)
  (unless (zerop (mod (length payload) 6))
    (conn-error conn +h2-protocol-error+))
  (loop for i from 0 below (length payload) by 6 do
    (apply-peer-setting
     conn
     (+ (ash (aref payload i) 8) (aref payload (1+ i)))
     (+ (ash (aref payload (+ i 2)) 24)
        (ash (aref payload (+ i 3)) 16)
        (ash (aref payload (+ i 4)) 8)
        (aref payload (+ i 5))))))

(defun pseudo-split (headers)
  (loop for (name . value) in headers
        if (and (> (length name) 0) (char= (char name 0) #\:))
        collect (cons name value) into pseudo
        else collect (cons (intern (string-upcase name) :keyword) value)
        into regular
        finally (return (values pseudo regular))))

(defun send-rst-stream (conn stream-id code)
  (with-conn-lock (conn)
    (ignore-errors
     (write-frame (make-frame :type +frame-rst-stream+ :flags 0
                              :stream-id stream-id
                              :payload (make-array 4 :element-type '(unsigned-byte 8)
                                                     :initial-contents
                                                     (list 0 0 (ldb (byte 8 8) code)
                                                           (ldb (byte 8 0) code))))
                  (h2-conn-stream conn)))))

(defun report-stream-error (stream-id e)
  (ignore-errors
   (format *error-output* "hunchen3 stream ~a: ~a~%" stream-id e)
   (finish-output *error-output*)))

(defun spawn-stream-handler (conn stream-id thunk)
  (let ((pool (h2-conn-worker-pool conn))
        (task (lambda ()
                (handler-case (funcall thunk)
                  (error (e)
                    (report-stream-error stream-id e)
                    (send-rst-stream conn stream-id 8))))))
    (if pool
        (h2-worker-pool-push pool task)
        (bt:make-thread task :name (format nil "hunchen3/stream-~a" stream-id)))))

(defun write-headers-frames (conn stream-id block end-stream-p)
  "HEADERS + CONTINUATION* fragmenting at the peer max-frame-size."
  (with-conn-lock (conn)
    (let ((out (h2-conn-stream conn))
          (max (h2-conn-send-max-frame conn))
          (pos 0)
          (len (length block))
          (first t))
      (loop while (< pos len) do
        (let* ((n (min (- len pos) max))
               (last-p (= (+ pos n) len))
               (flags (logior (if last-p +flag-end-headers+ 0)
                              (if (and end-stream-p last-p)
                                  +flag-end-stream+ 0))))
          (write-frame (make-frame
                        :type (if first +frame-headers+ +frame-continuation+)
                        :flags flags :stream-id stream-id
                        :payload (subseq block pos (+ pos n)))
                       out)
          (setf pos (+ pos n) first nil)))
      (finish-output out))))

(defun write-data-frames (conn stream-id payload end-stream-p)
  "DATA fragmented at max-frame-size, gated on connection + stream
   flow-control windows; blocks on the connection condition variable
   until the peer opens the window (RFC 9113 §6.9)."
  (let ((out (h2-conn-stream conn))
        (pos 0)
        (len (length payload)))
    (loop while (< pos len) do
      (let (chunk)
        (with-conn-lock (conn)
          (loop while (or (zerop (h2-conn-send-window conn))
                          (let ((st (gethash stream-id
                                             (h2-conn-table conn))))
                            (and st (zerop (h2-stream-state-send-window
                                            st)))))
            do (bt:condition-wait (h2-conn-send-cv conn)
                                  (h2-conn-lock conn)))
          (let* ((st (gethash stream-id (h2-conn-table conn)))
                 (sw (if st (h2-stream-state-send-window st)
                          +h2-max-window+)))
            (setf chunk (min (- len pos) (h2-conn-send-window conn)
                              sw (h2-conn-send-max-frame conn)))
            (decf (h2-conn-send-window conn) chunk)
            (when st (decf (h2-stream-state-send-window st) chunk))))
        (let ((last-p (and end-stream-p (= (+ pos chunk) len))))
          ;; The write itself must hold the connection lock: HEADERS
          ;; writes do, and a frame is two WRITE-SEQUENCEs (header,
          ;; payload) — an unlocked DATA write from another stream
          ;; thread can interleave between them and corrupt the
          ;; frame stream for every stream on the connection.
          (with-conn-lock (conn)
            (write-frame (make-frame :type +frame-data+
                                     :flags (if last-p +flag-end-stream+ 0)
                                     :stream-id stream-id
                                     :payload (subseq payload pos
                                                       (+ pos chunk)))
                         out)
            (finish-output out))
          (incf pos chunk))))
    (when (and end-stream-p (zerop len))
      (with-conn-lock (conn)
        (write-frame (make-frame :type +frame-data+
                                 :flags +flag-end-stream+
                                 :stream-id stream-id
                                 :payload (make-array
                                           0
                                           :element-type
                                           '(unsigned-byte 8)))
                     out)
        (finish-output out)))))

(defun merge-split-cookies (regular)
  "Combine duplicate :COOKIE entries into one, preserving order.

   HTTP/2 and HTTP/3 may carry Cookie as multiple header fields (RFC 9113
   section 8.2.2); recipients MUST combine them with \"; \" into a single
   field. Hunchentoot's lookup keeps only the first entry, so without this
   the auth cookie (which Chrome sends last) is lost. Only :COOKIE gets
   this treatment: it is the only request header with this combining rule."
  (let ((values nil)
        (count 0))
    (dolist (pair regular)
      (when (eq (car pair) :cookie)
        (push (cdr pair) values)
        (incf count)))
    (if (<= count 1)
        regular
        (let ((combined (format nil "~{~a~^; ~}" (nreverse values)))
              (done nil)
              (out nil))
          (dolist (pair regular (nreverse out))
            (cond ((not (eq (car pair) :cookie))
                   (push pair out))
                  ((not done)
                   (setf done t)
                   (push (cons :cookie combined) out))))))))

(defun make-h1-request (acceptor socket remote local headers-in body)
  "Build the HTTP/1.1 request object Hunchentoot would have built.

   One place for this, because two callers need it: the capture path (H3, and
   H2 for anything that wants the whole reply) and the streaming path
   (H2-STREAM.LISP), which differ only in what the reply is written to."
  (multiple-value-bind (pseudo regular) (pseudo-split headers-in)
    (let ((method (cdr (assoc ":method" pseudo :test #'string=)))
          (path (cdr (assoc ":path" pseudo :test #'string=)))
          (authority (cdr (assoc ":authority" pseudo :test #'string=))))
      (hunchentoot::acceptor-make-request
       acceptor socket
       :headers-in (acons :host authority (merge-split-cookies regular))
       :content-stream (flexi-streams:make-in-memory-input-stream body)
       :method (intern method :keyword)
       :uri path
       :remote remote :local local
       :server-protocol :http/1.1))))

(defun capture-h1-response (acceptor socket remote local headers-in body)
  "Run one request through Hunchentoot's pipeline, capturing the raw
   HTTP/1.1 reply bytes. Used by the H3 response path and by H2 when a
   whole reply is wanted up front. UTF-8 because that is Hunchentoot's reply
   encoding: characters written to the stream encode as UTF-8, while octet
   writes (already-encoded bodies) pass through unchanged.

   HEADERS-IN is the raw H2/H3 header list (string names, pseudo-headers
   included) — MAKE-H1-REQUEST is the only place that splits it."
  (let* ((hunchentoot::*acceptor* acceptor)
         (request (make-h1-request acceptor socket remote local headers-in body))
         (capture (flexi-streams:make-in-memory-output-stream
                   :element-type '(unsigned-byte 8))))
    (let ((hunchentoot::*reply*
            (make-instance (hunchentoot:acceptor-reply-class acceptor)))
          (hunchentoot::*hunchentoot-stream*
            (flexi-streams:make-flexi-stream capture
                                             :external-format +utf8-external-format+)))
      (hunchentoot:process-request request))
    (flexi-streams:get-output-stream-sequence capture)))

(defun assemble-body (body-pieces body-len)
  (let ((body (make-array body-len :element-type '(unsigned-byte 8))))
    (loop for piece in (nreverse body-pieces)
          for off = 0 then (+ off (length piece)) do
            (replace body piece :start1 off))
    body))

(defun serve-headers-via-h1 (acceptor socket remote local headers body)
  "Dispatch decoded pseudo+regular HEADERS with BODY bytes through
   Hunchentoot's pipeline. Returns the raw HTTP/1.1 reply bytes.
   Shared by the H2 and H3 response paths."
  (capture-h1-response acceptor socket remote local headers body))

(defun dispatch-h2-stream (conn stream-id headers body-pieces body-len)
  "Serve one request. Streams the reply (H2-STREAM.LISP).

   The capture-and-reframe version this replaces could not serve a response
   without Content-Length (measured: 'HTTP/2 frame error: bad chunk header'),
   and held an SSE turn in memory until it ended. Both were the reason HTTP/2
   could not be enabled for the app."
  (dispatch-h2-stream-streaming conn stream-id headers body-pieces body-len))

(defun split-h1-response (bytes)
  (let ((sep (search #(13 10 13 10) bytes)))
    (unless sep (error 'frame-error :message "no header terminator"))
    (values (subseq bytes 0 sep) (subseq bytes (+ sep 4)))))

(defun parse-h1-head (head-bytes)
  "Split a response head into (status header-alist). Byte-level scan:
   no whole-head latin-1 decode, no CL-PPCRE split/scan per response
   (the regexes were recompiled on every call). One string alloc per
   name/value — those escape into the header alist."
  (declare (type (vector (unsigned-byte 8)) head-bytes)
           (optimize (speed 3) (safety 1)))
  (let ((end (length head-bytes)))
    (declare (type fixnum end))
    ;; Status: first SP, then exactly 3 ASCII digits (HTTP/x.y DDD).
    (let ((sp1 (position 32 head-bytes)))
      (unless (and sp1 (< (+ sp1 4) (1+ end))
                   (digit-byte-p (aref head-bytes (+ sp1 1)))
                   (digit-byte-p (aref head-bytes (+ sp1 2)))
                   (digit-byte-p (aref head-bytes (+ sp1 3))))
        (error 'frame-error :message "bad H1 status line"))
      (let ((status (make-string 3)))
        (loop for i of-type fixnum from 0 below 3 do
          (setf (char status i)
                (code-char (aref head-bytes (+ sp1 1 i)))))
        ;; Header lines: LF-separated, optional trailing CR, skipped
        ;; when empty or colon-less (same as the old split loop).
        (let ((pos (let ((lf (position 10 head-bytes))) (if lf (1+ lf) end)))
              (headers nil))
          (declare (type fixnum pos))
          (loop while (< pos end) do
            (let* ((eol (or (position 10 head-bytes :start pos) end))
                   (le (if (and (> eol pos)
                                (= (aref head-bytes (1- eol)) 13))
                           (1- eol) eol)))
              (declare (type fixnum eol le))
              (unless (= pos le)
                (let ((colon (position 58 head-bytes :start pos :end le)))
                  (when colon
                    (push (cons (head-field-name head-bytes pos colon)
                                (head-field-value head-bytes (1+ colon) le))
                          headers))))
              (setf pos (1+ eol))))
          (values status (nreverse headers)))))))

(declaim (inline digit-byte-p))
(defun digit-byte-p (b)
  (declare (type (unsigned-byte 8) b)
           (optimize (speed 3) (safety 1)))
  (and (>= b 48) (<= b 57)))

(defun head-field-name (bytes s e)
  "BYTES[S,E) trimmed of SP/TAB, lowercased: one allocation."
  (declare (type (vector (unsigned-byte 8)) bytes)
           (type fixnum s e)
           (optimize (speed 3) (safety 1)))
  (loop while (and (< s e) (let ((b (aref bytes s)))
                             (or (= b 32) (= b 9))))
        do (incf s))
  (loop while (and (< s e) (let ((b (aref bytes (1- e))))
                             (or (= b 32) (= b 9))))
        do (decf e))
  (let ((str (make-string (- e s))))
    (loop for i of-type fixnum from s below e
          for j of-type fixnum from 0 do
            (setf (char str j)
                  (char-downcase (code-char (aref bytes i)))))
    str))

(defun head-field-value (bytes s e)
  "BYTES[S,E) trimmed of SP/TAB: one allocation."
  (declare (type (vector (unsigned-byte 8)) bytes)
           (type fixnum s e)
           (optimize (speed 3) (safety 1)))
  (loop while (and (< s e) (let ((b (aref bytes s)))
                             (or (= b 32) (= b 9))))
        do (incf s))
  (loop while (and (< s e) (let ((b (aref bytes (1- e))))
                             (or (= b 32) (= b 9))))
        do (decf e))
  (let ((str (make-string (- e s))))
    (loop for i of-type fixnum from s below e
          for j of-type fixnum from 0 do
            (setf (char str j) (code-char (aref bytes i))))
    str))

(declaim (ftype (function ((vector (unsigned-byte 8)) fixnum)
                       (values fixnum fixnum))
               dechunk-line-value))

(defun dechunk-line-value (bytes pos)
  "Hex chunk size at BYTES[POS,EOL): byte arithmetic, no SUBSEQ +
   decode + PARSE-INTEGER. Stops at ';' (extensions) like the old
   :junk-allowed parse; empty size signals instead of returning NIL."
  (declare (type (vector (unsigned-byte 8)) bytes)
           (type fixnum pos)
           (optimize (speed 3) (safety 1)))
  (let ((end (position 10 bytes :start pos)))
    (unless end (error 'frame-error :message "bad chunk header"))
    (let ((n 0) (digits 0))
      (declare (type fixnum n digits end))
      (loop for i of-type fixnum from pos below end do
        (let ((b (aref bytes i)))
          (cond ((or (= b 59) (= b 32) (= b 9) (= b 13)) (return))
                ((and (>= b 48) (<= b 57))
                 (setf n (+ (* n 16) (- b 48)))
                 (incf digits))
                ((and (>= b 97) (<= b 102))
                 (setf n (+ (* n 16) (+ 10 (- b 97))))
                 (incf digits))
                ((and (>= b 65) (<= b 70))
                 (setf n (+ (* n 16) (+ 10 (- b 65))))
                 (incf digits))
                (t (error 'frame-error :message "bad chunk header")))))
      (when (zerop digits)
        (error 'frame-error :message "bad chunk header"))
      (values n (1+ end)))))

(defun dechunk (bytes)
  "Bulk REPLACE with doubling capacity (was: per-byte push loop)."
  (declare (type (vector (unsigned-byte 8)) bytes)
           (optimize (speed 3) (safety 1)))
  (let ((out (make-ub8 256))
        (pos 0)
        (total (length bytes)))
    (declare (type fixnum pos total))
    (loop (multiple-value-bind (size next) (dechunk-line-value bytes pos)
            (declare (type fixnum size next))
            (setf pos next)
            (when (zerop size) (return))
            (when (> (+ pos size) total)
              (error 'frame-error :message "truncated chunk data"))
            (ub8-ensure out size)
            ;; REPLACE validates against the fill pointer: expose the
            ;; whole dimension for the copy (see UB8-APPEND).
            (let ((fp (fill-pointer out)))
              (setf (fill-pointer out) (array-dimension out 0))
              (replace out bytes :start1 fp :end1 (+ fp size)
                                   :start2 pos :end2 (+ pos size))
              (setf (fill-pointer out) (+ fp size)))
            (setf pos (+ pos size 2))))
    out))

(defun reframe-h1-as-h2 (conn stream-id raw-response)
  (multiple-value-bind (head body) (split-h1-response raw-response)
    (multiple-value-bind (status h1-hdrs) (parse-h1-head head)
      (let ((payload (if (assoc "transfer-encoding" h1-hdrs :test #'string=)
                         (dechunk body) body))
            (filtered (loop for (n . v) in h1-hdrs
                            unless (member n '("transfer-encoding" "connection"
                                               "keep-alive" "upgrade")
                                           :test #'string=)
                            collect (cons n v))))
        (let ((block (with-conn-lock (conn)
                       (hpack-encode-block (h2-conn-encode-ctx conn)
                                           (cons (cons ":status" status)
                                                 filtered))))
              (empty (zerop (length payload))))
          (write-headers-frames conn stream-id block empty)
          (unless empty
            (write-data-frames conn stream-id payload t)))))))

(defstruct h2-stream-state
  (id 0) (block (make-array 0 :element-type '(unsigned-byte 8)
                              :adjustable t :fill-pointer 0))
  (body-pieces nil) (body-len 0) (headers nil) (pending-end nil)
  (send-window +h2-default-window+))

(defun note-stream-frame (conn frame)
  (setf (h2-conn-last-id conn) (max (h2-conn-last-id conn)
                                    (frame-stream-id frame)))
  (let ((table (h2-conn-table conn))
        (st (gethash (frame-stream-id frame) (h2-conn-table conn))))
    (unless st
      (when (>= (hash-table-count table) (max 1 (h2-conn-max-streams conn)))
        (send-rst-stream conn (frame-stream-id frame) +h2-refused-stream+)
        (return-from note-stream-frame nil))
      (setf st (make-h2-stream-state :id (frame-stream-id frame)
                                     :send-window
                                     (h2-conn-stream-init-window conn))
            (gethash (frame-stream-id frame) table) st))
    st))

(defun headers-block-fragment (frame)
  "The header block fragment of a HEADERS/PUSH_PROMISE payload.

   Two optional sections sit in front of the block and in front of the body, and
   both are framing, not content (RFC 9113 §6.2):
     PADDED (0x8)   — one octet of pad length, then padding at the END
     PRIORITY (0x20) — five octets: exclusive bit + stream dependency + weight
   Chrome sets PRIORITY on its request HEADERS. Feeding those five octets into
   HPACK made the decoder read 0x80 0x00 0x00 0x00 0xFF as 'indexed field 0'
   and the whole connection died with 'The value -62 is not of type
   UNSIGNED-BYTE' — the measured reason no browser could use HTTP/2 here, while
   curl (which sends no PRIORITY) always worked."
  (header-or-data-payload frame t))

(defun data-block-fragment (frame)
  "The body octets of a DATA payload, with PADDED framing removed."
  (header-or-data-payload frame nil))

(defun header-or-data-payload (frame headers-p)
  "Shared PADDED/PRIORITY stripping. HEADERS-P also allows the PRIORITY field."
  (let* ((payload (frame-payload frame))
         (flags (frame-flags frame))
         (len (length payload))
         (start 0)
         (end len))
    (declare (type fixnum start end len))
    (when (logbitp 3 flags)                      ; +flag-padded+
      (when (plusp end)
        (let ((pad (aref payload 0)))
          (incf start)
          (decf end pad))))
    (when (and headers-p (logbitp 5 flags))      ; +flag-priority+
      (incf start 5))
    (when (> start end) (setf start end))
    (when (< start 0) (setf start 0))
    (if (and (zerop start) (= end len))
        payload
        (subseq payload start end))))

(defun append-block (st bytes)
  (declare (optimize (speed 3) (safety 1)))
  (let ((block (h2-stream-state-block st)))
    (ub8-append block bytes)))

(defun finish-headers (conn st end-stream-p)
  ;; Freeze the accumulated block to a simple vector first: the
  ;; reassembly buffer is adjustable, but the whole decode chain
  ;; below requires ub8-vector (simple). Passing the adjustable
  ;; buffer straight through both costs hairy aref dispatch per
  ;; byte and hard-errors in huffman-decode on Huffman-coded
  ;; strings. One copy-out per header block fixes both.
  (let ((headers (hpack-decode-block (h2-conn-decode-ctx conn)
                                     (ub8-finish (h2-stream-state-block st)))))
    (setf (h2-stream-state-headers st) headers)
    (if end-stream-p
        (let ((id (h2-stream-state-id st))
              (pieces (h2-stream-state-body-pieces st))
              (len (h2-stream-state-body-len st)))
          (remhash id (h2-conn-table conn))
          (spawn-stream-handler conn id
            (lambda () (dispatch-h2-stream conn id headers pieces len))))
        (setf (fill-pointer (h2-stream-state-block st)) 0))))

(defun on-window-update (conn frame)
  (let ((payload (frame-payload frame)))
    (unless (= (length payload) 4)
      (conn-error conn +h2-protocol-error+))
    (let ((incr (+ (ash (ldb (byte 7 0) (aref payload 0)) 24)
                   (ash (aref payload 1) 16)
                   (ash (aref payload 2) 8)
                   (aref payload 3))))
      (when (zerop incr)
        (conn-error conn +h2-flow-control-error+))
      ;; Overflow check runs outside the lock: CONN-ERROR takes the
      ;; lock via SEND-GOAWAY, and our locks are not recursive.
      (let ((overflow-p nil))
        (with-conn-lock (conn)
          (if (zerop (frame-stream-id frame))
              (let ((w (+ (h2-conn-send-window conn) incr)))
                (if (> w +h2-max-window+)
                    (setf overflow-p t)
                    (setf (h2-conn-send-window conn) w)))
              (let ((st (gethash (frame-stream-id frame)
                                 (h2-conn-table conn))))
                (when st
                  (let ((w (+ (h2-stream-state-send-window st) incr)))
                    (if (> w +h2-max-window+)
                        (setf overflow-p t)
                        (setf (h2-stream-state-send-window st) w)))))))
        (when overflow-p
          (conn-error conn +h2-flow-control-error+)))
      (bt:condition-notify (h2-conn-send-cv conn)))))

(defun on-frame (conn frame)
  (case (frame-type frame)
    (#.+frame-settings+
     (unless (logbitp 0 (frame-flags frame))
       (apply-peer-settings conn (frame-payload frame))
       (send-settings-ack conn)))
    (#.+frame-ping+
     (unless (logbitp 0 (frame-flags frame))
       (send-ping-ack conn (frame-payload frame))))
    (#.+frame-window-update+ (on-window-update conn frame))
    (#.+frame-headers+
     (let ((st (note-stream-frame conn frame)))
       (when st
         (append-block st (headers-block-fragment frame))
         (when (logbitp 0 (frame-flags frame))
           (setf (h2-stream-state-pending-end st) t))
         (when (logbitp 2 (frame-flags frame))
           (finish-headers conn st (h2-stream-state-pending-end st))))))
    (#.+frame-continuation+
     (let ((st (gethash (frame-stream-id frame) (h2-conn-table conn))))
       (when st
         (append-block st (frame-payload frame))
         (when (logbitp 2 (frame-flags frame))
           (finish-headers conn st (h2-stream-state-pending-end st))))))
    (#.+frame-data+
     (let ((st (gethash (frame-stream-id frame) (h2-conn-table conn))))
       (when st
         ;; PADDED applies to DATA too: the pad length octet and the trailing
         ;; padding are framing, not body.
         (let* ((body (data-block-fragment frame))
                (len (length body)))
           (push body (h2-stream-state-body-pieces st))
           (incf (h2-stream-state-body-len st) len)
           ;; Optimistic credit: we buffer everything, so grant it back. The pad
           ;; octets still consumed flow-control credit, so they are credited
           ;; back as well (they are counted by the sender).
           (let ((wire-len (length (frame-payload frame))))
             (send-window-update conn 0 wire-len)
             (send-window-update conn (frame-stream-id frame) wire-len))
           (when (logbitp 0 (frame-flags frame))
             (let ((headers (h2-stream-state-headers st))
                   (pieces (h2-stream-state-body-pieces st))
                   (blen (h2-stream-state-body-len st))
                   (id (frame-stream-id frame)))
               (remhash id (h2-conn-table conn))
               (spawn-stream-handler conn id
                 (lambda ()
                   (dispatch-h2-stream conn id headers pieces blen)))))))))
    (#.+frame-rst-stream+
     (remhash (frame-stream-id frame) (h2-conn-table conn)))
    (#.+frame-goaway+ (throw 'h2-done nil))
    (otherwise nil)))

(defun run-h2-frames (conn)
  "SETTINGS-first frame loop with receive frame-size enforcement."
  (catch 'h2-done
    (let ((first (read-frame (h2-conn-stream conn))))
      (unless first
        (throw 'h2-done nil))
      (unless (= (frame-type first) +frame-settings+)
        (send-goaway conn 1)
        (throw 'h2-done nil))
      (apply-peer-settings conn (frame-payload first)))
    (send-server-settings conn)
    (send-settings-ack conn)
    (loop (let ((f (read-frame (h2-conn-stream conn))))
            (unless f
              (throw 'h2-done nil))
            (when (> (length (frame-payload f)) +h2-default-max-frame+)
              (conn-error conn +h2-frame-size-error+))
            (on-frame conn f))))
  (send-goaway conn 0))

(defun serve-h2-prior (acceptor socket raw-stream remote local)
  "Prior-knowledge H2: preface already verified by the caller."
  (let ((pool (ignore-errors (slot-value acceptor 'h2-pool))))
    (let ((conn (make-h2-conn :acceptor acceptor :socket socket
                              :stream raw-stream
                              :remote remote :local local
                              :max-streams (h2-max-streams acceptor)
                              :worker-pool pool)))
      (run-h2-frames conn))))

(defun serve-h2-connection (acceptor socket raw-stream remote local)
  (unless (h2-preface-p (read-preface raw-stream))
    (error 'frame-error :message "bad client connection preface"))
  (serve-h2-prior acceptor socket raw-stream remote local))
