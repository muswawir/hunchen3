;;; h2c-upgrade.lisp — single-port HTTP/1.1 + h2c (RFC 9113 §3.2).
;;; One port serves three things: plain HTTP/1.1, prior-knowledge H2
;;; (magic preface), and the h2c Upgrade handshake. The first 3 bytes
;;; decide: "PRI" -> H2 prior knowledge; anything else -> HTTP/1.1
;;; head parsing. Upgrade requests (Upgrade: h2c + HTTP2-Settings)
;;; get a 101 and become H2 stream 1; everything else is served by a
;;; faithful mirror of Hunchentoot's connection loop, so keep-alive,
;;; chunking and dispatch behave exactly like stock Hunchentoot.
(in-package #:hunchen3)

;;; ---- base64url (RFC 4648 §5, no padding) for HTTP2-Settings ----

(defparameter +base64url-alphabet+
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

(defun base64url-value (char)
  (or (position char +base64url-alphabet+)
      (error 'frame-error :message "bad base64url character")))

(defparameter +base64url-decode-table+
  (let ((table (make-array 128 :element-type '(signed-byte 8)
                              :initial-element -1)))
    (loop for ch across +base64url-alphabet+
          for i from 0 do
            (setf (aref table (char-code ch)) i))
    table)
  "Char-code -> 6-bit value, -1 for invalid. Replaces a POSITION scan
   (O(64) generic) per input character.")

(defun base64url-decode (string)
  "Decode unpadded base64url to an octet vector. Tolerates a trailing
   = pad. Signals FRAME-ERROR on bad characters or nonzero pad bits.
   Pre-sized output, table lookup: no REMOVE copy, no cons list."
  (declare (type string string)
           (optimize (speed 3) (safety 1)))
  (let* ((len (length string))
         ;; Trailing = pads contribute no bits.
         (eff-len (loop for e of-type fixnum from len downto 0
                        while (and (plusp e) (eql (char string (1- e)) #\=))
                        finally (return e)))
         (out (make-array (floor (* eff-len 6) 8)
                          :element-type '(unsigned-byte 8)))
         (acc 0) (nbits 0) (pos 0))
    (declare (type fixnum eff-len acc nbits pos))
    (loop for i of-type fixnum from 0 below eff-len do
      (let* ((code (char-code (char string i)))
             (val (if (< code 128)
                      (aref +base64url-decode-table+ code)
                      -1)))
        (declare (type fixnum code) (type (signed-byte 8) val))
        (when (minusp val)
          (error 'frame-error :message "bad base64url character"))
        (setf acc (logior (ash acc 6) val))
        (incf nbits 6)
        (when (>= nbits 8)
          (decf nbits 8)
          (setf (aref out pos) (ldb (byte 8 nbits) acc))
          (incf pos)
          (setf acc (ldb (byte nbits 0) acc)))))
    (unless (zerop acc)
      (error 'frame-error :message "nonzero base64url pad bits"))
    out))

;;; ---- SETTINGS payload (id/value pairs, RFC 9113 §6.5) ----

(defun parse-settings-payload (octets)
  (unless (zerop (mod (length octets) 6))
    (error 'frame-error :message "bad settings length"))
  (loop for i from 0 below (length octets) by 6
        collect (cons (+ (ash (aref octets i) 8) (aref octets (1+ i)))
                      (+ (ash (aref octets (+ i 2)) 24)
                         (ash (aref octets (+ i 3)) 16)
                         (ash (aref octets (+ i 4)) 8)
                         (aref octets (+ i 5))))))

;;; ---- replay stream: buffered prefix, then the live socket stream ----

(defclass replay-stream (trivial-gray-streams:fundamental-binary-input-stream
                         trivial-gray-streams:fundamental-binary-output-stream)
  ((buffer :initarg :buffer :reader replay-buffer)
   (pos :initform 0 :accessor replay-pos)
   (inner :initarg :inner :reader replay-inner)))

(defmethod cl:stream-element-type ((s replay-stream))
  '(unsigned-byte 8))

(defun replay-exhausted-p (s)
  (>= (replay-pos s) (length (replay-buffer s))))

(defmethod trivial-gray-streams:stream-read-byte ((s replay-stream))
  (if (replay-exhausted-p s)
      (read-byte (replay-inner s))
      (prog1 (aref (replay-buffer s) (replay-pos s))
        (incf (replay-pos s)))))

(defmethod trivial-gray-streams:stream-listen ((s replay-stream))
  (or (not (replay-exhausted-p s))
      (listen (replay-inner s))))

(defmethod sb-gray:stream-read-sequence
    ((s replay-stream) seq &optional (start 0) end)
  (let ((end (or end (length seq)))
        (buf (replay-buffer s)))
    (loop for i from start below end do
      (if (replay-exhausted-p s)
          (return (progn
                    (read-sequence seq (replay-inner s) :start i :end end)
                    end))
          (setf (aref seq i)
                (prog1 (aref buf (replay-pos s))
                  (incf (replay-pos s))))))
    end))

(defmethod trivial-gray-streams:stream-write-byte ((s replay-stream) byte)
  (write-byte byte (replay-inner s)))

(defmethod sb-gray:stream-write-sequence ((s replay-stream) seq &optional (start 0) end)
  (write-sequence seq (replay-inner s) :start start :end end))

(defmethod trivial-gray-streams:stream-finish-output ((s replay-stream))
  (finish-output (replay-inner s)))

(defmethod trivial-gray-streams:stream-force-output ((s replay-stream))
  (force-output (replay-inner s)))

(defmethod trivial-gray-streams:stream-clear-output ((s replay-stream))
  (clear-output (replay-inner s)))

(defmethod cl:close ((s replay-stream) &key abort)
  (declare (ignore abort))
  (close (replay-inner s)))

;;; ---- the acceptor ----

(defclass h2c-upgrade-acceptor (h2-acceptor-mixin chunked-normalizing-mixin
                                    hunchentoot:acceptor)
  ()
  (:documentation "Single-port HTTP/1.1 + h2c (RFC 9113 §3.2). Sniffs
the first bytes: PRI -> prior-knowledge H2; an Upgrade: h2c request
-> 101 + H2 stream 1; anything else -> plain H1 on the same port."))

(defun header-token-present-p (headers name token)
  "True when header NAME's comma-separated value contains TOKEN
   (case-insensitive), ignoring optional whitespace. Scanned inline:
   the old CL-PPCRE split consed a token list per request."
  (declare (type string token)
           (optimize (speed 3) (safety 1)))
  (let ((v (cdr (assoc name headers :test #'eq))))
    (and v (token-in-list-p v token))))

(defun token-in-list-p (value token)
  "True when comma-separated VALUE contains TOKEN (case-insensitive),
   ignoring optional whitespace. Zero garbage."
  (declare (type string value token)
           (optimize (speed 3) (safety 1)))
  (let ((len (length value))
        (tlen (length token))
        (i 0))
    (declare (type fixnum len tlen i))
    (when (zerop tlen) (return-from token-in-list-p nil))
    (loop
      ;; Skip separators and OWS.
      (loop while (and (< i len)
                       (let ((c (char value i)))
                         (or (eql c #\Space) (eql c #\Tab) (eql c #\,))))
            do (incf i))
      (when (>= i len) (return-from token-in-list-p nil))
      (let ((s i))
        ;; Token runs to the next comma or the end.
        (loop while (and (< i len) (not (eql (char value i) #\,)))
              do (incf i))
        (let ((e i))
          ;; Trim trailing OWS.
          (loop while (and (> e s)
                           (let ((c (char value (1- e))))
                             (or (eql c #\Space) (eql c #\Tab))))
                do (decf e))
          (when (and (= (- e s) tlen)
                     (string-equal value token :start1 s :end1 e))
            (return-from token-in-list-p t)))))))

(defun h2c-upgrade-requested-p (headers protocol)
  ;; RFC 9113 §3.2 upgrade is for requests without content: a pipelined
  ;; H1 body would be indistinguishable from the post-101 H2 bytes, so
  ;; bodies stay on plain HTTP/1.1 instead of upgrading.
  (and (eq protocol :http/1.1)
       (header-token-present-p headers :upgrade "h2c")
       (header-token-present-p headers :connection "upgrade")
       (header-token-present-p headers :connection "http2-settings")
       (assoc :http2-settings headers :test #'eq)
       (not (assoc :content-length headers :test #'eq))
       (not (assoc :transfer-encoding headers :test #'eq))))

(defun read-sniff-bytes (stream n)
  (let ((buf (make-array n :element-type '(unsigned-byte 8))))
    (read-sequence buf stream)
    buf))

(defun send-101-switching (stream)
  (let ((msg (flexi-streams:string-to-octets
              "HTTP/1.1 101 Switching Protocols connection: Upgrade upgrade: h2c "
              :external-format :latin-1)))
    ;; Build the exact head without relying on string case subtleties.
    (declare (ignore msg))
    (write-sequence
     (flexi-streams:string-to-octets
      (format nil "HTTP/1.1 101 Switching Protocols~C~CConnection: Upgrade~C~CUpgrade: h2c~C~C~C~C"
              #\Return #\Linefeed #\Return #\Linefeed
              #\Return #\Linefeed #\Return #\Linefeed)
      :external-format :latin-1)
     stream)
    (finish-output stream)))

(defun h1-headers-to-h2 (method uri headers)
  "Convert an H1 upgrade request head to H2 pseudo+regular headers.
   Drops connection-specific fields (RFC 9113 §3.2); keeps the rest,
   including content-length when present."
  (let ((authority (or (cdr (assoc :host headers :test #'eq)) ""))
        (regular nil))
    (dolist (h headers)
      (destructuring-bind (name . value) h
        (unless (member name '(:connection :upgrade :http2-settings
                               :keep-alive :proxy-connection
                               :transfer-encoding)
                        :test #'eq)
          (push (cons (string-downcase (symbol-name name)) value)
                regular))))
    (append (list (cons ":method" method)
                  (cons ":path" uri)
                  (cons ":scheme" "http")
                  (cons ":authority" authority))
            (nreverse regular))))

(defun serve-h2-upgraded (acceptor socket stream remote local
                          h1-method h1-uri h1-headers settings-pairs)
  "101 already sent. Pre-dispatch the upgraded request as stream 1,
   then run the normal H2 loop (client preface follows the 101)."
  (let* ((pool (ignore-errors (slot-value acceptor 'h2-pool)))
         (conn (make-h2-conn :acceptor acceptor :socket socket
                             :stream stream :lock (bt:make-lock "h2-write")
                             :remote remote :local local
                             :max-streams (h2-max-streams acceptor)
                             :worker-pool pool)))
    ;; Client-declared settings ride in HTTP2-Settings; the preface
    ;; SETTINGS frame (applied again by the loop) wins on conflict.
    (ignore-errors
     (dolist (kv settings-pairs)
       (apply-peer-setting conn (car kv) (cdr kv) :lenient t)))
    (let ((headers (h1-headers-to-h2 h1-method h1-uri h1-headers))
          (has-body (or (assoc :content-length h1-headers :test #'eq)
                        (assoc :transfer-encoding h1-headers :test #'eq))))
      (unless (h2-preface-p (read-preface stream))
        (error 'frame-error :message "bad client connection preface"))
      (let ((st (note-stream-frame conn
                                   (make-frame :type +frame-headers+
                                               :flags 0 :stream-id 1
                                               :payload (make-array 0 :element-type '(unsigned-byte 8))))))
        (when st
          (setf (h2-stream-state-headers st) headers)
          (if has-body
              (setf (fill-pointer (h2-stream-state-block st)) 0)
              (progn
                (remhash 1 (h2-conn-table conn))
                (spawn-stream-handler conn 1
                  (lambda () (dispatch-h2-stream conn 1 headers nil 0))))))))
    (run-h2-frames conn)))

(defmethod hunchentoot:process-connection
    ((acceptor h2c-upgrade-acceptor) socket)
  (unless (hunchentoot::acceptor-shutdown-p acceptor)
    (if (not (h2-enabled-p acceptor))
        (call-next-method)
        (let* ((raw (hunchentoot::make-socket-stream socket acceptor))
               (remote (multiple-value-list
                        (hunchentoot::get-peer-address-and-port socket)))
               (local (multiple-value-list
                       (hunchentoot::get-local-address-and-port socket))))
          (handler-case
              (let ((sniff (read-sniff-bytes raw 3)))
                (cond
                  ;; Prior-knowledge H2 (RFC 9113 §3.4): PRI * HTTP/2.0
                  ((and (= (aref sniff 0) (char-code #\P))
                        (= (aref sniff 1) (char-code #\R))
                        (= (aref sniff 2) (char-code #\I)))
                   (let ((rest12 (read-sniff-bytes raw 21)))
                     (unless (h2-preface-p (concatenate
                                            '(simple-array (unsigned-byte 8) (*))
                                            sniff rest12))
                       (error 'frame-error :message "bad client connection preface"))
                     (serve-h2-prior acceptor socket raw remote local)))
                  ;; HTTP/1.1: replay the 3 bytes, read the head, decide.
                  (t
                   (let ((stream (make-instance 'replay-stream
                                                :buffer sniff :inner raw)))
                     (multiple-value-bind (headers method uri protocol)
                         (hunchentoot::get-request-data stream)
                       (unless method
                         (error 'frame-error :message "empty H1 request"))
                       (if (h2c-upgrade-requested-p headers protocol)
                           (let* ((b64 (cdr (assoc :http2-settings headers
                                                  :test #'eq)))
                                  (pairs (parse-settings-payload
                                          (base64url-decode b64))))
                             (send-101-switching stream)
                             (serve-h2-upgraded
                              acceptor socket stream remote local
                              (symbol-name method) uri headers pairs))
                           (serve-h1-with-head acceptor socket stream
                                               remote local
                                               headers method uri protocol)))))))
            (frame-error (e)
              (log-connection-error acceptor "h2c upgrade" e)))))))

(defun serve-h1-with-head (acceptor socket stream remote local
                           first-headers first-method first-uri first-protocol)
  "Hunchentoot's connection loop, starting from an already-read head.
   The replay stream is positioned exactly where Hunchentoot would be
   after get-request-data, so keep-alive/chunking behave identically."
  (let ((hunchentoot::*acceptor* acceptor)
        (hunchentoot::*hunchentoot-stream* nil)
        (hunchentoot::*close-hunchentoot-stream* t)
        (pending (list first-headers first-method first-uri first-protocol)))
    (unwind-protect
         (progn
           (setf hunchentoot::*hunchentoot-stream*
                 (hunchentoot:initialize-connection-stream acceptor stream))
           (loop
             (let ((hunchentoot::*finish-processing-socket* t))
               (when (hunchentoot::acceptor-shutdown-p acceptor)
                 (return))
               (multiple-value-bind (headers-in method url-string protocol)
                   (if pending
                       (let ((already pending))
                         ;; NB: not PROG1 -- VALUES-LIST yields 4 values
                         ;; and PROG1 would keep only the first.
                         (setf pending nil)
                         (values-list already))
                       (hunchentoot::get-request-data
                        hunchentoot::*hunchentoot-stream*))
                 (unless method (return))
                 (multiple-value-bind (eff-headers body-stream)
                     (handler-case
                         (maybe-normalize-chunked-body
                          acceptor headers-in
                          hunchentoot::*hunchentoot-stream*)
                       (body-too-large ()
                         (respond-body-error stream 413 "Request Entity Too Large")
                         (return))
                       (chunk-error ()
                         (respond-body-error stream 400 "Bad Request")
                         (return)))
                   (let ((hunchentoot::*reply*
                           (make-instance
                            (hunchentoot:acceptor-reply-class acceptor)))
                         (hunchentoot::*session* nil)
                         (transfer-encodings
                           (cdr (hunchentoot::assoc* :transfer-encoding
                                                    eff-headers))))
                     (when transfer-encodings
                       (setf transfer-encodings
                             (cl-ppcre:split "\\s*,\\s*" transfer-encodings))
                       (when (member "chunked" transfer-encodings
                                     :test #'equalp)
                         (cond ((hunchentoot:acceptor-input-chunking-p acceptor)
                                (setf hunchentoot::*hunchentoot-stream*
                                      (hunchentoot::make-chunked-stream
                                       hunchentoot::*hunchentoot-stream*)
                                      (hunchentoot::chunked-stream-input-chunking-p
                                       hunchentoot::*hunchentoot-stream*) t))
                               (t (hunchentoot:hunchentoot-error
                                   "Client tried to use chunked encoding, but acceptor is configured to not use it.")))))
                     (hunchentoot::with-acceptor-request-count-incremented
                         (acceptor)
                       (hunchentoot:process-request
                        (hunchentoot::acceptor-make-request
                         acceptor socket
                         :headers-in eff-headers
                         :content-stream body-stream
                         :method method :uri url-string
                         :remote remote :local local
                         :server-protocol protocol)))))
                 (finish-output hunchentoot::*hunchentoot-stream*)
                 (setf hunchentoot::*hunchentoot-stream*
                       (hunchentoot:reset-connection-stream
                        acceptor hunchentoot::*hunchentoot-stream*))
                 (when hunchentoot::*finish-processing-socket*
                   (return))))))
      (when hunchentoot::*close-hunchentoot-stream*
        (ignore-errors (finish-output stream))
        (ignore-errors (close stream :abort t))))))
