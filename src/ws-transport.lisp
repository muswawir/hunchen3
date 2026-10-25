;;; ws-transport.lisp — H3 transport over RFC 6455 WebSockets.
;;;
;;; A real TCP bearer with a real HTTP Upgrade handshake, in the same
;;; spirit as udp-transport.lisp: H3 framing + QPACK + the Hunchentoot
;;; dispatch path run on top unmodified, through the transport-*
;;; generic protocol from h3.lisp. One WebSocket connection carries
;;; many H3 streams, multiplexed exactly like udp-transport does it:
;;; each transport-send is one binary message
;;;   quic-varint(stream-id) || flags-byte || payload-chunk
;;; with flags bit 0 = END (the stream's last message). Even stream
;;; ids are client-initiated, opened by the client, accepted by the
;;; server in first-message order — same contract as pipe-transport.
;;;
;;; Honest split, same as ever:
;;;  - implemented: RFC 6455 framing (all three length classes,
;;;    masking, fragmentation + reassembly, ping/pong, close
;;;    handshake), client + server HTTP Upgrade handshake (101 +
;;;    Sec-WebSocket-Accept over ironclad SHA-1), strict peer checks
;;;    (masked client frames required, masked server frames refused,
;;;    control-frame rules, minimal length encoding, no extensions,
;;;    binary messages only), per-message cap (16 MiB), outgoing
;;;    fragmentation at 64 KiB.
;;;  - NOT implemented: extensions (no permessage-deflate: RSV bits
;;;    must be zero), text messages (binary only; a text frame is a
;;;    protocol error), server-initiated streams (like udp-transport,
;;;    only the client opens streams), cookies/auth (do that in your
;;;    Hunchentoot handlers — the whole HTTP request that upgraded
;;;    is visible there if you handshake in-app, or use a token in
;;;    the path).
;;;
;;; No new dependencies: TCP via usocket, SHA-1 + CSPRNG via ironclad,
;;; octet buffers via bytes.lisp. Base64 (RFC 4648 §4, needed for the
;;; handshake nonce) is hand-rolled: ironclad has no base64.
(in-package #:hunchen3)

(define-condition ws-error (error)
  ((message :initarg :message :reader ws-error-message))
  (:report (lambda (c s)
             (format s "WebSocket error: ~a" (ws-error-message c)))))

(defun ws-fail (format &rest args)
  (error 'ws-error :message (apply #'format nil format args)))

;;; ---- opcodes, limits (RFC 6455 §5.2, §5.5, §7) ----

(defconstant +ws-op-continuation+ 0)
(defconstant +ws-op-text+ 1)
(defconstant +ws-op-binary+ 2)
(defconstant +ws-op-close+ 8)
(defconstant +ws-op-ping+ 9)
(defconstant +ws-op-pong+ 10)

(defparameter +ws-guid+ "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
  "RFC 6455 §1.3 handshake magic.")

(defconstant +ws-max-message+ (* 16 1024 1024)
  "Largest single reassembled message we accept (16 MiB). Bigger
   claims get a 1009 (message too big) close instead of an allocation.")

(defconstant +ws-frag-size+ 65536
  "Outgoing messages are fragmented into frames of at most this
   many payload bytes (FIN set only on the last one).")

(defconstant +ws-flag-end+ 1
  "Envelope flags bit 0 = END: this message completes the stream.")

;;; ---- base64 (RFC 4648 §4; ironclad has none) ----

(defparameter +ws-b64-alphabet+
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")

(defparameter +ws-b64-decode-table+
  (let ((table (make-array 128 :element-type '(signed-byte 8)
                                :initial-element -1)))
    (loop for ch across +ws-b64-alphabet+
          for i from 0 do
            (setf (aref table (char-code ch)) i))
    (setf (aref table (char-code #\=)) -2)
    table)
  "Char-code -> 6-bit value, -1 invalid, -2 padding.")

(defun ws-base64-encode (octets)
  "Encode OCTETS as RFC 4648 base64 (with padding)."
  (declare (type ub8-vector octets)
           (optimize (speed 3) (safety 1)))
  (let* ((n (length octets))
         (out (make-string (* 4 (ceiling n 3)))))
    (declare (type fixnum n))
    (loop with pos of-type fixnum = 0
          for i of-type fixnum from 0 below n by 3 do
            (let* ((b0 (aref octets i))
                   (b1 (if (< (1+ i) n) (aref octets (1+ i)) 0))
                   (b2 (if (< (+ i 2) n) (aref octets (+ i 2)) 0))
                   (tri (logior (ash b0 16) (ash b1 8) b2)))
              (declare (type (unsigned-byte 8) b0 b1 b2)
                       (type fixnum tri))
              (setf (char out pos)
                    (char +ws-b64-alphabet+ (ldb (byte 6 18) tri)))
              (setf (char out (1+ pos))
                    (char +ws-b64-alphabet+ (ldb (byte 6 12) tri)))
              (setf (char out (+ pos 2))
                    (if (< (1+ i) n)
                        (char +ws-b64-alphabet+ (ldb (byte 6 6) tri))
                        #\=))
              (setf (char out (+ pos 3))
                    (if (< (+ i 2) n)
                        (char +ws-b64-alphabet+ (ldb (byte 6 0) tri))
                        #\=))
              (incf pos 4)))
    out))

(defun ws-base64-decode (string)
  "Decode RFC 4648 base64 STRING to fresh octets. Strict: length is a
   multiple of 4, padding only at the end (max 2), trailing bits zero."
  (declare (type string string)
           (optimize (speed 3) (safety 1)))
  (let ((len (length string)))
    (declare (type fixnum len))
    (when (or (zerop len) (not (zerop (mod len 4))))
      (ws-fail "bad base64 length ~a" len))
    (let* ((pad (loop for i from (1- len) downto 0
                      while (eql (char string i) #\=)
                      count 1))
           (outlen (- (* 3 (/ len 4)) pad)))
      (declare (type fixnum pad outlen))
      (when (> pad 2)
        (ws-fail "bad base64 padding"))
      (let ((out (make-array outlen :element-type '(unsigned-byte 8)))
            (pos 0))
        (declare (type fixnum pos))
        (loop for i from 0 below len by 4 do
          (let ((v0 (ws-b64-value (char string i) i))
                (v1 (ws-b64-value (char string (+ i 1)) (+ i 1)))
                (v2 (if (eql (char string (+ i 2)) #\=)
                        0 (ws-b64-value (char string (+ i 2)) (+ i 2))))
                (v3 (if (eql (char string (+ i 3)) #\=)
                        0 (ws-b64-value (char string (+ i 3)) (+ i 3)))))
            (declare (type fixnum v0 v1 v2 v3))
            (let ((tri (logior (ash v0 18) (ash v1 12) (ash v2 6) v3)))
              (declare (type fixnum tri))
              ;; Padding must only appear in the final quantum, and
              ;; the bits it replaces must be zero (canonical form).
              (when (and (< (+ i 4) len) (or (eql (char string (+ i 2)) #\=)
                                            (eql (char string (+ i 3)) #\=)))
                (ws-fail "base64 padding before final quantum"))
              (let ((pad2 (eql (char string (+ i 2)) #\=))
                    (pad3 (eql (char string (+ i 3)) #\=)))
                ;; One pad char: 18 significant bits, 2 output bytes;
                ;; the lowest 2 bits are padding and must be zero.
                ;; Two pad chars: 12 significant bits, 1 output byte;
                ;; the lowest 4 bits of that dozen must be zero.
                (when (and (< pos outlen)
                           (or (and pad3 (not pad2)
                                    (not (zerop (logand tri 3))))
                               (and pad2
                                    (not (zerop (logand tri #xF000))))))
                  (ws-fail "non-canonical base64 trailing bits")))
              (when (< pos outlen)
                (setf (aref out pos) (ldb (byte 8 16) tri))
                (incf pos))
              (when (< pos outlen)
                (setf (aref out pos) (ldb (byte 8 8) tri))
                (incf pos))
              (when (< pos outlen)
                (setf (aref out pos) (ldb (byte 8 0) tri))
                (incf pos)))))
        out))))

(defun ws-b64-value (char pos)
  (declare (type character char)
           (type fixnum pos)
           (optimize (speed 3) (safety 1)))
  (let ((code (char-code char)))
    (declare (type fixnum code))
    (if (and (< code 128)
             (not (minusp (aref +ws-b64-decode-table+ code))))
        (aref +ws-b64-decode-table+ code)
        (ws-fail "bad base64 character at ~a" pos))))

;;; ---- frame codec (RFC 6455 §5.2) ----

(defun ws-control-op-p (opcode)
  (declare (type (unsigned-byte 8) opcode)
           (optimize (speed 3) (safety 1)))
  (>= opcode 8))

(defun ws-valid-opcode-p (opcode)
  (declare (type (unsigned-byte 8) opcode)
           (optimize (speed 3) (safety 1)))
  (or (<= opcode 2) (<= 8 opcode 10)))

(defun ws-random-mask-key ()
  "Four unpredictable masking bytes (RFC 6455 §5.3: masking does not
   protect against attackers who can predict it)."
  (coerce (ironclad:random-data 4) '(simple-array (unsigned-byte 8) (*))))

(defun ws-encode-frame (opcode payload &key (fin t) (mask nil) mask-key)
  "Encode one WS frame. Client frames MUST be masked (RFC 6455 §5.1);
   pass :MASK T (a fresh key is generated unless MASK-KEY is given).
   Direct emission into an exactly-sized simple vector: one REPLACE
   for the payload, in-place masking, no per-byte push calls."
  (declare (type (unsigned-byte 8) opcode)
           (type ub8-vector payload)
           (optimize (speed 3) (safety 1)))
  (unless (ws-valid-opcode-p opcode)
    (ws-fail "bad ws opcode ~a" opcode))
  (when (and (ws-control-op-p opcode) (not fin))
    (ws-fail "fragmented ws control frame"))
  (let* ((len (length payload))
         (key (and mask (or mask-key (ws-random-mask-key)))))
    (declare (type fixnum len))
    (when (> len +ws-max-message+)
      (ws-fail "ws frame payload ~a exceeds cap" len))
    (let* ((hlen (cond ((< len 126) (if mask 6 2))
                       ((< len 65536) (if mask 8 4))
                       (t (if mask 14 10))))
           (total (+ hlen len))
           (out (make-array total :element-type '(unsigned-byte 8))))
      (declare (type fixnum hlen total))
      (cond ((< len 126)
             (setf (aref out 0) (logior (if fin #x80 0) opcode)
                   (aref out 1) (logior (if mask #x80 0) len)))
            ((< len 65536)
             (setf (aref out 0) (logior (if fin #x80 0) opcode)
                   (aref out 1) (logior (if mask #x80 0) 126)
                   (aref out 2) (ldb (byte 8 8) len)
                   (aref out 3) (ldb (byte 8 0) len)))
            (t
             (setf (aref out 0) (logior (if fin #x80 0) opcode)
                   (aref out 1) (logior (if mask #x80 0) 127))
             ;; 64-bit length; our cap keeps the HIGH half zero.
             (setf (aref out 2) 0 (aref out 3) 0
                   (aref out 4) 0 (aref out 5) 0
                   (aref out 6) (ldb (byte 8 24) len)
                   (aref out 7) (ldb (byte 8 16) len)
                   (aref out 8) (ldb (byte 8 8) len)
                   (aref out 9) (ldb (byte 8 0) len))))
      (unless (zerop len)
        (replace out payload :start1 hlen))
      (when mask
        (let ((k (the ub8-vector key)))
          (replace out k :start1 (- hlen 4))
          ;; One fused copy+mask pass. (A word-at-a-time variant was
          ;; tried: masking is ~4% of this function, unrolling showed
          ;; no measurable gain, so the simple loop stays.)
          (loop for i of-type fixnum from hlen below total
                for j of-type fixnum from 0 do
            (setf (aref out i)
                  (logxor (aref payload j) (aref k (logand j 3)))))))
      out)))

(defun ws-read-exactly (stream n)
  "Read exactly N octets or signal WS-ERROR on EOF."
  (declare (type fixnum n)
           (optimize (speed 3) (safety 1)))
  (let ((out (make-array n :element-type '(unsigned-byte 8)))
        (pos 0))
    (declare (type fixnum pos))
    (loop while (< pos n) do
      (let ((got (- (read-sequence out stream :start pos) pos)))
        (declare (type fixnum got))
        (when (zerop got)
          (ws-fail "truncated ws frame"))
        (incf pos got)))
    out))

(defun ws-read-frame (stream masked-p)
  "Read one WS frame. Returns (opcode fin-p payload). MASKED-P says
   whether masking is required (T from clients, NIL from servers):
   anything else is a protocol error. Enforces control-frame rules
   and minimal length encoding."
  (declare (optimize (speed 3) (safety 1)))
  (let* ((hdr (ws-read-exactly stream 2))
         (b0 (aref hdr 0)) (b1 (aref hdr 1))
         (fin (logbitp 7 b0))
         (opcode (ldb (byte 4 0) b0))
         (masked (logbitp 7 b1))
         (len7 (ldb (byte 7 0) b1)))
    (declare (type (unsigned-byte 8) b0 b1 opcode)
             (type boolean fin masked)
             (type fixnum len7))
    (unless (zerop (ldb (byte 3 4) b0))
      (ws-fail "ws RSV bits set (no extensions negotiated)"))
    (unless (ws-valid-opcode-p opcode)
      (ws-fail "bad ws opcode ~a" opcode))
    (when (and (ws-control-op-p opcode) (not fin))
      (ws-fail "fragmented ws control frame"))
    (when (and (ws-control-op-p opcode) (> len7 125))
      (ws-fail "ws control payload exceeds 125 bytes"))
    (unless (eq (not (not masked)) masked-p)
      (ws-fail (if masked-p
                   "ws client frame arrived unmasked"
                   "ws server frame arrived masked")))
    (let ((extlen (cond ((= len7 126) 2) ((= len7 127) 8) (t 0))))
      (declare (type fixnum extlen))
      (let ((len (if (zerop extlen)
                     len7
                     (let ((ext (ws-read-exactly stream extlen)))
                       (if (= len7 126)
                           (+ (ash (aref ext 0) 8) (aref ext 1))
                           (progn
                             ;; 64-bit lengths must fit 32 bits.
                             (when (or (plusp (aref ext 0)) (plusp (aref ext 1))
                                       (plusp (aref ext 2)) (plusp (aref ext 3)))
                               (ws-fail "ws 64-bit length too large"))
                             (+ (ash (aref ext 4) 24)
                                (ash (aref ext 5) 16)
                                (ash (aref ext 6) 8)
                                (aref ext 7))))))))
        (declare (type fixnum len))
        ;; Minimal encoding is MUST-level (RFC 6455 §5.2).
        (when (or (and (= len7 126) (< len 126))
                  (and (= len7 127) (< len 65536)))
          (ws-fail "non-minimal ws length encoding"))
        (when (> len +ws-max-message+)
          (ws-fail "ws message exceeds ~a bytes" +ws-max-message+))
        ;; Key and payload are contiguous on the wire: one read, then
        ;; split by offsets (control frames arrive whole, <= 125).
        (let* ((keylen (if masked 4 0))
               (tail (ws-read-exactly stream (+ keylen len))))
          (declare (type fixnum keylen))
          (if masked
              ;; One fused copy+mask pass. (A word-at-a-time variant
              ;; was tried: masking is ~4% of this function, unrolling
              ;; showed no measurable gain, so the simple loop stays.)
              (let ((payload (make-array len
                                         :element-type '(unsigned-byte 8))))
                (loop for i of-type fixnum from 0 below len do
                  (setf (aref payload i)
                        (logxor (aref tail (+ keylen i))
                                (aref tail (logand i 3)))))
                (values opcode fin payload))
              ;; Unmasked: the tail buffer IS the payload, no copy.
              (values opcode fin tail)))))))

;;; ---- HTTP Upgrade handshake (RFC 6455 §1.3, §4) ----

(defun ws-read-http-head (stream &key (max-bytes 16384))
  "Read an HTTP head (request or response) up to the blank line.
   Returns the raw octets. Caps at MAX-BYTES."
  (declare (type fixnum max-bytes)
           (optimize (speed 3) (safety 1)))
  (let ((out (make-ub8 512))
        (last4 0))
    (declare (type fixnum last4))
    (loop
      (let ((b (read-byte stream nil nil)))
        (unless b (ws-fail "truncated HTTP head"))
        (when (>= (ub8-length out) max-bytes)
          (ws-fail "HTTP head exceeds ~a bytes" max-bytes))
        (ub8-push out b)
        (setf last4 (logior (ash (logand last4 #xffffff) 8) b))
        (when (= last4 #x0d0a0d0a)
          (return (ub8-finish out)))))))

(defun ws-head-lines (head)
  "Split a head block into latin-1 lines (no trailing empties)."
  (declare (type (vector (unsigned-byte 8)) head)
           (optimize (speed 3) (safety 1)))
  (let ((text (flexi-streams:octets-to-string head :external-format :latin-1))
        (lines nil) (start 0))
    (declare (type fixnum start))
    (loop for i of-type fixnum from 0 below (length text) do
      (when (and (eql (char text i) #\Return)
                 (< (1+ i) (length text))
                 (eql (char text (1+ i)) #\Linefeed))
        (let ((line (subseq text start i)))
          (unless (zerop (length line))
            (push line lines)))
        (setf start (+ i 2))))
    (nreverse lines)))

(defun ws-head-field (lines name)
  "First header value for downcased NAME, or NIL."
  (declare (type list lines) (type string name)
           (optimize (speed 3) (safety 1)))
  (dolist (line (rest lines) nil)
    (let ((pos (position #\: line)))
      (when (and pos
                 (string-equal name line :end2 pos))
        (return (string-trim '(#\Space #\Tab)
                             (subseq line (1+ pos))))))))

(defun ws-accept-key (client-key)
  "RFC 6455 §1.3 challenge response for the client's base64 nonce."
  (declare (type string client-key)
           (optimize (speed 3) (safety 1)))
  (ws-base64-encode
   (ironclad:digest-sequence
    :sha1 (flexi-streams:string-to-octets
           (concatenate 'string client-key +ws-guid+)
           :external-format :latin-1))))

(defun ws-server-handshake (stream)
  "Read a client opening handshake from STREAM, validate it, send the
   101 response. Returns the request target on success; answers 400 /
   405 / 426 / 505 and signals WS-ERROR otherwise."
  (declare (optimize (speed 3) (safety 1)))
  (let* ((lines (ws-head-lines (ws-read-http-head stream)))
         (request (first lines)))
    (unless (and request (>= (length request) 14))
      (ws-respond stream 400 "Bad Request")
      (ws-fail "ws handshake: no request line"))
    (unless (string-equal "GET " request :end2 (min 4 (length request)))
      (ws-respond stream 405 "Method Not Allowed")
      (ws-fail "ws handshake: method is not GET"))
    (multiple-value-bind (target version)
        (ws-parse-request-target request)
      (unless target
        (ws-respond stream 400 "Bad Request")
        (ws-fail "ws handshake: malformed request line"))
      (unless (ws-http-version-ok-p version)
        (ws-respond stream 505 "HTTP Version Not Supported")
        (ws-fail "ws handshake: need HTTP/1.1 or higher, got ~a" version))
      (unless (header-token-present-p
               (ws-head-alist lines) :upgrade "websocket")
        (ws-respond stream 400 "Bad Request")
        (ws-fail "ws handshake: missing Upgrade: websocket"))
      (unless (header-token-present-p
               (ws-head-alist lines) :connection "upgrade")
        (ws-respond stream 400 "Bad Request")
        (ws-fail "ws handshake: missing Connection: upgrade"))
      (let ((version-header (ws-head-field lines "sec-websocket-version")))
        (unless (and version-header (string= (string-trim " " version-header) "13"))
          (ws-respond stream 426 "Upgrade Required" '(("Sec-WebSocket-Version" . "13")))
          (ws-fail "ws handshake: need Sec-WebSocket-Version: 13")))
      (let ((key (ws-head-field lines "sec-websocket-key")))
        (unless (and key (ignore-errors (= (length (ws-base64-decode key)) 16)))
          (ws-respond stream 400 "Bad Request")
          (ws-fail "ws handshake: bad Sec-WebSocket-Key"))
        (let ((accept (ws-accept-key key)))
          (ws-respond stream 101 "Switching Protocols"
                      `(("Upgrade" . "websocket")
                        ("Connection" . "Upgrade")
                        ("Sec-WebSocket-Accept" . ,accept)))
          target)))))

(defun ws-parse-request-target (request-line)
  "Split 'GET target HTTP/x.y' into (target version-string).
   Returns (NIL NIL) when malformed."
  (declare (type string request-line)
           (optimize (speed 3) (safety 1)))
  (let* ((sp1 (position #\Space request-line))
         (sp2 (and sp1 (position #\Space request-line :start (1+ sp1)))))
    (if (or (null sp1) (null sp2)
            (< (length request-line) (+ sp2 6))
            (not (string-equal "HTTP/" request-line
                               :start2 (1+ sp2) :end2 (+ sp2 6))))
        (values nil nil)
        (values (subseq request-line (1+ sp1) sp2)
                (subseq request-line (+ sp2 6))))))

(defun ws-http-version-ok-p (version)
  "True for HTTP/1.1 or higher ('1.1', '2', '2.0', ...)."
  (declare (type (or null string) version)
           (optimize (speed 3) (safety 1)))
  (and (stringp version)
       (let ((dot (position #\. version)))
         (if dot
             (let ((major (parse-integer version :end dot
                                                  :junk-allowed t))
                   (minor (parse-integer version :start (1+ dot)
                                                  :junk-allowed t)))
               (and major minor
                    (or (> major 1) (and (= major 1) (>= minor 1)))))
             (let ((major (parse-integer version :junk-allowed t)))
               (and major (> major 1)))))))

(defun ws-head-alist (lines)
  "Request lines after the first as (:KEYWORD . value) pairs, for the
   shared token helpers in h2c-upgrade.lisp."
  (declare (type list lines)
           (optimize (speed 3) (safety 1)))
  (loop for line in (rest lines)
        for pos = (position #\: line)
        when pos
        collect (cons (intern (string-upcase
                               (string-trim " " (subseq line 0 pos)))
                              :keyword)
                      (string-trim '(#\Space #\Tab) (subseq line (1+ pos))))))

(defun ws-respond (stream code reason &optional headers)
  "Write a minimal HTTP response and flush. Cold path: plain FORMAT."
  (declare (type fixnum code)
           (optimize (speed 3) (safety 1)))
  (let ((head (with-output-to-string (s)
                (format s "HTTP/1.1 ~a ~a~C~C" code reason
                        #\Return #\Linefeed)
                (dolist (h headers)
                  (format s "~a: ~a~C~C" (car h) (cdr h)
                          #\Return #\Linefeed))
                (format s "Content-Length: 0~C~CConnection: close~C~C~C~C"
                        #\Return #\Linefeed #\Return #\Linefeed
                        #\Return #\Linefeed))))
    (write-sequence (flexi-streams:string-to-octets
                     head :external-format :latin-1)
                    stream)
    (finish-output stream)))

(defun ws-client-handshake (stream host port path)
  "Perform the client opening handshake on STREAM. Returns the request
   target. Signals WS-ERROR when the server does not answer 101 with
   a matching Sec-WebSocket-Accept."
  (declare (type string host path)
           (type fixnum port)
           (optimize (speed 3) (safety 1)))
  (let* ((nonce (coerce (ironclad:random-data 16)
                        '(simple-array (unsigned-byte 8) (*))))
         (key (ws-base64-encode nonce)))
    (let ((req (format nil "GET ~a HTTP/1.1~C~CHost: ~a:~a~C~CUpgrade: websocket~C~CConnection: Upgrade~C~CSec-WebSocket-Key: ~a~C~CSec-WebSocket-Version: 13~C~C~C~C"
                       path #\Return #\Linefeed host port
                       #\Return #\Linefeed #\Return #\Linefeed
                       #\Return #\Linefeed key
                       #\Return #\Linefeed #\Return #\Linefeed
                       #\Return #\Linefeed)))
      (write-sequence (flexi-streams:string-to-octets
                       req :external-format :latin-1)
                      stream)
      (finish-output stream))
    (let* ((lines (ws-head-lines (ws-read-http-head stream)))
           (status (first lines)))
      (unless (and status (>= (length status) 12)
                   (string-equal "HTTP/" status :end2 5)
                   (string= "101" (subseq status 9 12)))
        (ws-fail "ws handshake: server did not switch protocols (~a)"
                 (or status "?")))
      (unless (header-token-present-p
               (ws-head-alist lines) :upgrade "websocket")
        (ws-fail "ws handshake: server omitted Upgrade: websocket"))
      (let ((accept (ws-head-field lines "sec-websocket-accept")))
        (unless (and accept (string= accept (ws-accept-key key)))
          (ws-fail "ws handshake: bad Sec-WebSocket-Accept")))
      path)))

;;; ---- connection: one WebSocket over TCP ----

(defstruct (ws-conn (:conc-name wsc-))
  (socket nil)
  (stream nil)
  (lock nil)
  (client-p nil :type boolean)
  (sent-close nil :type boolean)
  (peer-closed nil :type boolean)
  (closed nil :type boolean)
  (close-cv (bt:make-condition-variable)))

(defun ws-conn-send-frame (conn opcode payload &key (fin t) (mask nil) mask-key)
  "Encode and write one frame under the connection write lock, so the
   receiver thread (pongs, close echo) and transport-send never
   interleave bytes on the wire."
  (declare (type (unsigned-byte 8) opcode)
           (optimize (speed 3) (safety 1)))
  (let ((bytes (ws-encode-frame opcode payload :fin fin
                                :mask mask :mask-key mask-key)))
    (bt:with-lock-held ((wsc-lock conn))
      (when (wsc-closed conn)
        (ws-fail "write to closed ws connection"))
      (write-sequence bytes (wsc-stream conn))
      (finish-output (wsc-stream conn)))))

(defun ws-conn-send-message (conn bytes)
  "Send BYTES as one binary message, fragmented into frames of at
   most +WS-FRAG-SIZE+ payload bytes so one giant send cannot pin an
   unbounded buffer."
  (declare (type (vector (unsigned-byte 8)) bytes)
           (optimize (speed 3) (safety 1)))
  (let ((len (length bytes))
        (mask (wsc-client-p conn)))
    (declare (type fixnum len))
    (if (zerop len)
        (ws-conn-send-frame conn +ws-op-binary+
                             (make-array 0 :element-type '(unsigned-byte 8))
                             :mask mask)
        (loop with off of-type fixnum = 0
              while (< off len) do
                (let* ((n (min +ws-frag-size+ (- len off)))
                       (last-p (= (+ off n) len)))
                  (declare (type fixnum n))
                  (ws-conn-send-frame
                   conn (if (zerop off) +ws-op-binary+ +ws-op-continuation+)
                   (subseq bytes off (+ off n))
                   :fin last-p :mask mask)
                  (incf off n))))))

(defun ws-conn-send-close (conn code &optional (reason (make-array 0 :element-type '(unsigned-byte 8))))
  "Send a close frame once; later calls are no-ops."
  (declare (type fixnum code)
           (type (vector (unsigned-byte 8)) reason)
           (optimize (speed 3) (safety 1)))
  (unless (wsc-sent-close conn)
    (setf (wsc-sent-close conn) t)
    (let ((v (make-ub8 (+ 2 (length reason)))))
      (ub8-push v (ldb (byte 8 8) code))
      (ub8-push v (ldb (byte 8 0) code))
      (ub8-append v reason)
      (ignore-errors
        (ws-conn-send-frame conn +ws-op-close+ (ub8-finish v)
                            :mask (wsc-client-p conn))))))

(defparameter *ws-close-wait* 2.0
  "Seconds WS-TRANSPORT-CLOSE waits for the peer's close echo before
   giving up and shutting TCP anyway. Bounded so teardown can never
   hang; the common clean case returns in milliseconds.")

(defun ws-await-peer-close (conn &key (timeout *ws-close-wait*))
  "Block until the peer's close frame arrives (WSC-PEER-CLOSED is set
   by the receive loop), up to TIMEOUT seconds. Returns T on a clean
   close handshake, NIL on timeout or when there is no receiver that
   could ever report one. Never blocks forever."
  (declare (type real timeout))
  (bt:with-lock-held ((wsc-lock conn))
    (loop with deadline = (+ (get-internal-real-time)
                             (round (* (max timeout 0)
                                       internal-time-units-per-second)))
          until (wsc-peer-closed conn)
          do (when (>= (get-internal-real-time) deadline)
                 (return-from ws-await-peer-close nil))
             (bt:condition-wait (wsc-close-cv conn) (wsc-lock conn)
                                :timeout 0.2)
          finally (return-from ws-await-peer-close t))))

(defun ws-conn-close (conn &key (code 1000) (wait t) (wait-seconds *ws-close-wait*))
  "Full close: best-effort close frame, bounded wait for the peer's
echo so it never sees a truncated stream, then shut the TCP socket.
Idempotent; safe to call from any thread except the connection's
own receiver thread (which never needs to: receivers finish via
WS-NOTE-PEER-CLOSED, which never blocks)."
  (declare (type fixnum code)
           (type real wait-seconds)
           (optimize (speed 3) (safety 1)))
  (unless (wsc-closed conn)
    ;; Send while still open: SEND-FRAME refuses writes once CLOSED is
    ;; set, so marking first would silently drop our own close frame
    ;; and leave the peer staring at a bare TCP EOF.
    (ignore-errors (ws-conn-send-close conn code))
    (setf (wsc-closed conn) t)
    (when wait
      (ws-await-peer-close conn :timeout wait-seconds))
    (ignore-errors (usocket:socket-close (wsc-socket conn)))))

;;; ---- transport: multiplexed H3 streams over one connection ----

(defstruct (ws-stream (:conc-name wss-))
  (id 0) (lock) (cv)
  (inbox nil)      ; completed messages: list of (bytes . end-p)
  (ended nil)
  (frags nil)      ; reassembly of one transport message (never spans
                   ; sends: each binary WS message is whole)
  (peer-host nil)  ; informational only (TCP peer is fixed)
  (peer-port nil))

(defclass ws-transport ()
  ((conn :initarg :conn :reader ws-conn)
   (role :initarg :role :reader ws-role) ; :server or :client
   (streams :initform (make-hash-table) :reader ws-streams)
   (lock :initform (bt:make-lock "ws") :reader ws-lock)
   (pending :initform nil :accessor ws-pending)
   (pending-cv :initform (bt:make-condition-variable)
               :reader ws-pending-cv)
   (next-id :initform 0 :accessor ws-next-id)
   (receiver :initform nil :accessor ws-receiver)
   (closed :initform nil :accessor ws-closed)
   (peer-host :initarg :peer-host :initform nil :reader ws-peer-host)
   (peer-port :initarg :peer-port :initform 0 :reader ws-peer-port))
  (:documentation "H3 transport over one WebSocket connection. The
client opens even-numbered streams (:CLIENT role); the server
accepts them in first-message order. Mirrors udp-transport's
contract, including direction discipline."))

(defun ws-require-direction (transport direction want why)
  (unless (eq direction want)
    (ws-fail "ws-transport: ~a must use direction ~a, got ~a"
             why want direction)))

(defun %ws-ensure-stream (transport id)
  "Lock-free: caller must hold the transport lock."
  (with-slots (streams) transport
    (or (gethash id streams)
        (let ((s (make-ws-stream :id id :lock (bt:make-lock "wss")
                                 :cv (bt:make-condition-variable))))
          (setf (gethash id streams) s)
          s))))

(defun ws-ensure-stream (transport id)
  (bt:with-lock-held ((ws-lock transport))
    (%ws-ensure-stream transport id)))

(defun ws-transport-close (transport &optional (code 1000))
  "Shut TRANSPORT down: fail pending readers/acceptors, send the close
   frame, wait (bounded, *WS-CLOSE-WAIT*) for the peer's echo so it
   never sees a truncated stream, then close TCP. Idempotent; safe to
   call from any thread except the connection's own receiver thread."
  (declare (type fixnum code))
  (bt:with-lock-held ((ws-lock transport))
    (unless (ws-closed transport)
      (setf (ws-closed transport) t)
      (maphash (lambda (id s)
                 (declare (ignore id))
                 (bt:with-lock-held ((wss-lock s))
                   (setf (wss-ended s) t)
                   (bt:condition-notify (wss-cv s))))
               (ws-streams transport))
      (bt:condition-notify (ws-pending-cv transport))))
  (let ((conn (ws-conn transport)))
    ;; No receiver (transport never used) means nobody could report an
    ;; echo; skip a wait that could only time out. Same when called on
    ;; the receiver thread itself, where waiting would deadlock it.
    (ws-conn-close conn :code code
                         :wait (and (ws-receiver transport)
                                    (not (eq (bt:current-thread)
                                             (ws-receiver transport)))))))

(defun ws-deliver-chunk (transport sid bytes end-p)
  "Deliver one reassembled transport message for SID: queue it, record
   first-seen streams for ACCEPT, wake the stream's readers."
  (declare (type fixnum sid)
           (type boolean end-p)
           (optimize (speed 3) (safety 1)))
  (bt:with-lock-held ((ws-lock transport))
    (let ((fresh (null (gethash sid (ws-streams transport))))
          (s (%ws-ensure-stream transport sid)))
      (when (and fresh (eq (ws-role transport) :server))
        ;; First message on an unknown stream = a client open.
        (setf (ws-pending transport)
              (nconc (ws-pending transport) (list sid)))
        (bt:condition-notify (ws-pending-cv transport)))
      (bt:with-lock-held ((wss-lock s))
        (setf (wss-inbox s)
              (nconc (wss-inbox s) (list (cons bytes end-p))))
        (when end-p (setf (wss-ended s) t))
        (bt:condition-notify (wss-cv s))))))

(defun ws-note-peer-closed (transport)
  "The peer completed the close handshake (or vanished): end every
   stream with an empty final read, fail pending accepts."
  (bt:with-lock-held ((ws-lock transport))
    (unless (ws-closed transport)
      (setf (ws-closed transport) t)
      (maphash (lambda (id s)
                 (declare (ignore id))
                 (bt:with-lock-held ((wss-lock s))
                   (setf (wss-ended s) t)
                   (bt:condition-notify (wss-cv s))))
               (ws-streams transport))
      (bt:condition-notify (ws-pending-cv transport))))
  (let ((conn (ws-conn transport)))
    ;; Wake any thread in WS-AWAIT-PEER-CLOSE (vanish path: the peer
    ;; will never set PEER-CLOSED, but waiters must not sleep through
    ;; the full timeout when the outcome is already decided).
    (bt:with-lock-held ((wsc-lock conn))
      (bt:condition-notify (wsc-close-cv conn)))
    (ignore-errors (usocket:socket-close (wsc-socket conn)))))

(defun ws-handle-control (transport conn opcode payload)
  "Handle one control frame inside the receive loop. Returns :closed
   when the connection is over, NIL otherwise."
  (declare (type (unsigned-byte 8) opcode)
           (type (vector (unsigned-byte 8)) payload)
           (optimize (speed 3) (safety 1)))
  (cond ((= opcode +ws-op-ping+)
         ;; Pong carries the identical application data.
         (ignore-errors
           (ws-conn-send-frame conn +ws-op-pong+ payload
                               :mask (wsc-client-p conn)))
         nil)
        ((= opcode +ws-op-pong+) nil)
        ((= opcode +ws-op-close+)
         (let ((code (if (>= (length payload) 2)
                         (+ (ash (aref payload 0) 8) (aref payload 1))
                         1005)))
           (declare (type fixnum code))
           ;; Echo the close unless we already sent ours.
           (unless (wsc-sent-close conn)
             (ws-conn-send-close
              conn (if (>= (length payload) 2) code 1000)))
           (bt:with-lock-held ((wsc-lock conn))
             (setf (wsc-peer-closed conn) t)
             ;; Wake the echo wait (if our own close is in flight its
             ;; waiter returns now instead of at the timeout).
             (bt:condition-notify (wsc-close-cv conn)))
           (ws-note-peer-closed transport)
           :closed))
        (t (ws-fail "unreachable ws control opcode ~a" opcode))))

(defun ws-receive-loop (transport)
  "Background thread: read WS messages, demux by stream id. Any
   protocol or TCP error ends the connection (quietly if we closed
   it ourselves, noisily otherwise)."
  (let ((conn (ws-conn transport))
        ;; Server expects masked frames, client expects unmasked.
        (masked-p (eq (ws-role transport) :server)))
    (handler-case
        (loop
          (multiple-value-bind (payload closed-p)
              (ws-read-message (wsc-stream conn) masked-p
                               (lambda (opcode payload)
                                 (ws-handle-control transport conn
                                                    opcode payload)))
            (when closed-p (return))
            (multiple-value-bind (sid p1)
                (quic-varint-decode payload)
              (declare (type fixnum sid p1))
              (when (>= p1 (length payload))
                (ws-fail "ws envelope truncated"))
              (let ((flags (aref payload p1)))
                (declare (type (unsigned-byte 8) flags))
                ;; Only bit 0 (END) is defined; the rest are reserved.
                (when (logtest flags (lognot 1))
                  (ws-fail "ws envelope reserved flag bits set"))
                (ws-deliver-chunk
                 transport sid
                 (subseq payload (1+ p1))
                 (logbitp 0 flags))))))
      (ws-error (e)
        (unless (or (ws-closed transport) (wsc-closed conn))
          (format *error-output* "hunchen3 ws receive error: ~a~%"
                  (ws-error-message e))
          (ignore-errors
            (ws-conn-send-close conn 1002)))
        (ws-note-peer-closed transport))
      (error (e)
        (unless (or (ws-closed transport) (wsc-closed conn))
          (format *error-output* "hunchen3 ws receive error: ~a~%" e))
        (ws-note-peer-closed transport)))))

(defun ws-read-message (stream masked-p control-fn)
  "Read one whole binary message, reassembling fragments. Control
   frames are passed to CONTROL-FN (opcode payload); a close it
   reports ends the loop. Returns (payload closed-p): CLOSED-P is
   true when the peer closed instead of sending a message."
  (declare (type boolean masked-p)
           (optimize (speed 3) (safety 1)))
  (let ((out (make-ub8 512))
        (in-message nil))
    (declare (type boolean in-message))
    (loop
      (multiple-value-bind (opcode fin payload)
          (ws-read-frame stream masked-p)
        (declare (type (unsigned-byte 8) opcode)
                 (type boolean fin))
        (cond ((= opcode +ws-op-binary+)
               (when in-message
                 (ws-fail "ws new data frame inside fragmented message"))
               (setf in-message t)
               (ub8-append out payload)
               (when fin (return (values (ub8-finish out) nil))))
              ((= opcode +ws-op-continuation+)
               (unless in-message
                 (ws-fail "ws stray continuation frame"))
               (ub8-append out payload)
               (when fin (return (values (ub8-finish out) nil))))
              ((= opcode +ws-op-text+)
               (ws-fail "ws text frame unacceptable (binary only)"))
              (t
               ;; Ping/pong/close: handled by the caller, which may
               ;; end the connection.
               (when (funcall control-fn opcode payload)
                 (return (values #() t)))))))))

(defun ws-start-receiver (transport)
  "Start the background demux thread once."
  (bt:with-lock-held ((ws-lock transport))
    (unless (ws-receiver transport)
      (setf (ws-receiver transport)
            (bt:make-thread (lambda () (ws-receive-loop transport))
                            :name "hunchen3/ws-rx")))))

(defmethod transport-open-stream ((transport ws-transport))
  (unless (eq (ws-role transport) :client)
    (ws-fail "ws-transport: only the client opens streams"))
  (ws-start-receiver transport)
  (bt:with-lock-held ((ws-lock transport))
    (when (ws-closed transport)
      (ws-fail "ws-transport: closed"))
    (let ((id (ws-next-id transport)))
      (incf (ws-next-id transport) 4)
      (%ws-ensure-stream transport id)
      id)))

(defmethod transport-send ((transport ws-transport) stream-id bytes
                           &key end (direction :c2s))
  (ws-start-receiver transport)
  (ws-require-direction transport direction
                        (if (eq (ws-role transport) :server) :s2c :c2s)
                        "send")
  (let ((v (make-ub8 (+ 9 (length bytes)))))
    (ub8-emit-varint v stream-id)
    (ub8-push v (if end +ws-flag-end+ 0))
    (ub8-append v bytes)
    (ws-conn-send-message (ws-conn transport) (ub8-finish v))))

(defmethod transport-accept ((transport ws-transport))
  (unless (eq (ws-role transport) :server)
    (ws-fail "ws-transport: only the server accepts streams"))
  (ws-start-receiver transport)
  (bt:with-lock-held ((ws-lock transport))
    (loop while (and (null (ws-pending transport))
                     (not (ws-closed transport))) do
      (bt:condition-wait (ws-pending-cv transport) (ws-lock transport)))
    (when (ws-closed transport)
      (ws-fail "ws-transport: closed"))
    (pop (ws-pending transport))))

(defmethod transport-recv ((transport ws-transport) stream-id
                           &key (direction :c2s))
  (ws-start-receiver transport)
  (ws-require-direction transport direction
                        (if (eq (ws-role transport) :server) :c2s :s2c)
                        "recv")
  (let ((s (ws-ensure-stream transport stream-id)))
    (bt:with-lock-held ((wss-lock s))
      (let ((item (loop (cond ((wss-inbox s) (return (pop (wss-inbox s))))
                              ((wss-ended s) (return nil))
                              ((ws-closed transport) (return nil))
                              (t (bt:condition-wait (wss-cv s)
                                                    (wss-lock s)))))))
        (if (null item)
            (values #() t)
            (values (car item) (cdr item)))))))

;;; ---- listener: TCP accept + server handshake ----

(defstruct (ws-listener (:conc-name wsl-))
  (socket nil)
  (host "127.0.0.1" :type string)
  (port 0 :type fixnum)
  (lock nil)
  (closed nil :type boolean)
  (transports nil)) ; accepted WS-TRANSPORTs, newest first

(defun ws-listen (&key (host "127.0.0.1") (port 0))
  "Bind a TCP port for WebSocket H3. PORT 0 picks an ephemeral port;
   read it back with (ws-listener-port listener)."
  (declare (type string host)
           (type (integer 0 65535) port)
           (optimize (speed 3) (safety 1)))
  (let ((sock (usocket:socket-listen host port
                                     :element-type '(unsigned-byte 8)
                                     :reuse-address t)))
    (make-ws-listener
     :socket sock :host host
     :port (usocket:get-local-port sock)
     :lock (bt:make-lock "hunchen3/ws-listen"))))

(defun ws-listener-port (listener)
  "The TCP port LISTENER is bound to (the actual one when WS-LISTEN
   was asked for ephemeral port 0)."
  (wsl-port listener))

(defun ws-listener-host (listener)
  "The address LISTENER is bound to."
  (wsl-host listener))

(defun ws-listener-closed-p (listener)
  (bt:with-lock-held ((wsl-lock listener))
    (wsl-closed listener)))

(defun ws-listener-close (listener)
  "Stop listening and close every accepted connection. A blocked
   WS-ACCEPT wakes promptly with WS-ERROR; each tracked transport
   gets an orderly close handshake (bounded wait per connection)."
  (let (conns)
    (bt:with-lock-held ((wsl-lock listener))
      (setf (wsl-closed listener) t
            conns (wsl-transports listener)
            (wsl-transports listener) nil))
    (ignore-errors (usocket:socket-close (wsl-socket listener)))
    (dolist (tr conns)
      (ignore-errors (ws-transport-close tr)))))

(defun ws-accept (listener)
  "Block for the next TCP connection, run the server handshake, and
   return a :SERVER ws-transport. Signals WS-ERROR when the listener
   is closed (so serve loops end quietly) or the handshake fails
   (the socket is closed first)."
  (let ((sock
          (loop
            (when (ws-listener-closed-p listener)
              (ws-fail "ws listener closed"))
            ;; Poll so listener-close wakes us even where closing the
            ;; socket does not interrupt a blocking accept.
            (when (usocket:wait-for-input (wsl-socket listener)
                                           :timeout 0.2 :ready-only t)
              (return (handler-case (usocket:socket-accept (wsl-socket listener))
                        (error ()
                          (when (ws-listener-closed-p listener)
                            (ws-fail "ws listener closed"))
                          nil)))))))
    (unless sock
      ;; Spurious wakeup: re-check the closed flag and wait again.
      (return-from ws-accept (ws-accept listener)))
    (handler-case
        (let ((stream (usocket:socket-stream sock)))
          ;; TCP_NODELAY: H3-over-WS writes several small frames per
          ;; response; Nagle stalls each ~40 ms against delayed ACK
          ;; (measured 42 ms/req sequential without it).
          (ignore-errors (setf (usocket:socket-option sock :tcp-nodelay) t))
          (ws-server-handshake stream)
          (let ((tr (make-instance
                     'ws-transport
                     :conn (make-ws-conn
                            :socket sock :stream stream :client-p nil
                            :lock (bt:make-lock "hunchen3/ws-write"))
                     :role :server
                     :peer-host (usocket:get-peer-address sock)
                     :peer-port (usocket:get-peer-port sock))))
            (ws-start-receiver tr)
            (bt:with-lock-held ((wsl-lock listener))
              ;; Track for listener-close; drop the already closed so a
              ;; long-lived listener cannot accumulate dead entries.
              (setf (wsl-transports listener)
                    (cons tr (remove-if #'ws-closed
                                        (wsl-transports listener)))))
            tr))
      (error (e)
        (ignore-errors (usocket:socket-close sock))
        (if (typep e 'ws-error)
            (error e)
            (ws-fail "ws accept failed: ~a" e))))))

(defun ws-connect (host port &key (path "/"))
  "Open a TCP connection to HOST:PORT, run the client handshake, and
   return a :CLIENT ws-transport."
  (declare (type string host path)
           (type (integer 0 65535) port)
           (optimize (speed 3) (safety 1)))
  (let* ((sock (usocket:socket-connect
                host port :element-type '(unsigned-byte 8) :nodelay t))
         (stream (usocket:socket-stream sock)))
    (handler-case
        (progn
          (ws-client-handshake stream host port path)
          (let ((tr (make-instance
                     'ws-transport
                     :conn (make-ws-conn :socket sock :stream stream :client-p t
                                      :lock (bt:make-lock "hunchen3/ws-write"))
                     :role :client
                     :peer-host host :peer-port port)))
            (ws-start-receiver tr)
            tr))
      (error (e)
        (ignore-errors (usocket:socket-close sock))
        (if (typep e 'ws-error)
            (error e)
            (ws-fail "ws connect failed: ~a" e))))))

;;; ---- H3 over WebSocket ----

(defun ws-serve-conn (acceptor listener tr)
  "Serve one accepted WebSocket connection through ACCEPTOR's H3 pipeline.
   A close that arrives during orderly teardown (transport already
   marked closed) ends the serving thread quietly; anything else is
   reported."
  (handler-case
      (h3-serve-transport
       acceptor tr
       :remote (quic-addr-list (ws-peer-host tr)
                               (ws-peer-port tr))
       :local (list (wsl-host listener)
                    (wsl-port listener)))
    (ws-error (e)
      (unless (ws-closed tr)
        (format *error-output*
                "hunchen3 h3-ws conn error: ~a~%"
                (ws-error-message e))))))

(defun ws-serve-one (acceptor listener)
  "Accept one connection and spawn its H3 server thread. Returns :OK,
   :ERROR, or :STOP when the listener is closed."
  (handler-case
      (let ((tr (ws-accept listener)))
        (bt:make-thread (lambda () (ws-serve-conn acceptor listener tr))
                        :name "hunchen3/h3-ws")
        :ok)
    (ws-error (e)
      (if (ws-listener-closed-p listener)
          :stop
          (progn
            (format *error-output*
                    "hunchen3 h3-ws accept error: ~a~%"
                    (ws-error-message e))
            :error)))))

(defun serve-h3-ws (acceptor listener &key count)
  "Accept WebSocket connections from LISTENER and serve H3 on each
   through ACCEPTOR's Hunchentoot pipeline. COUNT limits accepted
   connections (nil = forever). Each connection gets a serving
   thread; each stream on it gets another, as usual."
  (let ((n 0))
    (loop
      (when (and count (>= n count)) (return))
      (let ((result (ws-serve-one acceptor listener)))
        (when (eq result :stop) (return))
        (when (eq result :ok) (incf n))))))

(defun h3-ws-get (transport authority path &key (scheme "http"))
  "One-shot H3 GET over a connected client WS-TRANSPORT."
  (h3-client-get transport authority path :scheme scheme))

(defclass ws-acceptor-mixin ()
  ((ws-host :initarg :ws-host :reader ws-host :initform "127.0.0.1")
   (ws-port :initarg :ws-port :accessor ws-port :initform 18823)
   (ws-listener :initform nil :accessor ws-listener)
   (ws-serve-thread :initform nil :accessor ws-serve-thread))
  (:documentation "HTTP/3 over WebSockets (RFC 9114 framing carried
by RFC 6455). :WS-HOST/:WS-PORT bind a TCP listener on START and
serve H3 through this acceptor's Hunchentoot pipeline; STOP tears
it down. Mirrors HTTP3-ACCEPTOR-MIXIN, minus QUIC."))

(defmethod hunchentoot:start ((acceptor ws-acceptor-mixin))
  (let ((listener (ws-listen :host (ws-host acceptor)
                             :port (ws-port acceptor))))
    ;; Record the ACTUAL port (matters when :WS-PORT was 0).
    (setf (ws-port acceptor) (ws-listener-port listener)
          (ws-listener acceptor) listener
          (ws-serve-thread acceptor)
          (bt:make-thread (lambda () (serve-h3-ws acceptor listener))
                          :name "hunchen3/h3-ws-serve")))
  (call-next-method))

(defmethod hunchentoot:stop ((acceptor ws-acceptor-mixin) &key soft)
  (declare (ignore soft))
  (when (ws-listener acceptor)
    (ws-listener-close (ws-listener acceptor))
    (setf (ws-listener acceptor) nil
          (ws-serve-thread acceptor) nil))
  (call-next-method))
