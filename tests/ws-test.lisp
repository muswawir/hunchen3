;;; ws-test.lisp — tests for the WebSocket H3 backend.
;;;
;;; Unit level (no sockets): base64 vectors, the RFC 6455 §1.3
;;; handshake accept vector, frame codec roundtrips for every length
;;; class, fragmentation reassembly, ping/pong, close echo, and all
;;; the protocol-error paths (masking direction, control rules,
;;; minimal lengths, text frames, RSV bits). Handshake request/response
;;; bytes go through in-memory streams.
;;;
;;; Integration level (real TCP on 127.0.0.1, fixed loopback ports):
;;; a client/server transport pair exchanging messages both ways,
;;; then a full H3 round trip through a real Hunchentoot acceptor,
;;; proving the backend story end to end.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-ws
    :description "WebSocket transport (RFC 6455) for H3.")

(fiveam:in-suite :hunchen3-ws)

(defun %b (&rest bytes)
  "Fresh ub8 vector (encode positions require octet vectors)."
  (make-array (length bytes) :element-type '(unsigned-byte 8)
                             :initial-contents bytes))

(defun %l (octets)
  (coerce octets 'list))

(defun %octets (string)
  (flexi-streams:string-to-octets string :external-format :latin-1))

(defun %in (bytes)
  (flexi-streams:make-in-memory-input-stream bytes))

(defun %capture ()
  (flexi-streams:make-in-memory-output-stream :element-type '(unsigned-byte 8)))

(defun %captured (stream)
  (flexi-streams:get-output-stream-sequence stream))

;;; ---- base64 ----

(fiveam:test ws-base64-vectors
  "RFC 4648 §6 test vectors."
  (fiveam:is (equal (ws-base64-encode (%b)) ""))
  (fiveam:is (equal (ws-base64-encode (%octets "f")) "Zg=="))
  (fiveam:is (equal (ws-base64-encode (%octets "fo")) "Zm8="))
  (fiveam:is (equal (ws-base64-encode (%octets "foo")) "Zm9v"))
  (fiveam:is (equal (ws-base64-encode (%octets "foob")) "Zm9vYg=="))
  (fiveam:is (equal (ws-base64-encode (%octets "foobar")) "Zm9vYmFy")))

(fiveam:test ws-base64-roundtrip
  (let ((v (coerce (ironclad:random-data 64)
                   '(simple-array (unsigned-byte 8) (*)))))
    (fiveam:is (equalp (ws-base64-decode (ws-base64-encode v)) v))))

(fiveam:test ws-base64-rejects
  (fiveam:signals ws-error (ws-base64-decode ""))
  (fiveam:signals ws-error (ws-base64-decode "abc"))
  (fiveam:signals ws-error (ws-base64-decode "ab=c"))
  (fiveam:signals ws-error (ws-base64-decode "ab!d"))
  (fiveam:signals ws-error (ws-base64-decode "abcd="))
  (fiveam:signals ws-error (ws-base64-decode "abcde==="))
  ;; Non-canonical trailing bits (//== decodes but pad bits nonzero).
  (fiveam:signals ws-error (ws-base64-decode "//==")))

;;; ---- handshake challenge ----

(fiveam:test ws-accept-vector
  "RFC 6455 §1.3 worked example."
  (fiveam:is (equal (ws-accept-key "dGhlIHNhbXBsZSBub25jZQ==")
                    "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")))

;;; ---- frame codec ----

(defun %frame-rt (opcode payload &key (fin t) (mask nil) mask-key)
  "Encode then decode one frame; returns (opcode fin payload-list)."
  (let* ((enc (ws-encode-frame opcode payload :fin fin :mask mask
                               :mask-key mask-key))
         (in (%in enc)))
    (multiple-value-bind (op f p) (ws-read-frame in mask)
      (list op f (%l p)))))

(fiveam:test ws-frame-roundtrips
  (fiveam:is (equal (%frame-rt +ws-op-binary+ (%b) :mask t) '(2 t nil)))
  (fiveam:is (equal (%frame-rt +ws-op-binary+ (%b 65) :mask t)
                    '(2 t (65))))
  (fiveam:is (equal (%frame-rt +ws-op-ping+ (%b 66)) '(9 t (66))))
  ;; Length-class markers: 126 -> 16-bit, 127 -> 64-bit.
  (let ((enc1000 (ws-encode-frame +ws-op-binary+
                                  (make-array 1000 :element-type '(unsigned-byte 8)
                                                     :initial-element 7))))
    (fiveam:is (= (aref enc1000 1) 126))
    (multiple-value-bind (op fin pay) (ws-read-frame (%in enc1000) nil)
      (fiveam:is (= op +ws-op-binary+))
      (fiveam:is-true fin)
      (fiveam:is (= (length pay) 1000))))
  (let ((big (make-array 70000 :element-type '(unsigned-byte 8)
                                 :initial-element 65)))
    (let ((enc (ws-encode-frame +ws-op-binary+ big)))
      (fiveam:is (= (length enc) (+ 2 8 70000)))
      (fiveam:is (= (aref enc 1) 127))
      (multiple-value-bind (op fin pay) (ws-read-frame (%in enc) nil)
        (fiveam:is (= op +ws-op-binary+))
        (fiveam:is-true fin)
        (fiveam:is (= (length pay) 70000))))))

(fiveam:test ws-frame-masked-roundtrip-lengths
  "Masked encode/decode roundtrips across mod-4 residue classes and
   the 16-bit length path (key rotation must realign every time)."
  (dolist (n '(1 2 3 5 1001))
    (let ((pay (make-array n :element-type '(unsigned-byte 8))))
      (dotimes (i n) (setf (aref pay i) (logand (+ (* i 37) 11) 255)))
      (let ((enc (ws-encode-frame +ws-op-binary+ pay :mask t
                                           :mask-key (%b 9 9 9 9))))
        (multiple-value-bind (op fin got) (ws-read-frame (%in enc) t)
          (fiveam:is (= op +ws-op-binary+))
          (fiveam:is-true fin)
          (fiveam:is (equalp got pay)))))))

(fiveam:test ws-frame-masked-required
  "Server refuses unmasked client frames; client refuses masked ones."
  (let ((pay (%b 1 2 3)))
    (fiveam:signals ws-error
      (ws-read-frame (%in (ws-encode-frame +ws-op-binary+ pay)) t))
    (fiveam:signals ws-error
      (ws-read-frame (%in (ws-encode-frame +ws-op-binary+ pay :mask t
                                           :mask-key (%b 9 9 9 9)))
                     nil))))

(fiveam:test ws-frame-control-rules
  ;; Fragmented control frame.
  (fiveam:signals ws-error
    (ws-read-frame (%in (ws-encode-frame +ws-op-ping+ (%b 1) :fin nil)) nil))
  ;; Oversize control payload (>125 needs a 16-bit length).
  (fiveam:signals ws-error
    (ws-read-frame (%in (ws-encode-frame +ws-op-ping+
                                         (make-array 126 :element-type '(unsigned-byte 8))))
                   nil))
  ;; Bad opcode (e.g. 5): FIN + opcode 5, empty payload.
  (fiveam:signals ws-error
    (ws-read-frame (%in (%b 133 0)) nil))
  ;; RSV bits set (0xA2 = FIN + RSV1 + binary).
  (fiveam:signals ws-error
    (ws-read-frame (%in (%b 162 0)) nil))
  ;; Non-minimal length (126-class encoding of 5).
  (fiveam:signals ws-error
    (ws-read-frame (%in (%b 130 126 0 5 1 2 3 4 5)) nil)))

(fiveam:test ws-frame-minimal-64
  "64-bit length class must be used only above 65535."
  (fiveam:signals ws-error
    (ws-read-frame (%in (%b 130 127 0 0 0 0 0 0 0 5 1 2 3 4 5)) nil)))

;;; ---- fragmented messages, ping/pong, close ----

(defclass ws-test-duplex (trivial-gray-streams:fundamental-binary-input-stream
                          trivial-gray-streams:fundamental-binary-output-stream)
  ((in-bytes :initarg :in-bytes :accessor duplex-in)
   (in-pos :initform 0 :accessor duplex-pos)
   (out :initform (make-array 0 :element-type '(unsigned-byte 8)
                                        :adjustable t :fill-pointer 0)
        :reader duplex-out))
  (:documentation "In-memory full-duplex octet stream for message tests."))

(defmethod cl:stream-element-type ((s ws-test-duplex))
  '(unsigned-byte 8))

(defmethod trivial-gray-streams:stream-read-byte ((s ws-test-duplex))
  (let ((pos (duplex-pos s))
        (buf (duplex-in s)))
    (if (< pos (length buf))
        (prog1 (aref buf pos)
          (setf (duplex-pos s) (1+ pos)))
        nil)))

(defmethod trivial-gray-streams:stream-write-byte ((s ws-test-duplex) byte)
  (vector-push-extend byte (duplex-out s))
  byte)

(defmethod sb-gray:stream-read-sequence ((s ws-test-duplex) seq &optional (start 0) end)
  (let* ((buf (duplex-in s))
         (pos (duplex-pos s))
         (end (or end (length seq)))
         (n (min (- end start) (- (length buf) pos))))
    (replace seq buf :start1 start :start2 pos :end2 (+ pos n))
    (setf (duplex-pos s) (+ pos n))
    (+ start n)))

(defmethod trivial-gray-streams:stream-finish-output ((s ws-test-duplex))
  nil)

(defun %duplex (bytes)
  (make-instance 'ws-test-duplex :in-bytes bytes))

(defun %concat (&rest parts)
  (apply #'concatenate '(simple-array (unsigned-byte 8) (*)) parts))

(fiveam:test ws-message-fragmented
  "Fragmented binary message with an interleaved ping reassembles,
   and the ping is answered."
  (let* ((part1 (ws-encode-frame +ws-op-binary+ (%b 1 2 3) :fin nil))
         (ping (ws-encode-frame +ws-op-ping+ (%b 9 9)))
         (part2 (ws-encode-frame +ws-op-continuation+ (%b 4 5) :fin t))
         (s (%duplex (%concat part1 ping part2)))
         (conn (make-ws-conn :socket nil :stream s
                              :lock (bt:make-lock "test") :client-p nil))
         (tr (make-instance 'ws-transport :conn conn :role :server))
         (seen-pongs nil))
    (multiple-value-bind (payload closed-p)
        (ws-read-message s nil
                         (lambda (opcode payload)
                           (when (= opcode +ws-op-ping+)
                             (push (%l payload) seen-pongs))
                           (ws-handle-control tr conn opcode payload)))
      (fiveam:is-false closed-p)
      (fiveam:is (equalp payload (%b 1 2 3 4 5)))
      (fiveam:is (equal seen-pongs '((9 9))))
      ;; The pong was emitted on the same stream: 0x8A 0x02 0x09 0x09.
      (fiveam:is (equalp (duplex-out s) (%b 138 2 9 9))))))

(fiveam:test ws-message-close-echo
  "A peer close is reported (CLOSED set) for the transport layer."
  (let* ((close-in (ws-encode-frame +ws-op-close+ (%b 3 232 66 121)))
         (s (%duplex close-in)))
    (multiple-value-bind (payload closed-p)
        (ws-read-message s nil
                         (lambda (opcode payload)
                           (declare (ignore payload))
                           (and (= opcode +ws-op-close+) t)))
      (fiveam:is-true closed-p)
      (fiveam:is (equalp payload (%b))))))

(fiveam:test ws-close-echo-unit
  "ws-handle-control echoes a peer close once, then stays quiet."
  (let* ((out (%capture))
         (conn (make-ws-conn :socket nil :stream out
                              :lock (bt:make-lock "test") :client-p nil))
         (tr (make-instance 'ws-transport :conn conn :role :server)))
    (fiveam:is (eq (ws-handle-control tr conn +ws-op-close+ (%b 3 232)) :closed))
    (fiveam:is-true (wsc-sent-close conn))
    ;; Echoed close frame present: 0x88 len code hi lo ...
    (let ((bytes (%captured out)))
      (fiveam:is (= (aref bytes 0) #x88))
      (fiveam:is (= (aref bytes 2) 3))
      (fiveam:is (= (aref bytes 3) 232)))
    (fiveam:is-true (ws-closed tr))
    ;; Second close: no double echo, still quiet.
    (let ((before (length (%captured out))))
      (ws-handle-control tr conn +ws-op-close+ (%b 3 232))
      (fiveam:is (= (length (%captured out)) before)))))

(fiveam:test ws-message-text-rejected
  (fiveam:signals ws-error
    (ws-read-message (%duplex (ws-encode-frame +ws-op-text+ (%b 104 105)))
                     nil (lambda (op p) (declare (ignore op p)) nil))))

(fiveam:test ws-message-stray-continuation
  (fiveam:signals ws-error
    (ws-read-message (%duplex (ws-encode-frame +ws-op-continuation+ (%b 1)))
                     nil (lambda (op p) (declare (ignore op p)) nil))))

;;; ---- server handshake ----

(defun %server-handshake (request-bytes)
  "Run WS-SERVER-HANDSHAKE on an in-memory duplex stream preloaded
   with REQUEST-BYTES. Returns (target-sym-or-error response-bytes)."
  (let ((s (%duplex request-bytes)))
    (handler-case (list :ok (ws-server-handshake s) (duplex-out s))
      (ws-error (e) (list :error (ws-error-message e) (duplex-out s))))))

(defun %canned-get (&rest extra-headers)
  (%octets
   (with-output-to-string (s)
     (format s "GET /h3 HTTP/1.1~C~C" #\Return #\Linefeed)
     (format s "Host: 127.0.0.1:18823~C~C" #\Return #\Linefeed)
     (format s "Upgrade: websocket~C~C" #\Return #\Linefeed)
     (format s "Connection: Upgrade~C~C" #\Return #\Linefeed)
     (format s "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==~C~C" #\Return #\Linefeed)
     (unless (assoc "Sec-WebSocket-Version" extra-headers :test #'string=)
       (format s "Sec-WebSocket-Version: 13~C~C" #\Return #\Linefeed))
     (dolist (h extra-headers)
       (format s "~a: ~a~C~C" (car h) (cdr h) #\Return #\Linefeed))
     (format s "~C~C" #\Return #\Linefeed))))

(fiveam:test ws-handshake-server-accept
  (destructuring-bind (status target response) (%server-handshake (%canned-get))
    (fiveam:is (eq status :ok))
    (fiveam:is (equal target "/h3"))
    (let ((text (flexi-streams:octets-to-string response :external-format :latin-1)))
      (fiveam:is (search "101 Switching Protocols" text))
      (fiveam:is (search "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" text)))))

(fiveam:test ws-handshake-server-rejects
  (flet ((status-of (bytes)
           (let ((r (%server-handshake bytes)))
             (values (first r)
                     (flexi-streams:octets-to-string (third r) :external-format :latin-1)))))
    ;; No Upgrade header -> 400.
    (multiple-value-bind (st resp)
        (status-of (%octets (with-output-to-string (s)
                              (format s "GET /h3 HTTP/1.1~C~C" #\Return #\Linefeed)
                              (format s "Host: x~C~C" #\Return #\Linefeed)
                              (format s "~C~C" #\Return #\Linefeed))))
      (fiveam:is (eq st :error))
      (fiveam:is (search "400 " resp)))
    ;; Wrong version -> 426 with upgrade hint.
    (multiple-value-bind (st resp)
        (status-of (%canned-get '("Sec-WebSocket-Version" . "12")))
      (fiveam:is (eq st :error))
      (fiveam:is (search "426 " resp))
      (fiveam:is (search "Sec-WebSocket-Version: 13" resp)))
    ;; Wrong method -> 405.
    (multiple-value-bind (st resp)
        (status-of (%octets (with-output-to-string (s)
                              (format s "POST /h3 HTTP/1.1~C~C" #\Return #\Linefeed)
                              (format s "Host: x~C~C" #\Return #\Linefeed)
                              (format s "~C~C" #\Return #\Linefeed))))
      (fiveam:is (eq st :error))
      (fiveam:is (search "405 " resp)))))

;;; ---- client handshake ----

(defun %client-handshake (response-bytes)
  "Run WS-CLIENT-HANDSHAKE against canned RESPONSE-BYTES on a duplex
   stream. Returns (target-or-error request-bytes)."
  (let ((s (%duplex response-bytes)))
    (handler-case (list :ok (ws-client-handshake s "127.0.0.1" 18823 "/h3")
                        (duplex-out s))
      (ws-error (e) (list :error (ws-error-message e) (duplex-out s))))))

(defun %canned-101 (&optional (accept "bogus-accept-value"))
  (%octets
   (with-output-to-string (s)
     (format s "HTTP/1.1 101 Switching Protocols~C~C" #\Return #\Linefeed)
     (format s "Upgrade: websocket~C~C" #\Return #\Linefeed)
     (format s "Connection: Upgrade~C~C" #\Return #\Linefeed)
     (format s "Sec-WebSocket-Accept: ~a~C~C" accept #\Return #\Linefeed)
     (format s "~C~C" #\Return #\Linefeed))))

(fiveam:test ws-handshake-client-shape
  "Client request carries the right headers; a bad accept fails."
  (destructuring-bind (status target request)
      (%client-handshake (%canned-101))
    (declare (ignore target))
    (fiveam:is (eq status :error))
    (let ((text (flexi-streams:octets-to-string request :external-format :latin-1)))
      (fiveam:is (search "Upgrade: websocket" text))
      (fiveam:is (search "Sec-WebSocket-Version: 13" text))
      (fiveam:is (search "Sec-WebSocket-Key: " text)))))

;;; ---- loopback transport pair ----

(defvar *ws-test-port* 18823
  "Fixed loopback port for WS integration tests.")

(defun %with-ws-pair (thunk)
  "Call THUNK with (server-transport client-transport) connected over
   127.0.0.1:*WS-TEST-PORT*. Cleans up both ends afterwards."
  (let ((listener (ws-listen :host "127.0.0.1" :port *ws-test-port*))
        server client)
    (unwind-protect
         (let ((accept-thread
                 (bt:make-thread (lambda () (setf server (ws-accept listener)))
                                 :name "hunchen3/ws-test-accept")))
           (setf client (ws-connect "127.0.0.1" *ws-test-port* :path "/h3"))
           (bt:join-thread accept-thread)
           (funcall thunk server client))
      (ignore-errors (ws-transport-close server))
      (ignore-errors (ws-transport-close client))
      (ignore-errors (ws-listener-close listener)))))

(fiveam:test ws-transport-loopback
  (labels ((send (tr sid bytes &key end (dir :c2s))
             (transport-send tr sid bytes :end end :direction dir))
           (recv (tr sid dir)
             (transport-recv tr sid :direction dir)))
    (%with-ws-pair
     (lambda (server client)
       ;; Client opens stream 0, sends two messages, ends.
       (let ((sid (transport-open-stream client)))
         (fiveam:is (= sid 0))
         (send client sid (%octets "hello ") :end nil)
         (send client sid (%octets "world") :end t)
         ;; Server accepts the stream and reads both messages.
         (fiveam:is (= (transport-accept server) 0))
         (multiple-value-bind (b1 e1) (recv server 0 :c2s)
           (fiveam:is (equalp b1 (%octets "hello ")))
           (fiveam:is-false e1))
         (multiple-value-bind (b2 e2) (recv server 0 :c2s)
           (fiveam:is (equalp b2 (%octets "world")))
           (fiveam:is-true e2))
         ;; Server replies on the same stream; client reads it back.
         (send server sid (%octets "ack") :end t :dir :s2c)
         (multiple-value-bind (b3 e3) (recv client sid :s2c)
           (fiveam:is (equalp b3 (%octets "ack")))
           (fiveam:is-true e3)))))))

(fiveam:test ws-transport-big-message
  "A 200 KB message survives fragmentation + reassembly."
  (%with-ws-pair
   (lambda (server client)
     (let ((sid (transport-open-stream client))
           (big (make-array 200000 :element-type '(unsigned-byte 8)
                                      :initial-element 77)))
       (transport-send client sid big :end t)
       (fiveam:is (= (transport-accept server) sid))
       (multiple-value-bind (got end-p)
           (transport-recv server sid :direction :c2s)
         (fiveam:is-true end-p)
         (fiveam:is (= (length got) 200000))
         (fiveam:is (every (lambda (b) (= b 77)) got)))))))

(fiveam:test ws-transport-roles
  "Only the client opens streams; only the server accepts them."
  (%with-ws-pair
   (lambda (server client)
     (fiveam:signals ws-error (transport-open-stream server))
     (fiveam:signals ws-error (transport-accept client)))))

;;; ---- H3 end to end over WebSocket ----

(hunchentoot:define-easy-handler (ws-test-hello :uri "/ws-h3-hello") ()
  (setf (hunchentoot:content-type*) "text/plain")
  "ws-h3-ok")

(defun %with-h1-acceptor (thunk &key (port 18081))
  (let ((acc (make-instance 'hunchentoot:easy-acceptor
                            :port port :address "127.0.0.1")))
    (hunchentoot:start acc)
    (unwind-protect (funcall thunk acc)
      (hunchentoot:stop acc))))

(fiveam:test ws-h3-end-to-end
  "Full H3 GET through serve-h3-ws + a real Hunchentoot pipeline."
  (%with-h1-acceptor
   (lambda (acc)
     (let ((listener (ws-listen :host "127.0.0.1" :port *ws-test-port*)))
       (unwind-protect
            (let ((serve-thread
                    (bt:make-thread
                     (lambda () (serve-h3-ws acc listener :count 1))
                     :name "hunchen3/ws-test-serve")))
              (unwind-protect
                   (let ((client (ws-connect "127.0.0.1" *ws-test-port*
                                             :path "/h3")))
                     (unwind-protect
                          (multiple-value-bind (status headers body)
                              (h3-ws-get client "example.com" "/ws-h3-hello")
                            (fiveam:is (equal status "200"))
                            (fiveam:is (equal (cdr (assoc ":status" headers
                                                          :test #'string=))
                                              "200"))
                            (fiveam:is (equalp body (%octets "ws-h3-ok"))))
                       (ws-transport-close client)))
                (bt:join-thread serve-thread)))
         (ws-listener-close listener))))))

(defclass ws-test-acceptor (ws-acceptor-mixin hunchentoot:easy-acceptor)
  ()
  (:documentation "Concrete acceptor for the mixin smoke test."))

(fiveam:test ws-close-handshake
  "Orderly close: the initiator's close waits for the echo (fast, not
   at the timeout), both sides agree on sent/peer flags, and repeat
   closes are no-ops."
  (let ((listener (ws-listen :host "127.0.0.1" :port 0))
        server client)
    (unwind-protect
         (let ((accept-thread
                 (bt:make-thread (lambda () (setf server (ws-accept listener)))
                                 :name "hunchen3/ws-test-close-accept")))
           (setf client (ws-connect "127.0.0.1"
                                      (ws-listener-port listener) :path "/h3"))
           (bt:join-thread accept-thread)
           ;; One live exchange first.
           (let ((sid (transport-open-stream client)))
             (transport-send client sid (%octets "hi") :end t)
             (fiveam:is (= (transport-accept server) sid))
             (multiple-value-bind (b e)
                 (transport-recv server sid :direction :c2s)
               (fiveam:is (equalp b (%octets "hi")))
               (fiveam:is-true e)))
           ;; Close the client: must return on the echo, well before
           ;; the give-up timeout.
           (let ((t0 (get-internal-real-time)))
             (ws-transport-close client)
             (let ((dt (/ (- (get-internal-real-time) t0)
                          internal-time-units-per-second)))
               (fiveam:is (< dt *ws-close-wait*))))
           ;; Both sides agree: close sent and peer close observed.
           (fiveam:is-true (wsc-sent-close (ws-conn client)))
           (fiveam:is-true (wsc-peer-closed (ws-conn client)))
           (fiveam:is-true (wsc-sent-close (ws-conn server)))
           (fiveam:is-true (wsc-peer-closed (ws-conn server)))
           ;; Server side is already fully closed; closing again (twice)
           ;; is an instant no-op.
           (ws-transport-close server)
           (ws-transport-close server)
           (ws-transport-close client)
           (fiveam:is-true (ws-closed server))
           (fiveam:is-true (ws-closed client)))
      (ignore-errors (ws-listener-close listener)))))

(fiveam:test ws-mixin-smoke
  "The ws-acceptor-mixin serves H3 over its own WS listener (ephemeral
   port read back via WS-LISTENER-PORT) and stops cleanly."
  (let ((acc (make-instance 'ws-test-acceptor
                            :port 18082 :address "127.0.0.1"
                            :ws-host "127.0.0.1" :ws-port 0)))
    (hunchentoot:start acc)
    (unwind-protect
         (let ((ws-port (ws-listener-port (ws-listener acc))))
           (fiveam:is (plusp ws-port))
           (fiveam:is (plusp (ws-port acc)))
           (let ((client (ws-connect "127.0.0.1" ws-port :path "/h3")))
             (unwind-protect
                  (multiple-value-bind (status headers body)
                      (h3-ws-get client "example.com" "/ws-h3-hello")
                    (fiveam:is (equal status "200"))
                    (fiveam:is (equal (cdr (assoc ":status" headers
                                                  :test #'string=))
                                      "200"))
                    (fiveam:is (equalp body (%octets "ws-h3-ok"))))
               (ws-transport-close client))))
      (hunchentoot:stop acc))
    (fiveam:is-false (ws-listener acc))))

(defun run-ws-tests ()
  "Run the WebSocket suite. Returns T when all tests pass."
  (fiveam:run! :hunchen3-ws))
