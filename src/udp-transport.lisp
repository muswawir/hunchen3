;;; udp-transport.lisp — H3 transport over real UDP datagrams (usocket).
;;;
;;; Nothing was ever wrong with usocket: it speaks UDP datagrams fine
;;; (:protocol :datagram, socket-send / socket-receive). What it does
;;; NOT give you is QUIC — the TLS 1.3 handshake, connection state
;;; machine, loss recovery, congestion control. This file is honest
;;; about that split:
;;;
;;;  - UDP bearer: real datagrams on a real socket, implemented here
;;;    against the transport-* generic protocol from h3.lisp. H3 frames
;;;    + QPACK run on top unmodified; watch it on the wire with
;;;    tcpdump -i lo udp port 4433.
;;;  - QUIC session semantics: NOT implemented. No TLS handshake, no
;;;    packet-number spaces, no retransmission. Datagrams are assumed
;;;    to arrive whole and in order (true on loopback; not guaranteed
;;;    elsewhere). quic.lisp's Initial-packet crypto is the next layer
;;;    to apply to these datagrams.
;;;
;;; Wire format per datagram:
;;;   quic-varint(stream-id) || flags-byte || payload-chunk
;;; flags bit 0 = END (last chunk of a transport-send with :end t)
;;; flags bit 1 = MORE (more fragments of this send follow)
;;; Each transport-send call is fragmented into <= 32 KiB datagrams;
;;; recv reassembles fragments until MORE=0 and delivers whole messages
;;; with the END flag of the final fragment — so the generic-protocol
;;; contract "bytes in, bytes out" holds.
(in-package #:hunchen3)

(defconstant +udp-chunk-size+ 32768
  "Max payload bytes per datagram. Well under the 65507 UDP limit.")

(defconstant +udp-flag-end+ 1)
(defconstant +udp-flag-more+ 2)

(defstruct (udp-stream (:conc-name us-))
  (id 0) (lock) (cv)
  (inbox nil)      ; completed messages: list of (bytes . end-p)
  (ended nil)
  (frags nil)      ; pending fragment chunks (list of vectors, pushed)
  (frag-len 0)
  (peer-host nil)  ; server side: where replies go
  (peer-port nil))

(defclass udp-transport ()
  ((socket :initarg :socket :reader udp-socket)
   (role :initarg :role :reader udp-role) ; :server or :client
   (peer-host :initarg :peer-host :initform nil :reader udp-peer-host)
   (peer-port :initarg :peer-port :initform nil :reader udp-peer-port)
   (streams :initform (make-hash-table) :reader udp-streams)
   (lock :initform (bt:make-lock "udp") :reader udp-lock)
   (pending :initform nil :accessor udp-pending)
   (pending-cv :initform (bt:make-condition-variable)
               :reader udp-pending-cv)
   (next-id :initform 0 :accessor udp-next-id)
   (receiver :initform nil :accessor udp-receiver)
   (closed :initform nil :accessor udp-closed))
  (:documentation "H3 transport over a UDP datagram socket. :SERVER binds
a local port and replies to recorded peers; :CLIENT talks to one peer.
Even stream ids are client-initiated, as in pipe-transport."))

(defun make-udp-server (&key (host "127.0.0.1") (port 4433))
  "Bind a UDP socket for serving H3. HOST is the local interface."
  (make-instance 'udp-transport :role :server
                 :socket (usocket:socket-connect
                          nil nil :protocol :datagram
                          :element-type '(unsigned-byte 8)
                          :local-host host :local-port port)))

(defun make-udp-client (host port)
  "Make a UDP transport talking to the server at HOST:PORT."
  (make-instance 'udp-transport :role :client
                 :peer-host host :peer-port port
                 :socket (usocket:socket-connect
                          host port :protocol :datagram
                          :element-type '(unsigned-byte 8))))

(defun udp-transport-close (transport)
  "Shut down TRANSPORT: wake blocked readers/acceptors, close socket."
  (bt:with-lock-held ((udp-lock transport))
    (setf (udp-closed transport) t)
    (maphash (lambda (id s)
               (declare (ignore id))
               (bt:with-lock-held ((us-lock s))
                 (setf (us-ended s) t)
                 (bt:condition-notify (us-cv s))))
             (udp-streams transport))
    (bt:condition-notify (udp-pending-cv transport)))
  (ignore-errors (usocket:socket-close (udp-socket transport))))

(defun %udp-ensure-stream (transport id)
  "Lock-free: caller must hold TRANSPORT's lock."
  (with-slots (streams) transport
    (or (gethash id streams)
        (let ((s (make-udp-stream :id id :lock (bt:make-lock "us")
                                  :cv (bt:make-condition-variable))))
          (setf (gethash id streams) s)
          s))))

(defun udp-ensure-stream (transport id)
  (bt:with-lock-held ((udp-lock transport))
    (%udp-ensure-stream transport id)))

(defun udp-start-receiver (transport)
  "Start the background demux thread once."
  (bt:with-lock-held ((udp-lock transport))
    (unless (udp-receiver transport)
      (setf (udp-receiver transport)
            (bt:make-thread (lambda () (udp-receive-loop transport))
                            :name "hunchen3/udp-rx")))))

(defun udp-deliver-chunk (transport sid chunk more-p end-p host port)
  "Append CHUNK to SID's reassembly; complete the message if !MORE-P."
  (bt:with-lock-held ((udp-lock transport))
    (let ((s (%udp-ensure-stream transport sid)))
      (when (and (eq (udp-role transport) :server)
                 (null (us-peer-host s)))
        (setf (us-peer-host s) host (us-peer-port s) port)
        (setf (udp-pending transport)
              (nconc (udp-pending transport) (list sid)))
        (bt:condition-notify (udp-pending-cv transport)))
      (bt:with-lock-held ((us-lock s))
        (if more-p
            (progn (push chunk (us-frags s))
                   (incf (us-frag-len s) (length chunk)))
            (let ((msg (if (us-frags s)
                           (let ((out (make-array
                                       (+ (us-frag-len s) (length chunk))
                                       :element-type '(unsigned-byte 8)))
                                 (pos 0))
                             (dolist (f (nreverse (us-frags s)))
                               (replace out f :start1 pos)
                               (incf pos (length f)))
                             (replace out chunk :start1 pos)
                             (setf (us-frags s) nil (us-frag-len s) 0)
                             out)
                           chunk)))
              (setf (us-inbox s) (nconc (us-inbox s) (list (cons msg end-p))))
              (when end-p (setf (us-ended s) t))
              (bt:condition-notify (us-cv s))))))))

(defun udp-receive-loop (transport)
  "Background thread: recv datagrams, demux by stream id.
   Polls with a short timeout instead of blocking forever in
   SOCKET-RECEIVE: closing a socket from another thread does not
   reliably wake a blocked recvfrom, so the old loop could linger
   as a zombie thread after UDP-TRANSPORT-CLOSE (and, with fd/port
   reuse, steal the next transport's first datagrams)."
  (let ((buf (make-array 65535 :element-type '(unsigned-byte 8))))
    (loop
      (when (udp-closed transport) (return))
      (handler-case
          (when (usocket:wait-for-input (udp-socket transport)
                                        :timeout 0.2 :ready-only t)
            (multiple-value-bind (rbuf len host port)
                (usocket:socket-receive (udp-socket transport) buf 65535)
            (declare (ignore rbuf))
            (when (plusp len)
              (multiple-value-bind (sid p1)
                  (quic-varint-decode buf)
                (when (< len (+ p1 1))
                  (format *error-output* "hunchen3 udp runt datagram~%")
                  (return))
                (let* ((flags (aref buf p1))
                       (payload (subseq buf (1+ p1) len)))
                  (udp-deliver-chunk transport sid payload
                                     (logbitp 1 flags) (logbitp 0 flags)
                                     host port))))))
        (error ()
          (unless (udp-closed transport)
            (format *error-output* "hunchen3 udp receive error~%"))
          (return))))))

(defun udp-require-direction (transport direction want why)
  (unless (eq direction want)
    (error "udp-transport ~a: ~a must use direction ~a, got ~a"
           (udp-role transport) why want direction)))

(defmethod transport-open-stream ((transport udp-transport))
  (unless (eq (udp-role transport) :client)
    (error "udp-transport: only the client opens streams"))
  (udp-start-receiver transport)
  (bt:with-lock-held ((udp-lock transport))
    (let ((id (udp-next-id transport)))
      (incf (udp-next-id transport) 4)
      (%udp-ensure-stream transport id)
      id)))

(defmethod transport-send ((transport udp-transport) stream-id bytes
                           &key end (direction :c2s))
  (udp-start-receiver transport)
  (udp-require-direction transport direction
                         (if (eq (udp-role transport) :server) :s2c :c2s)
                         "send")
  (let* ((s (udp-ensure-stream transport stream-id))
         (sock (udp-socket transport))
         (host (if (eq (udp-role transport) :client)
                   (udp-peer-host transport)
                   (bt:with-lock-held ((us-lock s)) (us-peer-host s))))
         (port (if (eq (udp-role transport) :client)
                   (udp-peer-port transport)
                   (bt:with-lock-held ((us-lock s)) (us-peer-port s)))))
    (unless (and host port)
      (error "udp-transport: no peer recorded for stream ~a" stream-id))
    (let* ((len (length bytes))
           (nchunks (max 1 (ceiling len +udp-chunk-size+))))
      (loop for i below nchunks do
        (let* ((off (* i +udp-chunk-size+))
               (chunk (subseq bytes off (min len (+ off +udp-chunk-size+))))
               (last-p (= i (1- nchunks)))
               (flags (logior (if (and last-p end)
                                  +udp-flag-end+ 0)
                              (if last-p 0 +udp-flag-more+)))
               (hdr (quic-varint-encode stream-id))
               (dgram (concatenate '(simple-array (unsigned-byte 8) (*))
                                    hdr (vector flags) chunk)))
          (usocket:socket-send sock dgram (length dgram)
                               :host host :port port))))))

(defmethod transport-accept ((transport udp-transport))
  (unless (eq (udp-role transport) :server)
    (error "udp-transport: only the server accepts streams"))
  (udp-start-receiver transport)
  (bt:with-lock-held ((udp-lock transport))
    (loop while (and (null (udp-pending transport))
                     (not (udp-closed transport))) do
      (bt:condition-wait (udp-pending-cv transport) (udp-lock transport)))
    (when (udp-closed transport)
      (error "udp-transport: closed"))
    (pop (udp-pending transport))))

(defmethod transport-recv ((transport udp-transport) stream-id
                           &key (direction :c2s))
  (udp-start-receiver transport)
  (udp-require-direction transport direction
                         (if (eq (udp-role transport) :server) :c2s :s2c)
                         "recv")
  (let ((s (udp-ensure-stream transport stream-id)))
    (bt:with-lock-held ((us-lock s))
      (let ((item (loop (cond ((us-inbox s) (return (pop (us-inbox s))))
                              ((us-ended s) (return nil))
                              (t (bt:condition-wait (us-cv s)
                                                    (us-lock s)))))))
        (if (null item)
            (values #() t)
            (values (car item) (cdr item)))))))
