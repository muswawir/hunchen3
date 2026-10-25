;;; quic-routing-test.lisp — regression tests for the server's packet routing.
;;;
;;; Covers the one-paren bug in QUIC-LISTENER-HANDLE that nested the
;;; short-header branch inside the long-header LET, so every 1-RTT
;;; (short-header) datagram fell through to NIL and no post-handshake
;;; packet — ACK, STREAM, or anything else — was ever processed. The
;;; handshake itself still completed (Initials take a separate path),
;;; which made the failure silent: connections were "ready" but dead.
;;;
;;; The test routes a synthetic short-header datagram through the real
;;; listener path with no sockets involved: deterministic and fast.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-quic-routing
    :description "QUIC listener datagram routing.")

(fiveam:in-suite :hunchen3-quic-routing)

(defun %call-with-deliver-capture (thunk)
  "Run THUNK with QUIC-LISTENER-DELIVER replaced by a recorder.
Returns the list of (conn bytes-length) deliveries seen."
  (let ((seen nil)
        (orig (symbol-function 'quic-listener-deliver)))
    (unwind-protect
         (progn
           (setf (symbol-function 'quic-listener-deliver)
                 (lambda (l conn bytes)
                   (declare (ignore l))
                   (push (list conn (length bytes)) seen)))
           (funcall thunk)
           (nreverse seen))
      (setf (symbol-function 'quic-listener-deliver) orig))))

(fiveam:test short-header-routes-to-conn
  "A short-header datagram whose CID matches a known conn is delivered."
  (let* ((scid (quic-random-cid))
         (l (make-quic-listener :host "127.0.0.1" :port 1))
         (conn (quic-new-conn :server nil "127.0.0.1" 9999
                              (quic-random-cid) (copy-seq scid)))
         (pkt (concatenate '(simple-array (unsigned-byte 8) (*))
                           (vector #x41) (copy-seq scid)
                           (vector 0 0 1 2 3 4))))
    (setf (gethash (copy-seq scid) (quic-listener-conns l)) conn)
    (let ((seen (%call-with-deliver-capture
                 (lambda ()
                   (quic-listener-handle l pkt "127.0.0.1" 9999)))))
      (fiveam:is (= 1 (length seen)))
      (fiveam:is (eq conn (caar seen)))
      (fiveam:is (= (length pkt) (second (first seen)))))))

(fiveam:test short-header-unknown-cid-dropped
  "A short-header datagram for an unknown CID is silently dropped."
  (let* ((l (make-quic-listener :host "127.0.0.1" :port 1))
         (pkt (concatenate '(simple-array (unsigned-byte 8) (*))
                           (vector #x41) (quic-random-cid)
                           (vector 0 0 1 2 3 4))))
    (let ((seen (%call-with-deliver-capture
                 (lambda ()
                   (quic-listener-handle l pkt "127.0.0.1" 9999)))))
      (fiveam:is (null seen)))))

(defun run-quic-routing-tests ()
  "Run the QUIC routing suite. Returns T when all tests pass."
  (fiveam:run! :hunchen3-quic-routing))
