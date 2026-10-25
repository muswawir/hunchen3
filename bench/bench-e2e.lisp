;;; bench-e2e.lisp — end-to-end request benchmarks: H/1 baseline vs
;;; H2, H3-over-WebSocket, H3-over-UDP on the same app/handler.
;;; Run: sbcl --non-interactive --load bench/bench-e2e.lisp
;;; Every backend serves the same 8-byte body from the same
;;; easy-handler; only the wire stack differs. Reports best-of-3
;;; req/s and us/op for sequential and concurrent modes.
(in-package #:cl-user)
(ql:quickload :hunchen3 :silent t)
(defpackage #:hunchen3-e2e (:use #:cl #:hunchen3))
(in-package #:hunchen3-e2e)

(defparameter *req-count-sequential* 400)
(defparameter *req-concurrency* 8)
(defparameter *req-count-per-conn* 50) ; concurrent total = 8*50 = 400
(defparameter *expected-body*
  (coerce (map 'list #'char-code "bench-ok") '(vector (unsigned-byte 8))))

(hunchentoot:define-easy-handler (bench-hello :uri "/bench") ()
  (setf (hunchentoot:content-type*) "text/plain")
  "bench-ok")

(defun run-timed (label total-reqs thunk &key (repeat 3))
  "Call THUNK (a function of one arg: request count) once untimed as
   warmup, then REPEAT timed runs; report the best."
  (funcall thunk (max 1 (floor total-reqs 10)))
  (sb-ext:gc :full t)
  (let ((best nil))
    (dotimes (r repeat)
      (sb-ext:gc :full t)
      (let ((t0 (get-internal-real-time)))
        (funcall thunk total-reqs)
        (let* ((dt (/ (- (get-internal-real-time) t0)
                      internal-time-units-per-second))
               (rps (if (zerop dt) 0.0 (/ total-reqs dt))))
          (when (or (null best) (> rps (car best)))
            (setf best (list rps dt))))))
    (format t "~&~A | reqs=~D best=~,1F req/s | us/op=~,1F~%"
            label total-reqs (first best)
            (* 1e6 (/ (second best) total-reqs)))
    (first best)))

;;; ---------- raw HTTP/1.1 keep-alive client ----------

(defun sock-read-exactly (stream n)
  (let ((buf (make-array n :element-type '(unsigned-byte 8)))
        (pos 0))
    (declare (type fixnum pos))
    (loop while (< pos n) do
      (let ((got (read-sequence buf stream :start pos)))
        (when (zerop got) (error "h1: connection closed mid-body"))
        (incf pos got)))
    buf))

(defun h1-read-response (stream expected-body)
  "Read one HTTP/1.1 response off a keep-alive STREAM.
   Returns the integer status code; signals on EOF/mismatch."
  (let ((head (make-array 512 :element-type '(unsigned-byte 8)
                               :adjustable t :fill-pointer 0))
        (one (make-array 1 :element-type '(unsigned-byte 8))))
    ;; Header block is tiny; per-byte read until CRLFCRLF.
    (loop
      (when (zerop (read-sequence one stream))
        (error "h1: EOF in headers"))
      (vector-push-extend (aref one 0) head)
      (let ((m (fill-pointer head)))
        (when (and (>= m 4)
                   (= (aref head (- m 4)) 13) (= (aref head (- m 3)) 10)
                   (= (aref head (- m 2)) 13) (= (aref head (- m 1)) 10))
          (return))))
    (let* ((text (flexi-streams:octets-to-string head :external-format :latin-1))
           (status (parse-integer (subseq text 9 12)))
           (cl-pos (search "Content-Length:" text :test #'char-equal)))
      (unless cl-pos (error "h1: no Content-Length in response"))
      (let* ((vs (+ cl-pos (length "Content-Length:")))
             (ve (position #\Return text :start vs))
             (len (parse-integer (string-trim '(#\Space #\Tab #\Return #\Linefeed)
                                             (subseq text vs ve)))))
        (assert (= status 200) () "h1: expected 200, got ~A" status)
        (let ((body (sock-read-exactly stream len)))
          (assert (equalp body expected-body) ()
                  "h1: body mismatch")
          (values status body))))))

(defun h1-request-bytes (host port path)
  (flexi-streams:string-to-octets
   (format nil "GET ~A HTTP/1.1~C~CHost: ~A:~A~C~CConnection: keep-alive~C~C~C~C"
           path #\Return #\Linefeed host port
           #\Return #\Linefeed #\Return #\Linefeed #\Return #\Linefeed)
   :external-format :latin-1))

(defun h1-run-sequential (host port n path expected)
  (let ((sock (usocket:socket-connect host port :element-type '(unsigned-byte 8))))
    (unwind-protect
         (let ((stream (usocket:socket-stream sock))
               (req (h1-request-bytes host port path)))
           (dotimes (i n)
             (write-sequence req stream)
             (finish-output stream)
             (h1-read-response stream expected)))
      (ignore-errors (usocket:socket-close sock)))))

(defun h1-run-concurrent (host port nthreads per-thread path expected)
  (let ((threads
          (loop repeat nthreads
                collect (bt:make-thread
                         (lambda () (h1-run-sequential host port per-thread path expected))
                         :name "hunchen3/e2e-h1"))))
    (dolist (th threads) (bt:join-thread th))))

(defclass bench-h2-acceptor (hunchen3::h2c-acceptor hunchentoot:easy-acceptor)
  ()
  (:documentation "h2c acceptor with easy-handler dispatch (the raw
h2c-acceptor inherits the base acceptor's 404 dispatcher)."))

;;; ---------- raw HTTP/2 prior-knowledge client ----------

(defparameter +h2-empty-payload+ (make-array 0 :element-type '(unsigned-byte 8))
  "Shared empty payload for acknowledgement frames (never mutated).")

(defun h2-write-frame (stream type flags sid &optional (payload +h2-empty-payload+))
  (write-frame (hunchen3::make-frame :type type :flags flags
                                     :stream-id sid
                                     :payload payload)
               stream)
  (finish-output stream))

(defun h2-read-frame* (stream)
  "Read frame from stream, returning NIL on clean EOF."
  (read-frame stream))

(defun h2-handshake (stream)
  "Send preface+SETTINGS, consume server frames until its SETTINGS is
   acked. Returns nothing; signals on GOAWAY."
  (write-sequence hunchen3::+client-preface+ stream)
  (h2-write-frame stream hunchen3::+frame-settings+ 0 0 +h2-empty-payload+)
  (finish-output stream)
  (loop named handshake do
    (let ((f (h2-read-frame* stream)))
      (unless f (error "h2: EOF during handshake"))
      (cond ((= (frame-type f) hunchen3::+frame-settings+)
             (unless (logbitp 0 (frame-flags f))
               (h2-write-frame stream hunchen3::+frame-settings+
                               hunchen3::+flag-ack+ 0))
             (return-from h2-handshake (values)))
            ((= (frame-type f) hunchen3::+frame-window-update+) nil)
            ((= (frame-type f) hunchen3::+frame-ping+)
             (h2-write-frame stream hunchen3::+frame-ping+
                             hunchen3::+flag-ack+
                             (frame-stream-id f)
                             (frame-payload f)))
            ((= (frame-type f) hunchen3::+frame-goaway+)
             (error "h2: GOAWAY during handshake"))))))

(defun h2-request-headers (authority path)
  (hpack-encode `((":method" . "GET") (":path" . ,path)
                  (":scheme" . "http") (":authority" . ,authority))))

(defun h2-do-get (stream authority path expected-body stream-id
                  &optional (decode-ctx (make-hpack-context)))
  "One GET on STREAM-ID. DECODE-CTX must persist for the life of the
   connection: the server encoder indexes into the dynamic table,
   so a fresh decoder per response fails on index 62+."
  (h2-write-frame stream hunchen3::+frame-headers+
                  (logior hunchen3::+flag-end-headers+
                          hunchen3::+flag-end-stream+)
                  stream-id
                  (h2-request-headers authority path))
  (let ((chunks nil))
    (loop named resp do
      (let ((f (h2-read-frame* stream)))
        (unless f (error "h2: EOF waiting response on stream ~D" stream-id))
        (cond
          ((= (frame-type f) hunchen3::+frame-settings+)
           (unless (logbitp 0 (frame-flags f))
             (h2-write-frame stream hunchen3::+frame-settings+
                             hunchen3::+flag-ack+ 0)))
          ((= (frame-type f) hunchen3::+frame-ping+)
           (h2-write-frame stream hunchen3::+frame-ping+
                           hunchen3::+flag-ack+
                           (frame-stream-id f)
                           (frame-payload f)))
          ((= (frame-type f) hunchen3::+frame-window-update+) nil)
          ((and (member (frame-type f)
                        (list hunchen3::+frame-headers+
                              hunchen3::+frame-data+))
                (= (frame-stream-id f) stream-id))
           (when (= (frame-type f) hunchen3::+frame-headers+)
             (let ((hs (hpack-decode (frame-payload f) decode-ctx)))
               (assert (equal (cdr (assoc ":status" hs :test #'string=)) "200"))))
           (when (= (frame-type f) hunchen3::+frame-data+)
             (push (frame-payload f) chunks)))
          ((= (frame-type f) hunchen3::+frame-goaway+)
           (error "h2: GOAWAY mid-response")))
        (when (and (member (frame-type f)
                           (list hunchen3::+frame-headers+
                                 hunchen3::+frame-data+))
                   (= (frame-stream-id f) stream-id)
                   (logbitp 0 (frame-flags f)))
          (return-from h2-do-get
            (let ((body (apply #'concatenate
                               (cons '(vector (unsigned-byte 8))
                                     (nreverse chunks)))))
              (assert (equalp body expected-body) ()
                      "h2: body mismatch")
              body)))))))

(defun h2-run-sequential (host port n path expected-body)
  (let ((sock (usocket:socket-connect host port :element-type '(unsigned-byte 8)
                                      :nodelay t)))
    (unwind-protect
         (let ((stream (usocket:socket-stream sock)))
           (h2-handshake stream)
           (let ((authority (format nil "~A:~D" host port))
                 (decode-ctx (make-hpack-context)))
             (loop for i from 0 below n
                   for sid = (+ 1 (* i 2)) do
                     (h2-do-get stream authority path expected-body sid decode-ctx))))
      (ignore-errors (usocket:socket-close sock)))))

(defun h2-run-pipelined (host port nstreams path expected-body)
  "NSTREAMS concurrent streams on ONE connection: all HEADERS first,
   then demultiplex the interleaved responses."
  (let ((sock (usocket:socket-connect host port :element-type '(unsigned-byte 8)
                                      :nodelay t)))
    (unwind-protect
         (let ((stream (usocket:socket-stream sock))
               (authority (format nil "~A:~D" host port))
               (sids (loop for i below nstreams collect (+ 1 (* i 2))))
               (decode-ctx (make-hpack-context))
               (bodies (make-hash-table))
               (done (make-hash-table)))
           (h2-handshake stream)
           (dolist (sid sids)
             (h2-write-frame stream hunchen3::+frame-headers+
                             (logior hunchen3::+flag-end-headers+
                                     hunchen3::+flag-end-stream+)
                             sid
                             (h2-request-headers authority path)))
           (loop while (< (hash-table-count done) nstreams) do
             (let ((f (h2-read-frame* stream)))
               (unless f (error "h2: EOF waiting pipelined responses"))
               (cond
                 ((= (frame-type f) hunchen3::+frame-settings+)
                  (unless (logbitp 0 (frame-flags f))
                    (h2-write-frame stream hunchen3::+frame-settings+
                                    hunchen3::+flag-ack+ 0)))
                 ((= (frame-type f) hunchen3::+frame-ping+)
                  (h2-write-frame stream hunchen3::+frame-ping+
                                  hunchen3::+flag-ack+
                                  (frame-stream-id f)
                                  (frame-payload f)))
                 ((= (frame-type f) hunchen3::+frame-window-update+) nil)
                 ((member (frame-type f)
                          (list hunchen3::+frame-headers+
                                hunchen3::+frame-data+))
                  (let ((sid (frame-stream-id f)))
                    (when (member sid sids)
                      (when (= (frame-type f) hunchen3::+frame-headers+)
                        (let ((hs (hpack-decode (frame-payload f) decode-ctx)))
                          (assert (equal (cdr (assoc ":status" hs :test #'string=)) "200"))))
                      (when (= (frame-type f) hunchen3::+frame-data+)
                        (push (frame-payload f) (gethash sid bodies)))
                      (when (logbitp 0 (frame-flags f))
                        (setf (gethash sid done) t)))))
                 ((= (frame-type f) hunchen3::+frame-goaway+)
                  (error "h2: GOAWAY mid-response")))))
           (maphash (lambda (sid chunks)
                      (declare (ignore sid))
                      (let ((body (apply #'concatenate
                                         (cons '(vector (unsigned-byte 8))
                                               (nreverse chunks)))))
                        (assert (equalp body expected-body) ()
                                "h2 pipelined: body mismatch")))
                    bodies))
      (ignore-errors (usocket:socket-close sock)))))


;;; ---------- H3 over WebSocket ----------

(defclass bench-ws-acceptor (hunchen3:ws-acceptor-mixin hunchentoot:easy-acceptor)
  ())

(defun h3ws-run (nconns per-conn)
  (let ((acc (make-instance 'bench-ws-acceptor
                            :address "127.0.0.1" :port 0
                            :access-log-destination nil
                            :ws-host "127.0.0.1" :ws-port 0)))
    (hunchentoot:start acc)
    (unwind-protect
         (let ((ws-port (hunchen3:ws-port acc))
               (threads nil))
           (assert (plusp ws-port))
           (dotimes (c nconns)
             (push (bt:make-thread
                    (lambda ()
                      (let ((client (hunchen3:ws-connect "127.0.0.1" ws-port :path "/h3")))
                        (unwind-protect
                             (dotimes (i per-conn)
                               (multiple-value-bind (status headers body)
                                   (hunchen3:h3-ws-get client "example.com" "/bench")
                                 (declare (ignore headers))
                                 (assert (equal status "200"))
                                 (assert (equalp body *expected-body*))))
                          (hunchen3:ws-transport-close client))))
                    :name "hunchen3/e2e-h3ws-client")
                   threads))
           (dolist (th threads) (bt:join-thread th)))
      (hunchentoot:stop acc))))

;;; ---------- H3 over UDP ----------

(defun h3udp-run (nclients per-client total-streams)
  (let ((srv (hunchen3:make-udp-server :host "127.0.0.1" :port 0))
        (acc (make-instance 'hunchentoot:easy-acceptor
                            :address "127.0.0.1" :port 0
                            :access-log-destination nil)))
    (hunchentoot:start acc)
    (unwind-protect
         (let ((port (usocket:get-local-port (slot-value srv 'hunchen3::socket))))
           (assert (plusp port))
           (let ((serve-thread
                   (bt:make-thread
                    (lambda () (hunchen3:serve-h3 acc srv :count total-streams))
                    :name "hunchen3/e2e-h3udp-serve"))
                 (threads nil))
             (dotimes (c nclients)
               (push (bt:make-thread
                      (lambda ()
                        (let ((client (hunchen3:make-udp-client "127.0.0.1" port)))
                          (unwind-protect
                               (dotimes (i per-client)
                                 (multiple-value-bind (status headers body)
                                     (hunchen3:h3-client-get client "example.com" "/bench")
                                   (declare (ignore headers))
                                   (assert (equal status "200"))
                                   (assert (equalp body *expected-body*))))
                            (hunchen3:udp-transport-close client))))
                      :name "hunchen3/e2e-h3udp-client")
                     threads))
             (dolist (th threads) (bt:join-thread th))
             (bt:join-thread serve-thread)
             (hunchen3:udp-transport-close srv)))
      (hunchentoot:stop acc))))

(defun h3udp-run-shared (nthreads per-thread)
  "Concurrent mode for UDP: NTHREADS threads share ONE client
   transport. The UDP server demuxes by stream-id only (one peer
   per server transport), so N independent clients would all open
   stream 0 and collide — first peer wins, the rest hang. Sharing
   one transport gives every thread unique stream ids, which is
   the concurrency model this bearer actually offers."
  (let ((srv (hunchen3:make-udp-server :host "127.0.0.1" :port 0))
        (acc (make-instance 'hunchentoot:easy-acceptor
                            :address "127.0.0.1" :port 0
                            :access-log-destination nil)))
    (hunchentoot:start acc)
    (unwind-protect
         (let ((port (usocket:get-local-port (slot-value srv 'hunchen3::socket))))
           (assert (plusp port))
           (let ((serve-thread
                   (bt:make-thread
                    (lambda () (hunchen3:serve-h3 acc srv :count (* nthreads per-thread)))
                    :name "hunchen3/e2e-h3udp-serve"))
                 (client (hunchen3:make-udp-client "127.0.0.1" port))
                 (threads nil))
             (unwind-protect
                  (progn
                    (dotimes (c nthreads)
                      (push (bt:make-thread
                             (lambda ()
                               (dotimes (i per-thread)
                                 (multiple-value-bind (status headers body)
                                     (hunchen3:h3-client-get client "example.com" "/bench")
                                   (declare (ignore headers))
                                   (assert (equal status "200"))
                                   (assert (equalp body *expected-body*)))))
                             :name "hunchen3/e2e-h3udp-client")
                            threads))
                    (dolist (th threads) (bt:join-thread th)))
               (hunchen3:udp-transport-close client))
             (bt:join-thread serve-thread)
             (hunchen3:udp-transport-close srv)))
      (hunchentoot:stop acc))))

;;; ---------- main ----------

(defun bench-h1-sequential (n)
  (let ((acc (make-instance 'hunchentoot:easy-acceptor :address "127.0.0.1" :port 0 :access-log-destination nil)))
    (hunchentoot:start acc)
    (unwind-protect
         (let ((port (hunchentoot:acceptor-port acc)))
           (assert (plusp port))
           (run-timed "h1-sequential" n
                      (lambda (m) (h1-run-sequential "127.0.0.1" port m "/bench" *expected-body*))))
      (hunchentoot:stop acc))))

(defun bench-h1-concurrent (nconns per-conn)
  (let ((acc (make-instance 'hunchentoot:easy-acceptor :address "127.0.0.1" :port 0 :access-log-destination nil)))
    (hunchentoot:start acc)
    (unwind-protect
         (let ((port (hunchentoot:acceptor-port acc)))
           (assert (plusp port))
           (run-timed "h1-concurrent-8" (* nconns per-conn)
                      (lambda (tots)
                        (let ((per (max 1 (floor tots nconns))))
                          (h1-run-concurrent "127.0.0.1" port
                                             nconns per "/bench" *expected-body*)))))
      (hunchentoot:stop acc))))

(defun bench-h2-sequential (n)
  (let ((acc (make-instance 'bench-h2-acceptor :address "127.0.0.1" :port 0 :access-log-destination nil)))
    (hunchentoot:start acc)
    (unwind-protect
         (let ((port (hunchentoot:acceptor-port acc)))
           (assert (plusp port))
           (run-timed "h2-sequential" n
                      (lambda (m) (h2-run-sequential "127.0.0.1" port m "/bench" *expected-body*))))
      (hunchentoot:stop acc))))

(defun bench-h2-concurrent (nst ez)
  (let ((acc (make-instance 'bench-h2-acceptor :address "127.0.0.1" :port 0 :access-log-destination nil)))
    (hunchentoot:start acc)
    (unwind-protect
         (let ((port (hunchentoot:acceptor-port acc)))
           (assert (plusp port))
           (run-timed "h2-concurrent-8streams" (* nst ez)
                      (lambda (tots)
                        (h2-run-pipelined "127.0.0.1" port (max nst tots) "/bench" *expected-body*))))
      (hunchentoot:stop acc))))

(defun bench-h3ws (label nconns per-conn)
  (run-timed label (* nconns per-conn)
             (lambda (tots)
               (let ((per (max 1 (round tots nconns))))
                 (h3ws-run nconns per)))))

(defun bench-h3udp (label nclients per-client)
  (run-timed label (* nclients per-client)
             (lambda (tots)
               (let ((per (max 1 (round tots nclients))))
                 (h3udp-run nclients per (* nclients per))))))

(defun bench-h3udp-concurrent (nthreads per-thread)
  (run-timed "h3-udp-concurrent/8threads-1cli" (* nthreads per-thread)
             (lambda (tots)
               (h3udp-run-shared nthreads
                                 (max 1 (round tots nthreads))))))

(defun run-all ()
  (format t "~&=== hunchen3 end-to-end request benchmarks (SBCL ~A) ===~%" (lisp-implementation-version))
  (format t "taskmaster: ~A~%" (type-of (hunchentoot::acceptor-taskmaster (make-instance 'hunchentoot:easy-acceptor))))
  (bench-h1-sequential *req-count-sequential*)
  (bench-h1-concurrent *req-concurrency* *req-count-per-conn*)
  (bench-h2-sequential *req-count-sequential*)
  (bench-h2-concurrent *req-concurrency* *req-count-per-conn*)
  (bench-h3ws "h3-ws-sequential/1conn" 1 *req-count-sequential*)
  (bench-h3ws "h3-ws-concurrent/8conn" *req-concurrency* *req-count-per-conn*)
  (bench-h3udp "h3-udp-sequential/1cli" 1 *req-count-sequential*)
  (bench-h3udp-concurrent *req-concurrency* *req-count-per-conn*)
  (format t "~&=== done ===~%"))

(run-all)
(sb-ext:exit)
