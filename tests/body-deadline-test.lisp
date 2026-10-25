;;; body-deadline-test.lisp — the request BODY progress deadline.
;;;
;;; The head deadline stops a trickler that never finishes its headers; a
;;; client that sends a complete head and then dribbles the body one byte
;;; at a time is the same attack one level down, and SO_RCVTIMEO cannot fix
;;; it for the same reason (it bounds one recv, so a dribble resets it).
;;;
;;; The bound is on PROGRESS, not total time: every byte moves the deadline
;;; BODY-TIMEOUT seconds out, so a slow-but-moving upload survives while a
;;; stalled body is cut with a 408 that closes the connection. Response
;;; streams (SSE) with no request body are never armed. Off by default.
;;;
;;; Live over 127.0.0.1 ephemeral ports; timing asserts are directional
;;; (a stalled body takes ~the window, a prompt one is instant), never
;;; millisecond pins, so a loaded box cannot flake them.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-body-deadline
    :description "Request-body progress deadline (client_body_timeout).")

(fiveam:in-suite :hunchen3-body-deadline)

(hunchentoot:define-easy-handler (body-probe :uri "/body-probe") ()
  (setf (hunchentoot:content-type*) "text/plain")
  "ok")

(hunchentoot:define-easy-handler (body-echo :uri "/body-echo") ()
  "Read the whole body and answer its length (plain POST only)."
  (setf (hunchentoot:content-type*) "text/plain")
  (let ((data (hunchentoot:raw-post-data :force-binary t)))
    (format nil "~d" (length data))))

(hunchentoot:define-easy-handler (body-sse :uri "/body-sse") ()
  "A long-lived text/event-stream with NO request body: the regression
   that would hurt most is cutting this for being quiet."
  (setf (hunchentoot:content-type*) "text/event-stream")
  (let ((bin (hunchentoot:send-headers)))
    (dotimes (i 4)
      (write-sequence (flexi-streams:string-to-octets
                       (format nil "data: ~d~C~C" i #\Newline #\Newline)
                       :external-format :utf-8)
                      bin)
      (finish-output bin)
      (sleep 1)))
  nil)

;;; ---- helpers ---------------------------------------------------------

(defun %body-read-all (sock &key (timeout 10))
  "Read until EOF or TIMEOUT seconds; returns the string read so far."
  (let ((out (make-string-output-stream))
        (deadline (+ (get-internal-real-time)
                     (* timeout internal-time-units-per-second))))
    (handler-case
        (loop
          (when (>= (get-internal-real-time) deadline) (return))
          (when (usocket:wait-for-input sock :ready-only t :timeout 0.1)
            (let ((b (read-byte (usocket:socket-stream sock) nil :eof)))
              (when (eq b :eof) (return))
              (write-char (code-char b) out))))
      (error () nil))
    (get-output-stream-string out)))

(defun %body-status (raw)
  "HTTP status of a raw response head, or :NO-STATUS."
  (or (ignore-errors (parse-integer raw :start 9 :end 12 :junk-allowed t))
      :no-status))

(defmacro %with-body-acceptor ((acc port) &body body)
  "Run BODY with a live acceptor on an ephemeral loopback port. The start
   is retried once after a second, so a lingering socket cannot flake it."
  `(let ((,acc (make-instance 'hunchen3-server-acceptor :port 0)))
     (unwind-protect
          (progn
            (limits-ensure-watchdog)
            (handler-case (hunchentoot:start ,acc)
              (usocket:address-in-use-error ()
                (sleep 1)
                (hunchentoot:start ,acc)))
            (let ((,port (usocket:get-local-port
                          (hunchentoot::acceptor-listen-socket ,acc))))
              ,@body))
       (ignore-errors (hunchentoot:stop ,acc :soft t))
       (limits-stop-watchdog))))

(defun %body-hostile-config (&key (body-timeout 2) (rate-limit 0) (rate-burst 0))
  "Caps off, loopback NOT exempt (the tests connect from 127.0.0.1), only
   the body deadline (and optionally the rate bucket) binds."
  (limits-configure :enabled t
                    :max-connections 0 :max-per-ip 0
                    :loopback-exempt nil
                    :first-byte-timeout 5 :head-timeout 5
                    :body-timeout body-timeout
                    :rate-limit rate-limit :rate-burst rate-burst))

(defun %body-post (port path octets &key (timeout 10))
  "POST OCTETS (a vector) whole and at once. Returns (values STATUS RAW MS)."
  (let ((sock (usocket:socket-connect "127.0.0.1" port
                                      :element-type '(unsigned-byte 8)))
        (start (get-internal-real-time)))
    (unwind-protect
         (progn
           (hunchentoot::set-timeouts sock timeout timeout)
           (write-sequence
            (flexi-streams:string-to-octets
             (format nil "POST ~a HTTP/1.1~C~CHost: 127.0.0.1~C~CContent-Length: ~d~C~CConnection: close~C~C~C~C"
                     path #\Return #\Newline #\Return #\Newline (length octets)
                     #\Return #\Newline #\Return #\Newline #\Return #\Newline)
             :external-format :ascii)
            (usocket:socket-stream sock))
           (write-sequence octets (usocket:socket-stream sock))
           (finish-output (usocket:socket-stream sock))
           (let ((raw (%body-read-all sock :timeout timeout)))
             (values (%body-status raw) raw
                     (/ (* 1000 (- (get-internal-real-time) start))
                        internal-time-units-per-second))))
      (ignore-errors (usocket:socket-close sock)))))

(defun %body-post-chunked (port path pieces &key (timeout 10))
  "POST PIECES (list of octet vectors) with chunked framing, whole at once."
  (let ((sock (usocket:socket-connect "127.0.0.1" port
                                      :element-type '(unsigned-byte 8)))
        (start (get-internal-real-time)))
    (unwind-protect
         (progn
           (hunchentoot::set-timeouts sock timeout timeout)
           (let ((out (usocket:socket-stream sock)))
             (write-sequence
              (flexi-streams:string-to-octets
               (format nil "POST ~a HTTP/1.1~C~CHost: 127.0.0.1~C~CTransfer-Encoding: chunked~C~CConnection: close~C~C~C~C"
                       path #\Return #\Newline #\Return #\Newline
                       #\Return #\Newline #\Return #\Newline #\Return #\Newline)
               :external-format :ascii)
              out)
             (dolist (p pieces)
               (write-sequence (flexi-streams:string-to-octets
                                (format nil "~x~C~C" (length p) #\Return #\Newline)
                                :external-format :ascii)
                               out)
               (write-sequence p out)
               (write-sequence (flexi-streams:string-to-octets
                                (format nil "~C~C" #\Return #\Newline)
                                :external-format :ascii)
                               out))
             (write-sequence (flexi-streams:string-to-octets
                              (format nil "0~C~C~C~C" #\Return #\Newline #\Return #\Newline)
                              :external-format :ascii)
                             out)
             (finish-output out))
           (let ((raw (%body-read-all sock :timeout timeout)))
             (values (%body-status raw) raw
                     (/ (* 1000 (- (get-internal-real-time) start))
                        internal-time-units-per-second))))
      (ignore-errors (usocket:socket-close sock)))))

(defun %body-dribble (port path total-bytes &key (body-timeout 2) (pace 0.5))
  "Send a POST head plus one byte, then dribble one byte every PACE
   seconds. Returns (values STATUS RAW ELAPSED-S) — the server should cut
   the body at ~BODY-TIMEOUT seconds with a 408."
  (declare (ignore body-timeout))
  (let ((sock (usocket:socket-connect "127.0.0.1" port
                                      :element-type '(unsigned-byte 8)))
        (start (get-internal-real-time)))
    (unwind-protect
         (progn
           (hunchentoot::set-timeouts sock 15 15)
           (write-sequence
            (flexi-streams:string-to-octets
             (format nil "POST ~a HTTP/1.1~C~CHost: 127.0.0.1~C~CContent-Length: ~d~C~CConnection: close~C~C~C~C~C"
                     path #\Return #\Newline #\Return #\Newline total-bytes
                     #\Return #\Newline #\Return #\Newline #\Return #\Newline
                     #\X)
             :external-format :ascii)
            (usocket:socket-stream sock))
           (finish-output (usocket:socket-stream sock))
           ;; Dribble: 1 byte per PACE until the server answers or 12 s pass.
           (loop repeat 24
                 for got = (usocket:wait-for-input sock :ready-only t :timeout pace)
                 when got do (return)
                 do (ignore-errors
                      (write-byte (char-code #\X) (usocket:socket-stream sock))
                      (finish-output (usocket:socket-stream sock))))
           (let* ((raw (%body-read-all sock :timeout 8))
                  (elapsed (/ (- (get-internal-real-time) start)
                              internal-time-units-per-second)))
             (values (%body-status raw) raw elapsed)))
      (ignore-errors (usocket:socket-close sock)))))

(defun %body-get (port path &key (timeout 10))
  "One GET over a fresh connection. Returns (values STATUS RAW MS)."
  (let ((sock (usocket:socket-connect "127.0.0.1" port
                                      :element-type '(unsigned-byte 8)))
        (start (get-internal-real-time)))
    (unwind-protect
         (progn
           (hunchentoot::set-timeouts sock timeout timeout)
           (write-sequence
            (flexi-streams:string-to-octets
             (format nil "GET ~a HTTP/1.1~C~CHost: 127.0.0.1~C~CConnection: close~C~C~C~C"
                     path #\Return #\Newline #\Return #\Newline #\Return #\Newline
                     #\Return #\Newline)
             :external-format :ascii)
            (usocket:socket-stream sock))
           (finish-output (usocket:socket-stream sock))
           (let ((raw (%body-read-all sock :timeout timeout)))
             (values (%body-status raw) raw
                     (/ (* 1000 (- (get-internal-real-time) start))
                        internal-time-units-per-second))))
      (ignore-errors (usocket:socket-close sock)))))

(defun %body-sse-get (port &key (timeout 10))
  "GET /body-sse; returns (values STATUS HEAD EVENTS ELAPSED-S)."
  (let ((sock (usocket:socket-connect "127.0.0.1" port
                                      :element-type '(unsigned-byte 8)))
        (start (get-internal-real-time)))
    (unwind-protect
         (progn
           (hunchentoot::set-timeouts sock timeout timeout)
           (write-sequence
            (flexi-streams:string-to-octets
             (format nil "GET /body-sse HTTP/1.1~C~CHost: 127.0.0.1~C~CConnection: close~C~C~C~C"
                     #\Return #\Newline #\Return #\Newline #\Return #\Newline
                     #\Return #\Newline)
             :external-format :ascii)
            (usocket:socket-stream sock))
           (finish-output (usocket:socket-stream sock))
           (let ((raw (%body-read-all sock :timeout timeout)))
             (values (%body-status raw)
                     (subseq raw 0 (min (length raw) 400))
                     raw
                     (/ (- (get-internal-real-time) start)
                        internal-time-units-per-second))))
      (ignore-errors (usocket:socket-close sock)))))

(defun %body-wait-quiet (&key (timeout 3))
  "Poll until no connection is counted anymore (release paths unwound)."
  (let ((deadline (+ (get-internal-real-time)
                     (* timeout internal-time-units-per-second))))
    (loop until (>= (get-internal-real-time) deadline)
          for st = (limits-stats)
          when (and (zerop (getf st :live)) (zerop (getf st :armed)))
            do (return t)
          do (sleep 0.05))
    (let ((st (limits-stats)))
      (and (zerop (getf st :live)) (zerop (getf st :armed))))))

;;; ---- unit: config and the kill primitive -----------------------------

(fiveam:test body-default-off
  "The bound is opt-in: unset means 0, and 0 means no budget (off)."
  (limits-configure :enabled t :max-connections 0 :max-per-ip 0
                    :loopback-exempt t
                    :first-byte-timeout 5 :head-timeout 5)
  (fiveam:is (= 0 (limits-config-body-timeout *limits-config*)))
  (fiveam:is (null (limits-body-timeout-secs))
             "0 disables the whole limb")
  (unwind-protect
       (progn
         (sb-posix:setenv "HUNCHEN3_BODY_TIMEOUT" "bogus" 1)
         (fiveam:is (= 0 (limits-config-body-timeout
                          (limits-configure-from-env)))
                    "junk falls back to off"))
    (sb-posix:unsetenv "HUNCHEN3_BODY_TIMEOUT")))

(fiveam:test body-arm-note-kill-unit
  "Arm moves the deadline out, progress moves it again, and an expired
   arm is killed exactly once — no double count, no leaked slot."
  (%body-hostile-config :body-timeout 60)
  (limits-reset)
  (let ((sock (list :fake-socket)))
    (unwind-protect
         (let (first-deadline second-deadline)
           (setf (gethash sock *limits-armed*)
                 (make-limits-entry :head nil "10.9.9.9"))
           (bt:with-lock-held (*limits-lock*) (incf *limits-live*))
           (limits-arm-body sock)
           (let ((entry (limits-entry-of sock)))
             (fiveam:is (eq :body (limits-entry-kind entry)))
             (setf first-deadline (limits-entry-deadline entry))
             (fiveam:is (not (null first-deadline))))
           (sleep 0.05)
           (limits-note-body-progress sock)
           (setf second-deadline (limits-entry-deadline (limits-entry-of sock)))
           (fiveam:is (> second-deadline first-deadline)
                      "progress extends the deadline")
           ;; expire it by hand and kill: one count, one release
           (bt:with-lock-held (*limits-lock*)
             (setf (limits-entry-deadline (gethash sock *limits-armed*))
                   (- (limits-now) 1)))
           (fiveam:is (limits-kill-body sock))
           (fiveam:is (= 1 (getf (limits-stats) :body-timeouts)))
           (fiveam:is (= 0 (getf (limits-stats) :live)))
           (fiveam:is (limits-body-killed-p sock)
                      "the worker's EOF will read as a kill, not a truncation")
           (fiveam:is (not (limits-kill-body sock))
                      "a second kill is a no-op: no double count")
           (fiveam:is (= 1 (getf (limits-stats) :body-timeouts)))
           ;; the connection unwind releases (idempotent) and clears the flag
           (fiveam:is (not (limits-release sock)))
           (fiveam:is (not (limits-body-killed-p sock))
                      "no flag left behind"))
      (ignore-errors (usocket:socket-close sock)))))

;;; ---- live: a prompt body is never touched ----------------------------

(fiveam:test body-prompt-unaffected
  "A body that arrives whole and well within the window is answered 200
   with its bytes intact — including one larger than a read buffer."
  (%body-hostile-config :body-timeout 2)
  (limits-reset)
  (%with-body-acceptor (acc port)
    (let ((big (make-array 200000 :element-type '(unsigned-byte 8)
                                   :initial-element 65)))
      (multiple-value-bind (status raw ms) (%body-post port "/body-echo" big)
        (fiveam:is (eql 200 status))
        (fiveam:is (search "200000" raw) "every byte arrived")
        (fiveam:is (< ms 5000) "answered at once, never parked (~,1fms)" ms)))
    (multiple-value-bind (status raw) (%body-post port "/body-echo"
                                                  (make-array 3 :element-type '(unsigned-byte 8)
                                                                :initial-contents '(1 2 3)))
      (fiveam:is (eql 200 status))
      (fiveam:is (search "3" raw)))
    (fiveam:is (%body-wait-quiet) "nothing counted afterwards")
    (let ((st (limits-stats)))
      (fiveam:is (= 0 (getf st :body-timeouts))))))

(fiveam:test body-prompt-chunked-unaffected
  "A promptly-sent chunked body (unknown length up front) is answered,
   and the clean end-of-chunks disarms the bound."
  (%body-hostile-config :body-timeout 2)
  (limits-reset)
  (%with-body-acceptor (acc port)
    (multiple-value-bind (status raw)
        (%body-post-chunked port "/body-echo"
                             (list (make-array 5 :element-type '(unsigned-byte 8)
                                                 :initial-element 66)))
      (fiveam:is (eql 200 status))
      (fiveam:is (search "5" raw) "the de-chunked bytes arrived"))
    (fiveam:is (%body-wait-quiet))
    (fiveam:is (= 0 (getf (limits-stats) :body-timeouts)))))

;;; ---- live: a dribbling body is cut with a 408 ------------------------

(fiveam:test body-dribble-cut-with-408
  "Headers plus a dribble (1 byte/0.5 s) against a 2 s window: the body
   is cut with a definitive 408 and the connection closes — and the
   server is healthy immediately afterwards."
  (%body-hostile-config :body-timeout 2)
  (limits-reset)
  (%with-body-acceptor (acc port)
    (multiple-value-bind (status raw elapsed) (%body-dribble port "/body-echo" 64)
      (fiveam:is (eql 408 status)
                 "an over-time body gets 408, got ~a: ~a" status
                 (subseq raw 0 (min (length raw) 60)))
      (fiveam:is (search "Connection: close" raw) "and hangs up")
      (fiveam:is (> elapsed 1.5)
                 "it really stalled first (cut at ~,1fs, not refused)" elapsed)
      (fiveam:is (< elapsed 9.0)
                 "and it was CUT (~,1fs), not parked till the client gave up"
                 elapsed))
    (fiveam:is (%body-wait-quiet) "the kill leaked no slot")
    (let ((st (limits-stats)))
      (fiveam:is (= 1 (getf st :body-timeouts)) "counted once")
      (fiveam:is (= 0 (getf st :live)))
      (fiveam:is (= 0 (getf st :armed)))
      (fiveam:is (= 0 (getf st :peers))))
    (multiple-value-bind (status raw ms) (%body-get port "/body-probe")
      (declare (ignore raw))
      (fiveam:is (eql 200 status) "the server is healthy right after the kill")
      (fiveam:is (< ms 1000)))))

;;; ---- live: SSE with no request body is never armed -------------------

(fiveam:test body-sse-untouched
  "A long-lived text/event-stream response with NO request body streams
   past the body window untouched: the bound is on uploads, not replies."
  (%body-hostile-config :body-timeout 2)
  (limits-reset)
  (%with-body-acceptor (acc port)
    (multiple-value-bind (status head raw elapsed) (%body-sse-get port)
      (fiveam:is (eql 200 status))
      (fiveam:is (search "text/event-stream" head))
      (fiveam:is (= 4 (loop for i below 4
                            count (search (format nil "data: ~d" i) raw)))
                 "every event arrived")
      (fiveam:is (> elapsed 3.0)
                 "it streamed ~,1fs — past the 2 s body window" elapsed))
    (fiveam:is (%body-wait-quiet))
    (fiveam:is (= 0 (getf (limits-stats) :body-timeouts))
               "streaming a reply is never a body timeout")))

;;; ---- live: disabled means byte-for-byte the old behaviour ------------

(fiveam:test body-disabled-unchanged
  "With the bound off: prompt bodies work, SSE streams, nothing is
   counted, and the cap 503 keeps its historical bytes."
  (%body-hostile-config :body-timeout 0)
  (limits-reset)
  (%with-body-acceptor (acc port)
    (let ((big (make-array 200000 :element-type '(unsigned-byte 8)
                                   :initial-element 67)))
      (multiple-value-bind (status raw) (%body-post port "/body-echo" big)
        (fiveam:is (eql 200 status))
        (fiveam:is (search "200000" raw))))
    (multiple-value-bind (status head raw elapsed) (%body-sse-get port)
      (declare (ignore head raw elapsed))
      (fiveam:is (eql 200 status) "SSE streams with the bound off")))
  (let ((st (limits-stats)))
    (fiveam:is (= 0 (getf st :body-timeouts)))
    (fiveam:is (= 0 (getf st :rate-limited))))
  (fiveam:is (search "Retry-After: 1" (limits-503))
             "the default 503 keeps its historical bytes"))

;;; ---- live: the rate limiter still binds alongside --------------------

(fiveam:test body-rate-coexists
  "Rate bucket and body deadline armed together: prompt uploads pass,
   neither counter fires."
  (%body-hostile-config :body-timeout 5 :rate-limit 100 :rate-burst 50)
  (limits-reset)
  (%with-body-acceptor (acc port)
    (dotimes (i 3)
      (multiple-value-bind (status raw)
          (%body-post port "/body-echo"
                       (make-array 1000 :element-type '(unsigned-byte 8)
                                          :initial-element 68))
        (fiveam:is (eql 200 status) "upload ~d passes" (1+ i))
        (fiveam:is (search "1000" raw)))))
  (let ((st (limits-stats)))
    (fiveam:is (= 0 (getf st :rate-limited)))
    (fiveam:is (= 0 (getf st :body-timeouts)))
    (fiveam:is (%body-wait-quiet))))
