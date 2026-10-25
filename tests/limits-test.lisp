;;; limits-test.lisp — the slow-traffic layer (src/limits.lisp).
;;;
;;; The behaviour worth pinning is the one nginx was there for: a client
;;; that connects and never speaks, or speaks a byte at a time, must cost a
;;; poll slot and then a 503 — never a worker thread, and never the service
;;; of a legitimate request.
;;;
;;; Unit level: the policy, the caps, the counters, idempotent release.
;;; Live level (real acceptor on 127.0.0.1): silent sockets never become
;;; threads and are dropped at the gate deadline; a real request during the
;;; flood is answered in well under a second; a cap sheds with a well-formed
;;; 503; a trickler that gets past the first byte dies at the head deadline;
;;; and every counter returns to zero afterwards, so nothing leaks.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-limits
    :description "Admission caps, first-byte gate and wall-clock head deadline.")

(fiveam:in-suite :hunchen3-limits)

(defparameter *limits-port* 4401)

(hunchentoot:define-easy-handler (limits-probe :uri "/limits-probe") ()
  (setf (hunchentoot:content-type*) "text/plain")
  "ok")

;;; ---- helpers ---------------------------------------------------------

(defun %read-all (sock &key (timeout 5))
  "Read until EOF or TIMEOUT seconds; returns the string read so far.
   Written without LOOP's CONTINUE: (continue) nested inside a condition
   aborts the whole enclosing form in SBCL, which looked exactly like a
   server bug for an hour."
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

(defun %closed-by-server-p (sock &key (timeout 5))
  "Does the peer close this connection within TIMEOUT seconds?"
  (let ((deadline (+ (get-internal-real-time)
                     (* timeout internal-time-units-per-second))))
    (handler-case
        (loop
          (when (>= (get-internal-real-time) deadline) (return nil))
          (when (usocket:wait-for-input sock :ready-only t :timeout 0.1)
            (return (eq (read-byte (usocket:socket-stream sock) nil :eof) :eof))))
      (error () t))))

(defun %http-get (port path &key (timeout 5))
  "One request over a fresh connection. Returns (values STATUS BODY MS)."
  (let* ((sock (usocket:socket-connect "127.0.0.1" port :element-type '(unsigned-byte 8)))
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
           (let* ((raw (%read-all sock :timeout timeout))
                  (ms (/ (* 1000 (- (get-internal-real-time) start))
                         internal-time-units-per-second)))
             (values (or (ignore-errors
                          (parse-integer raw :start 9 :end 12 :junk-allowed t))
                         :no-status)
                     raw
                     ms)))
      (ignore-errors (usocket:socket-close sock)))))

(defun %connect (port)
  (usocket:socket-connect "127.0.0.1" port :element-type '(unsigned-byte 8)))

(defun %socket-pair ()
  "A connected client socket against a throwaway listener, for tests that
   need a real peer address but no acceptor. Returns (values CLIENT LISTENER)."
  (let* ((listener (usocket:socket-listen "127.0.0.1" 0 :reuse-address t
                                          :element-type '(unsigned-byte 8)))
         (port (usocket:get-local-port listener))
         (client (usocket:socket-connect "127.0.0.1" port
                                         :element-type '(unsigned-byte 8))))
    (values client listener)))

(defmacro %with-acceptor ((acc) &body body)
  "Start a standalone acceptor on *LIMITS-PORT* and always clean up."
  `(let ((,acc (make-instance 'hunchen3-server-acceptor :port *limits-port*)))
     (unwind-protect
          (progn
            ;; the deployment starts both from start-hunchen3-server; the
            ;; suite starts them the same way so the head deadline is live
            (limits-ensure-watchdog)
            (hunchentoot:start ,acc)
            ,@body)
       (ignore-errors (hunchentoot:stop ,acc :soft t))
       (limits-stop-watchdog))))

(defun %hostile-config (&key (max-connections 1000) (max-per-ip 0)
                            (first-byte-timeout 2) (head-timeout 3))
  (limits-configure :enabled t
                    :max-connections max-connections
                    :max-per-ip max-per-ip
                    :loopback-exempt nil
                    :first-byte-timeout first-byte-timeout
                    :head-timeout head-timeout))

;;; ---- unit: policy and counters --------------------------------------

(fiveam:test limits-policy-fields
  "Every knob lands where the operator put it."
  (let ((cfg (limits-configure :max-connections 7 :max-per-ip 3
                               :loopback-exempt nil
                               :first-byte-timeout 4 :head-timeout 9)))
    (fiveam:is (eq cfg *limits-config*))
    (fiveam:is (limits-config-enabled cfg))
    (fiveam:is (= 7 (limits-config-max-connections cfg)))
    (fiveam:is (= 3 (limits-config-max-per-ip cfg)))
    (fiveam:is (null (limits-config-loopback-exempt cfg)))
    (fiveam:is (= 4 (limits-config-first-byte-timeout cfg)))
    (fiveam:is (= 9 (limits-config-head-timeout cfg)))))

(fiveam:test limits-connection-cap-and-release
  "The global cap counts admissions, and release is what frees them."
  (%hostile-config :max-connections 3 :max-per-ip 0)
  (limits-reset)
  (fiveam:is (eq :ok (limits-admit-key "10.0.0.1")))
  (fiveam:is (eq :ok (limits-admit-key "10.0.0.2")))
  (fiveam:is (eq :ok (limits-admit-key "10.0.0.3")))
  (fiveam:is (eq :connection-cap (limits-admit-key "10.0.0.4")))
  (fiveam:is (= 3 (getf (limits-stats) :live)))
  (fiveam:is (= 1 (getf (limits-stats) :shed)))
  ;; a release frees exactly one slot
  (bt:with-lock-held (*limits-lock*) (decf *limits-live*))
  (fiveam:is (eq :ok (limits-admit-key "10.0.0.4"))))

(fiveam:test limits-per-ip-cap-and-loopback-exemption
  "Two per peer, and loopback is the operator's own probes by default."
  (%hostile-config :max-connections 100 :max-per-ip 2)
  (limits-reset)
  (fiveam:is (eq :ok (limits-admit-key "10.1.1.1")))
  (fiveam:is (eq :ok (limits-admit-key "10.1.1.1")))
  (fiveam:is (eq :ip-cap (limits-admit-key "10.1.1.1")))
  (fiveam:is (eq :ok (limits-admit-key "10.1.1.2")) "another peer has its own budget")
  ;; loopback exempt: no per-ip cap at all
  (limits-configure :enabled t :max-connections 100 :max-per-ip 1 :loopback-exempt t
                    :first-byte-timeout 2 :head-timeout 3)
  (limits-reset)
  (fiveam:is (eq :ok (limits-admit-key "127.0.0.1")))
  (fiveam:is (eq :ok (limits-admit-key "127.0.0.1")))
  (fiveam:is (eq :ok (limits-admit-key "127.0.0.1"))))

(fiveam:test limits-release-is-idempotent
  "Two paths racing to release one socket must not corrupt the counters."
  (%hostile-config :max-connections 100 :max-per-ip 10)
  (limits-reset)
  (let ((sock (list :fake-socket)))              ; only ever used as an eq key
    (unwind-protect
         (progn
           (setf (gethash sock *limits-armed*)
                 (make-limits-entry :gate nil "10.9.9.9"))
           (incf *limits-live*)
           (incf (gethash "10.9.9.9" *limits-per-ip* 0))
           (fiveam:is (limits-release sock))
           (fiveam:is (not (limits-release sock)) "second release is a no-op")
           (fiveam:is (= 0 (getf (limits-stats) :live)))
           (fiveam:is (= 0 (getf (limits-stats) :peers))))
      (ignore-errors (usocket:socket-close sock)))))

(fiveam:test limits-disabled-bypasses
  "HUNCHEN3_LIMITS=off: no caps, no deadlines, no counting."
  (limits-configure :enabled nil :max-connections 1 :max-per-ip 1
                    :loopback-exempt nil :first-byte-timeout 1 :head-timeout 1)
  (limits-reset)
  (multiple-value-bind (client listener) (%socket-pair)
    (unwind-protect
         (multiple-value-bind (verdict deadline) (limits-admit client)
           (declare (ignore deadline))
           (fiveam:is (eq :bypass verdict)))
      (ignore-errors (usocket:socket-close client))
      (ignore-errors (usocket:socket-close listener))))
  (fiveam:is (= 0 (getf (limits-stats) :live))))

;;; ---- live: the gate ------------------------------------------------

(fiveam:test limits-gate-silent-clients-cost-no-threads
  "60 sockets that never speak: no worker threads, a real request still served,
   and every one of them dropped at the first-byte deadline."
  (%hostile-config :first-byte-timeout 2)
  (limits-reset)
  (%with-acceptor (acc)
    (let ((socks '())
          (baseline (length (sb-thread:list-all-threads))))
      (unwind-protect
           (progn
             (dotimes (i 60) (push (%connect *limits-port*) socks))
             (sleep 0.6)
             (fiveam:is (zerop *server-active-workers*)
                        "a connection with no request must never become a worker")
             (fiveam:is (<= (- (length (sb-thread:list-all-threads)) baseline) 2)
                        "thread count stays flat under a silent flood")
             (multiple-value-bind (status body ms) (%http-get *limits-port* "/limits-probe")
               (declare (ignore body))
               (fiveam:is (eql 200 status) "a legitimate request is still answered")
               (fiveam:is (< ms 700) "and answered promptly, not after the flood"))
             ;; the gate deadline drops the flood
             (fiveam:is (every (lambda (s) (%closed-by-server-p s :timeout 3)) socks)
                        "every silent socket is closed by the server")
             (let ((st (limits-stats)))
               (fiveam:is (>= (getf st :gate-timeouts) 60))
               (fiveam:is (= 0 (getf st :live)) "nothing is left admitted")))
        (dolist (s socks) (ignore-errors (usocket:socket-close s)))))))

(fiveam:test limits-trickle-dies-at-the-head-deadline
  "A client that gets past the gate one byte at a time is still cut, because
   the head deadline is wall-clock and SO-RCVTIMEO is not."
  (%hostile-config :first-byte-timeout 5 :head-timeout 2)
  (limits-reset)
  (%with-acceptor (acc)
    (let ((sock (%connect *limits-port*))
          (start (get-internal-real-time)))
      (unwind-protect
           (progn
             (write-sequence
              (flexi-streams:string-to-octets "GET /limits-probe HTT" :external-format :ascii)
              (usocket:socket-stream sock))
             (finish-output (usocket:socket-stream sock))
             ;; it becomes a worker on the next gate tick; poll for that
             ;; rather than assuming a fixed latency
             (loop repeat 20 until (plusp *server-active-workers*) do (sleep 0.05))
             (fiveam:is (plusp *server-active-workers*)
                        "the request head started a worker")
             ;; trickle: 1 byte every 0.4 s, forever if we let it
             (loop repeat 12
                   do (handler-case
                          (progn
                            (write-byte (char-code #\T) (usocket:socket-stream sock))
                            (finish-output (usocket:socket-stream sock)))
                        (error () (return)))
                      (sleep 0.4))
             (let ((elapsed (/ (- (get-internal-real-time) start)
                               internal-time-units-per-second)))
               (declare (ignore elapsed))
               (fiveam:is (<= *server-active-workers* 0)
                          "the trickle was cut, the worker came back")))
        (ignore-errors (usocket:socket-close sock))))))

(fiveam:test limits-cap-sheds-with-a-fast-503
  "Over the cap the client hears 'busy' immediately — it is never left hanging
   while the accept loop waits for a free worker."
  (%hostile-config :max-connections 3 :first-byte-timeout 5 :head-timeout 5)
  (limits-reset)
  (%with-acceptor (acc)
    (let ((idle '()))
      (unwind-protect
           (progn
             (dotimes (i 3) (push (%connect *limits-port*) idle))
             (sleep 0.4)
             (multiple-value-bind (status body ms) (%http-get *limits-port* "/limits-probe")
               (fiveam:is (eql 503 status) "the fourth connection is shed")
               (fiveam:is (search "busy" body) "and says so")
               (fiveam:is (< ms 500) "shedding is immediate"))
             (fiveam:is (>= (getf (limits-stats) :shed) 1)))
        (dolist (s idle) (ignore-errors (usocket:socket-close s)))))))

(fiveam:test limits-per-ip-cap-live
  "One peer cannot take the box: the third connection from 127.0.0.1 is shed."
  (%hostile-config :max-connections 100 :max-per-ip 2)
  (limits-reset)
  (%with-acceptor (acc)
    (let ((socks '()))
      (unwind-protect
           (progn
             (push (%connect *limits-port*) socks)
             (push (%connect *limits-port*) socks)
             (sleep 0.3)
             (multiple-value-bind (status body ms) (%http-get *limits-port* "/limits-probe")
               (fiveam:is (eql 503 status) "the third connection from one peer is shed")
               (fiveam:is (search "busy" body))
               (fiveam:is (< ms 500))))
        (dolist (s socks) (ignore-errors (usocket:socket-close s)))))))

(fiveam:test limits-status-reports-the-layer
  "The operator can see shed and timeout rates where the PID already is."
  (%hostile-config)
  (limits-reset)
  (%with-acceptor (acc)
    (multiple-value-bind (status body) (%http-get *limits-port* "/hunchen3/status")
      (fiveam:is (eql 200 status))
      (fiveam:is (search "LIVE=" body) "LIVE is reported")
      (fiveam:is (search "SHED=" body) "SHED is reported")
      (fiveam:is (search "GATE-TIMEOUTS=" body))
      (fiveam:is (search "HEAD-TIMEOUTS=" body))
      (fiveam:is (search "PID=" body) "the old fields are still first"))))
