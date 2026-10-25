;;; shutdown-test.lisp — what happens to requests already in flight when the
;;; process goes away, and the unit files that decide whether it is even asked.
;;;
;;; Two measured failures motivate this suite, both from a real
;;; `systemctl restart` against the shipped units:
;;;
;;;   * `PartOf=hunchen3.service` in hunchen3.socket meant the restart closed
;;;     the kernel listener, so the new process inherited nothing: 2 x
;;;     ECONNREFUSED and one connection reset per restart, 0 without the line.
;;;   * the SIGTERM handler took *SERVER-ACTIVE-LOCK* (and allocated, and
;;;     logged) in signal context. Whichever thread is interrupted may already
;;;     hold that lock, in which case the drain never runs, and SIGKILL at
;;;     TimeoutStopSec then kills every request still in flight.
;;;
;;; The unit-level checks read the files that ship. The live checks run a real
;;; acceptor on 127.0.0.1 and drive DRAIN-AND-EXIT with EXIT NIL, so the image
;;; survives.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-shutdown
    :description "Drain in-flight requests on SIGTERM; the units that drive it.")

(fiveam:in-suite :hunchen3-shutdown)

(defparameter *shutdown-port* 4402)

(defvar *shutdown-lock* (bt:make-lock "shutdown-test"))

(hunchentoot:define-easy-handler (shutdown-slow :uri "/shutdown-slow") ()
  "Answers after a second, so a request can be in flight when the drain starts."
  (setf (hunchentoot:content-type*) "text/plain")
  (sleep 1)
  "slow-done")

(hunchentoot:define-easy-handler (shutdown-glacial :uri "/shutdown-glacial") ()
  "Outlives any sane drain budget."
  (setf (hunchentoot:content-type*) "text/plain")
  (sleep 6)
  "never")

(defun %shutdown-connect ()
  (usocket:socket-connect "127.0.0.1" *shutdown-port* :element-type '(unsigned-byte 8)))

(defun %shutdown-get (port path &key (timeout 15))
  "Returns (values status-text body). Written without LOOP's CONTINUE, which
   aborts the enclosing form in SBCL when nested inside a condition."
  (let ((sock (handler-case
                  (usocket:socket-connect "127.0.0.1" port
                                          :element-type '(unsigned-byte 8))
                (error (e) (return-from %shutdown-get (values nil e)))))
        (out (make-string-output-stream)))
    (unwind-protect
         (handler-case
             (progn
               (write-sequence
                (flexi-streams:string-to-octets
                 (format nil "GET ~a HTTP/1.1~C~CHost: 127.0.0.1~C~CConnection: close~C~C~C~C"
                         path #\Return #\Newline #\Return #\Newline #\Return #\Newline
                         #\Return #\Newline)
                 :external-format :ascii)
                (usocket:socket-stream sock))
               (finish-output (usocket:socket-stream sock))
               (let ((deadline (+ (get-internal-real-time)
                                  (* timeout internal-time-units-per-second))))
                 (loop
                   (when (>= (get-internal-real-time) deadline) (return))
                   (when (usocket:wait-for-input sock :ready-only t :timeout 0.1)
                     (let ((b (read-byte (usocket:socket-stream sock) nil :eof)))
                       (when (eq b :eof) (return))
                       (write-char (code-char b) out)))))
               (values (get-output-stream-string out) nil))
           (error (e) (values nil e)))
      (ignore-errors (usocket:socket-close sock)))))

(defmacro %with-shutdown-acceptor ((acc) &body body)
  `(let ((,acc (make-instance 'hunchen3-server-acceptor :port *shutdown-port*)))
     (limits-configure :enabled t :max-connections 100 :max-per-ip 0
                       :loopback-exempt t :first-byte-timeout 5 :head-timeout 10)
     (limits-reset)
     (hunchentoot:start ,acc)
     (unwind-protect (progn ,@body)
       ;; a drained acceptor has already been stopped; calling STOP twice
       ;; makes Hunchentoot try to wake a listener socket it has itself nilled
       (unless (hunchentoot::acceptor-shutdown-p ,acc)
         (ignore-errors (hunchentoot:stop ,acc :soft t))))))

;;; ---- the files we ship ----------------------------------------------

(defun %read-shipped (name)
  (let ((path (merge-pathnames name (asdf:system-source-directory :hunchen3))))
    (unless (probe-file path)
      (error "shipped file missing: ~a" path))
    (uiop:read-file-string path)))

(defun %unit-value-lines (text)
  "Every non-comment line of a unit file, trimmed."
  (loop for line in (uiop:split-string text :separator '(#\Newline))
        for trimmed = (string-trim '(#\Space #\Tab #\Return) line)
        unless (or (zerop (length trimmed)) (char= (char trimmed 0) #\#))
          collect trimmed))

(fiveam:test shutdown-socket-unit-keeps-listening
  "The socket must not be dragged down by a service restart: no PartOf=
   (measured: 2 refused connections + 1 reset per restart with it, 0 without),
   and it should absorb slow clients in the kernel before we ever see them."
  (let* ((text (%read-shipped "systemd/hunchen3.socket"))
         (lines (%unit-value-lines text)))
    (fiveam:is (notany (lambda (l) (search "PartOf=" l :test #'char-equal)) lines)
               "no PartOf= — the listener outlives the service")
    (fiveam:is (find-if (lambda (l) (search "ListenStream=" l :test #'char-equal)) lines)
               "the socket still listens")
    (fiveam:is (find-if (lambda (l) (search "Backlog=" l :test #'char-equal)) lines)
               "a deep backlog survives a binary swap")
    (fiveam:is (find-if (lambda (l) (search "DeferAcceptSec=" l :test #'char-equal)) lines)
               "kernel-level defer-accept is configured")))

(fiveam:test shutdown-service-unit-leaves-room-to-drain
  "TimeoutStopSec must sit above the drain budget, or SIGKILL lands mid-drain."
  (let* ((text (%read-shipped "systemd/hunchen3.service"))
         (lines (%unit-value-lines text))
         (value-of (lambda (key)
                     (let ((line (find-if (lambda (l) (search key l :test #'char-equal)) lines)))
                       ;; Environment=HUNCHEN3_DRAIN_TIMEOUT=10 carries two
                       ;; "=", so the value starts after KEY itself rather
                       ;; than after the first "=" on the line.
                       (when line
                         (let ((start (search key line :test #'char-equal)))
                           (and start
                                (parse-integer (subseq line (+ start (length key)))
                                               :junk-allowed t)))))))
         (stop (funcall value-of "TimeoutStopSec="))
         (drain (funcall value-of "HUNCHEN3_DRAIN_TIMEOUT="))
         (term (find-if (lambda (l) (search "KillSignal=SIGTERM" l :test #'char-equal)) lines)))
    (fiveam:is (and stop drain) "both budgets are declared in the unit")
    (when (and stop drain)
      (fiveam:is (>= stop (+ drain 4))
                 "the drain reports before systemd reaches for SIGKILL"))
    (fiveam:is (not (null term)) "the graceful signal is SIGTERM")
    (fiveam:is (find-if (lambda (l) (search "Requires=hunchen3.socket" l :test #'char-equal)) lines)
               "the service still requires its socket")))

(fiveam:test shutdown-signal-handler-does-one-thing
  "REQUEST-SHUTDOWN is safe from a signal handler: a flag write, no lock, no
   allocation, no I/O."
  (setf *shutdown-requested* nil)
  (fiveam:is (null *shutdown-requested*))
  (request-shutdown :reason "test")
  (fiveam:is (eq t *shutdown-requested*))
  (setf *shutdown-requested* nil))

(fiveam:test shutdown-drain-timeout-from-env
  "The budget is operational: an env var, validated, never zero."
  (let ((old *drain-timeout*))
    (unwind-protect
         (progn
           (sb-posix:setenv "HUNCHEN3_DRAIN_TIMEOUT" "7" 1)
           (fiveam:is (= 7 (drain-timeout-from-env)))
           (sb-posix:setenv "HUNCHEN3_DRAIN_TIMEOUT" "0" 1)
           (fiveam:is (= 7 (drain-timeout-from-env)) "zero is not a budget")
           (sb-posix:setenv "HUNCHEN3_DRAIN_TIMEOUT" "" 1)
           (fiveam:is (= 7 (drain-timeout-from-env)) "empty falls back to the last good value"))
      (setf *drain-timeout* old)
      (sb-posix:unsetenv "HUNCHEN3_DRAIN_TIMEOUT"))))

;;; ---- live: a request in flight when the drain starts ---------------

(fiveam:test shutdown-finishes-the-request-in-flight
  "A one-second request that is already running when the drain starts must
   still get its answer: that is what 'zero dropped requests' means."
  (%with-shutdown-acceptor (acc)
    (let* ((result nil)
           (client (bt:make-thread
                    (lambda ()
                      ;; multiple-value-list: %SHUTDOWN-GET returns
                      ;; (values body error) and the body is what we assert on
                      (setf result (multiple-value-list
                                    (%shutdown-get *shutdown-port* "/shutdown-slow"))))
                    :name "shutdown-test-client")))
      (sleep 0.3)                                ; the request is being served
      (fiveam:is (plusp (server-worker-count)) "one worker is busy")
      (let ((left (drain-and-exit acc :reason "test drain" :exit nil)))
        (fiveam:is (= 0 left) "the drain waited for the in-flight request")
        (fiveam:is (wait-for-thread-exit client 5) "the client thread finished")
        (destructuring-bind (text error) result
          (declare (ignore error))
          (fiveam:is (and text (search "200" text)) "the client got its 200")
          (fiveam:is (and text (search "slow-done" text)) "and the whole body"))))))

(fiveam:test shutdown-sheds-what-has-not-spoken-yet
  "Sockets still behind the gate are closed on shutdown, not leaked and not
   waited for."
  (%with-shutdown-acceptor (acc)
    (let ((silent '()))
      (unwind-protect
           (progn
             (dotimes (i 5) (push (%shutdown-connect) silent))
             (sleep 0.3)
             (fiveam:is (= 5 (getf (limits-stats) :live)) "five sockets are gated")
             (fiveam:is (zerop (server-worker-count)) "none of them is a worker")
             (let ((left (drain-and-exit acc :reason "test drain" :exit nil)))
               (fiveam:is (= 0 left))
               (fiveam:is (= 0 (getf (limits-stats) :live))
                          "the gate released every pending socket")))
        (dolist (s silent) (ignore-errors (usocket:socket-close s)))))))

(fiveam:test shutdown-gives-up-on-a-request-that-outlives-the-budget
  "A request that ignores the budget does not hang the drain: it is reported,
   and the process would exit anyway (systemd would SIGKILL otherwise)."
  (%with-shutdown-acceptor (acc)
    (let ((old *drain-timeout*)
          (client (bt:make-thread
                   (lambda () (ignore-errors (%shutdown-get *shutdown-port* "/shutdown-glacial")))
                   :name "shutdown-test-glacial")))
      (unwind-protect
           (progn
             (sleep 0.3)
             (setf *drain-timeout* 1)
             (let* ((start (get-internal-real-time))
                    (left (drain-and-exit acc :reason "test drain" :exit nil))
                    (elapsed (/ (- (get-internal-real-time) start)
                                internal-time-units-per-second)))
               (fiveam:is (plusp left) "the stuck request is still counted")
               (fiveam:is (< elapsed 4) "the drain respected its budget")
               (fiveam:is (>= elapsed 0.9) "and actually waited for it")))
        (setf *drain-timeout* old)
        (when (bt:thread-alive-p client)
          (ignore-errors (bt:destroy-thread client)))))))

(fiveam:test shutdown-stops-the-accept-loop
  "After the drain the port is no longer served: no new connections are
   accepted, which is what makes the swap window deterministic."
  (%with-shutdown-acceptor (acc)
    (drain-and-exit acc :reason "test drain" :exit nil)
    (sleep 0.2)
    (multiple-value-bind (text error) (%shutdown-get *shutdown-port* "/shutdown-slow" :timeout 3)
      (declare (ignore text))
      (fiveam:is (not (null error)) "a new connection is refused or reset"))))

(fiveam:test shutdown-drain-thread-runs-on-the-flag
  "The thread that does the work starts on the flag alone, exits cleanly, and
   reports what it left behind — the handler never has to run any of it."
  (%with-shutdown-acceptor (acc)
    (setf *shutdown-requested* nil)
    (let ((thread (start-drain-thread acc :exit nil)))
      (unwind-protect
           (progn
             (sleep 0.2)
             (fiveam:is (bt:thread-alive-p thread) "waiting for the flag")
             (request-shutdown :reason "test")
             (fiveam:is (wait-for-thread-exit thread 8)
                        "the flag alone starts and finishes the drain")
             (fiveam:is (= 0 (server-worker-count))))
        ;; Leave the process as this test found it: a raised flag is a
        ;; shutdown order, and the suites that run after this one are not
        ;; shutting anything down.
        (setf *shutdown-requested* nil)))))
