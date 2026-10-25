;;; limits.lisp — absorbing slow and hostile traffic before it costs a thread.
;;;
;;; Hunchentoot is one thread per connection, so a client that connects and
;;; never speaks, or one that speaks a byte at a time, holds a worker until
;;; the socket gives up. SO-RCVTIMEO cannot fix that: it bounds ONE recv, so
;;; a trickler resets it forever (measured against a stock acceptor with a
;;; 3 s timeout: a silent client was closed at 3.0 s, a client sending one
;;; byte every 2 s was still holding a thread at 10 s and closed only after
;;; it stopped). nginx absorbs this in its event loop, and that is the one
;;; reason this project could not be the edge on its own.
;;;
;;; Three stages, cheapest first:
;;;
;;;   1. GATE — after accept nothing is handed to Hunchentoot until the first
;;;      byte of the request has arrived or FIRST-BYTE-TIMEOUT expires. A
;;;      connect-and-say-nothing client costs one poll slot, never a thread.
;;;      (DeferAcceptSec= in systemd/hunchen3.socket lets the kernel do this
;;;      even earlier; the gate is what covers non-systemd deployments, and
;;;      what catches a client that gets past defer-accept and then stalls.)
;;;   2. HEAD DEADLINE — once bytes start, the whole request head gets
;;;      HEAD-TIMEOUT wall-clock seconds. A watchdog SHUTs the socket down,
;;;      which wakes the blocked reader; unlike SO-RCVTIMEO a trickle cannot
;;;      extend it.
;;;   3. ADMISSION — caps on total live connections and per peer, checked
;;;      before any thread exists. Over the cap the client gets a 503 in a
;;;      few hundred microseconds. Hunchentoot's own max-accept-count path
;;;      WAITS for a free worker (measured: a legitimate request never
;;;      answered while 100 silent sockets sat there), so the cap has to be
;;;      enforced here, in front of it.
;;;
;;; The gate never reads: it only asks whether the socket is readable, so a
;;; TLS ClientHello or an h2c preface stays in the kernel buffer for whoever
;;; reads next.
;;;
;;; All state lives behind one lock and one watchdog thread. LIMITS-RELEASE
;;; is idempotent — a socket is counted exactly while it has an entry in
;;; *LIMITS-ARMED* — so the accept loop, the watchdog and the connection
;;; unwind can all call it without coordinating.
;;;
;;; Configuration is read once at startup (LIMITS-CONFIGURE-FROM-ENV):
;;;
;;;   HUNCHEN3_LIMITS=off              disable the whole layer (benchmarks)
;;;   HUNCHEN3_MAX_CONNECTIONS=400    live connections before shedding (0 = no cap)
;;;   HUNCHEN3_MAX_PER_IP=32          live connections per peer (0 = no cap)
;;;   HUNCHEN3_LOOPBACK_EXEMPT=1      loopback is the operator's own probes
;;;   HUNCHEN3_FIRST_BYTE_TIMEOUT=10  seconds to send the first byte
;;;   HUNCHEN3_HEAD_TIMEOUT=15        seconds from first byte to a parsed head

(in-package #:hunchen3)

;;; ---------------------------------------------------------------------
;;; Configuration
;;; ---------------------------------------------------------------------

(defstruct (limits-config (:constructor make-limits-config))
  "One snapshot of the admission policy. 0 or NIL means unlimited."
  (enabled t)
  (max-connections 400 :type (or null integer))
  (max-per-ip 32 :type (or null integer))
  (loopback-exempt t)
  (first-byte-timeout 10 :type (or null integer))
  (head-timeout 15 :type (or null integer)))

(defvar *limits-config* (make-limits-config)
  "Current admission policy. Rebind through LIMITS-CONFIGURE-FROM-ENV or
   LIMITS-CONFIGURE (tests).")

(defun %limits-env-int (name default)
  "Integer from the environment (0 allowed), DEFAULT when unset or junk."
  (let ((raw (uiop:getenv name)))
    (if (null raw)
        default
        (or (ignore-errors (parse-integer (string-trim " " raw) :junk-allowed t))
            default))))

(defun %limits-env-bool (name default)
  (let ((raw (uiop:getenv name)))
    (if (null raw)
        default
        (not (null (member (string-downcase (string-trim " " raw))
                           '("1" "true" "yes" "on") :test #'string=))))))

(defun limits-configure-from-env ()
  "Build the policy from the environment (see the file header)."
  (let* ((off (equal (string-downcase (or (uiop:getenv "HUNCHEN3_LIMITS") "")) "off"))
         (cfg (make-limits-config
               :enabled (not off)
               :max-connections (%limits-env-int "HUNCHEN3_MAX_CONNECTIONS" 400)
               :max-per-ip (%limits-env-int "HUNCHEN3_MAX_PER_IP" 32)
               :loopback-exempt (%limits-env-bool "HUNCHEN3_LOOPBACK_EXEMPT" t)
               :first-byte-timeout (%limits-env-int "HUNCHEN3_FIRST_BYTE_TIMEOUT" 10)
               :head-timeout (%limits-env-int "HUNCHEN3_HEAD_TIMEOUT" 15))))
    (setf *limits-config* cfg)
    (format t "~&[limits] ~:[on~;off~] max=~a per-ip=~a loopback-exempt=~:[no~;yes~] first-byte=~as head=~as~%"
            off
            (or (limits-config-max-connections cfg) 'unlimited)
            (or (limits-config-max-per-ip cfg) 'unlimited)
            (limits-config-loopback-exempt cfg)
            (or (limits-config-first-byte-timeout cfg) 'none)
            (or (limits-config-head-timeout cfg) 'none))
    (finish-output)
    cfg))

(defun limits-configure (&key (enabled t) max-connections max-per-ip
                               (loopback-exempt t) first-byte-timeout head-timeout)
  "Rebind the policy directly (the tests use this); returns the new config.
   A cap of 0 or NIL means unlimited — 0 is a real number in Lisp, so the
   check is PLUSP, not truthiness."
  (setf *limits-config*
        (make-limits-config
         :enabled enabled
         :max-connections max-connections
         :max-per-ip max-per-ip
         :loopback-exempt (not (null loopback-exempt))
         :first-byte-timeout first-byte-timeout
         :head-timeout head-timeout)))

;;; ---------------------------------------------------------------------
;;; State
;;; ---------------------------------------------------------------------

;;; An admission record. KIND is :GATE (no first byte yet), :HEAD (bytes
;;; arrived, head not parsed) or :NONE (head parsed — counted, not timed).
;;; KEY is the peer key captured at admit time, because a closed socket can
;;; no longer report its peer.
(defstruct (limits-entry (:constructor make-limits-entry (kind deadline key)))
  (kind :gate)
  deadline
  key)

(defvar *limits-lock* (bt:make-lock "hunchen3-limits"))
(defvar *limits-live* 0
  "Admitted connections that have not been released yet.")
(defvar *limits-per-ip* (make-hash-table :test #'equal)
  "Peer key -> live connection count.")
(defvar *limits-armed* (make-hash-table :test #'eq)
  "usocket -> LIMITS-ENTRY. Membership IS the bookkeeping: a socket is
   counted exactly while it has an entry here.")
(defvar *limits-shed* 0)
(defvar *limits-gate-timeouts* 0)
(defvar *limits-head-timeouts* 0)
(defvar *limits-clock-start* (get-internal-real-time))
(defvar *limits-watchdog-stop* nil
  "Set to stop the watchdog loop; the thread notices within one quarter second.")

(defvar *limits-watchdog* nil)
(defvar *limits-current-socket* nil
  "The usocket of the connection the current worker thread is serving.
   Bound by PROCESS-CONNECTION :around and read by PROCESS-REQUEST :around,
   which needs the socket to disarm the head deadline once the request has
   been parsed.")

(defun limits-now ()
  "Monotonic seconds since the limits clock was started."
  (/ (- (get-internal-real-time) *limits-clock-start*)
     internal-time-units-per-second))

(defun limits-stats ()
  "A plist for /hunchen3/status, the watchdog and the tests."
  (bt:with-lock-held (*limits-lock*)
    (list :live *limits-live*
          :armed (hash-table-count *limits-armed*)
          :peers (hash-table-count *limits-per-ip*)
          :shed *limits-shed*
          :gate-timeouts *limits-gate-timeouts*
          :head-timeouts *limits-head-timeouts*)))

(defun limits-reset ()
  "Zero every counter and forget the tables (tests). Builds the plist inside
   the lock: calling LIMITS-STATS here would re-enter a non-recursive lock."
  (bt:with-lock-held (*limits-lock*)
    (clrhash *limits-per-ip*)
    (clrhash *limits-armed*)
    (setf *limits-live* 0
          *limits-shed* 0
          *limits-gate-timeouts* 0
          *limits-head-timeouts* 0
          *limits-clock-start* (get-internal-real-time))
    (list :live *limits-live*
          :armed 0
          :peers 0
          :shed 0
          :gate-timeouts 0
          :head-timeouts 0)))

;;; ---------------------------------------------------------------------
;;; Peer identity
;;; ---------------------------------------------------------------------

(defun %octets-string (addr)
  "Printable peer key: dotted quad for IPv4, colon-hex groups for IPv6."
  (let ((v (coerce addr 'list)))
    (if (= 4 (length v))
        (format nil "~{~d~^.~}" v)
        (format nil "~{~(~2,'0x~)~^:~}"
                (loop for (a b) on v by #'cddr
                      collect (+ (ash (or a 0) 8) (or b 0)))))))

(defun limits-peer-key (sock)
  "The peer address as a hash key, or NIL when it cannot be read."
  (handler-case
      (let ((a (usocket:get-peer-address sock)))
        (and a (%octets-string a)))
    (error () nil)))

(defun %loopback-key-p (key)
  (and key (or (string= key "127.0.0.1")
               (eql 0 (search "127." key))
               (string= key "::1")
               (string= key "0:0:0:0:0:0:0:1"))))

;;; ---------------------------------------------------------------------
;;; Admission
;;; ---------------------------------------------------------------------

(defun %cap (n)
  "A cap, or NIL when it is 0/unset — 0 disables that limb."
  (and n (plusp n) n))

(defun limits-admit-key (key)
  "Decide for one peer key. Returns :OK, :CONNECTION-CAP or :IP-CAP, and
   counts the connection when it says :OK."
  (let* ((cfg *limits-config*)
         (counted (and key
                       (not (and (limits-config-loopback-exempt cfg)
                                 (%loopback-key-p key))))))
    (bt:with-lock-held (*limits-lock*)
      (cond
        ((and (%cap (limits-config-max-connections cfg))
              (>= *limits-live* (%cap (limits-config-max-connections cfg))))
         (incf *limits-shed*)
         :connection-cap)
        ((and counted
              (%cap (limits-config-max-per-ip cfg))
              (>= (gethash key *limits-per-ip* 0)
                  (%cap (limits-config-max-per-ip cfg))))
         (incf *limits-shed*)
         :ip-cap)
        (t
         (incf *limits-live*)
         (when counted
           (incf (gethash key *limits-per-ip* 0)))
         :ok)))))

(defun limits-admit (sock)
  "Admit SOCK before it becomes a thread. Returns (values VERDICT DEADLINE):
   :OK with the gate deadline to remember, or a rejection keyword."
  (let ((cfg *limits-config*))
    (if (not (limits-config-enabled cfg))
        ;; No caps, no deadlines: hand straight to Hunchentoot.
        (values :bypass nil)
        (let* ((key (limits-peer-key sock))
               (entry (make-limits-entry :gate nil key)))
          (declare (ignore entry))
          (multiple-value-bind (verdict) (limits-admit-key key)
            (if (not (eq verdict :ok))
                (values verdict nil)
                (let* ((deadline (and (limits-config-first-byte-timeout cfg)
                                      (+ (limits-now) (limits-config-first-byte-timeout cfg))))
                       (armed (make-limits-entry :gate deadline key)))
                  (setf (gethash sock *limits-armed*) armed)
                  (values :ok deadline))))))))

(defun limits-release (sock)
  "Stop counting SOCK. Idempotent; T when this call did the release."
  (bt:with-lock-held (*limits-lock*)
    (let ((entry (gethash sock *limits-armed*)))
      (when entry
        (remhash sock *limits-armed*)
        (when (plusp *limits-live*) (decf *limits-live*))
        (let ((key (limits-entry-key entry)))
          (when key
            (let ((n (gethash key *limits-per-ip* 0)))
              (cond ((<= n 1) (remhash key *limits-per-ip*))
                    (t (setf (gethash key *limits-per-ip*) (1- n)))))))
        t))))

(defun limits-armed-p (sock)
  (bt:with-lock-held (*limits-lock*)
    (not (null (gethash sock *limits-armed*)))))

(defun limits-entry-of (sock)
  (bt:with-lock-held (*limits-lock*) (gethash sock *limits-armed*)))

;;; ---------------------------------------------------------------------
;;; Deadlines
;;; ---------------------------------------------------------------------

(defun limits-arm-head (sock)
  "First byte seen: the request head now has HEAD-TIMEOUT wall-clock seconds."
  (let ((cfg *limits-config*))
    (when (limits-config-enabled cfg)
      (bt:with-lock-held (*limits-lock*)
        (let ((entry (gethash sock *limits-armed*)))
          (when entry
            (setf (limits-entry-kind entry) :head
                  (limits-entry-deadline entry)
                  (and (limits-config-head-timeout cfg)
                       (+ (limits-now) (limits-config-head-timeout cfg))))))))))

(defun limits-disarm (sock)
  "The request head is parsed: stop timing it. The connection stays counted
   until it closes, so the caps keep seeing it (and an SSE stream or a
   long-lived h2 connection is never cut for being quiet)."
  (when sock
    (bt:with-lock-held (*limits-lock*)
      (let ((entry (gethash sock *limits-armed*)))
        (when entry
          (setf (limits-entry-kind entry) :none
                (limits-entry-deadline entry) nil))))))

;;; ---------------------------------------------------------------------
;;; Closing: gate pump, watchdog, shedding
;;; ---------------------------------------------------------------------

(defun limits-drop (sock &key (close t))
  "Release, then SHUT the socket down (waking a reader blocked on it) and,
   unless CLOSE is NIL, close it. Order matters: the counts must not depend
   on the socket being usable.

   CLOSE is NIL when the socket already has a worker: closing the descriptor
   under a reader surfaces as EBADF through Hunchentoot, which logs every
   trickler as an ERROR. Shutting down alone gives that worker a clean EOF,
   and its own unwind-protect closes the stream."
  (prog1 (limits-release sock)
    (ignore-errors (usocket:socket-shutdown sock :io))
    (when close
      (ignore-errors (usocket:socket-close sock)))))

(defparameter +limits-crlf+ (format nil "~C~C" #\Return #\Newline))

(defparameter +limits-busy-body+ "The server is busy. Retry shortly.
")

(defun limits-503 ()
  "A complete, tiny 503. Nothing here may block the accept loop."
  (let ((body +limits-busy-body+))
    (concatenate 'string
                 "HTTP/1.1 503 Service Unavailable" +limits-crlf+
                 "Content-Type: text/plain; charset=utf-8" +limits-crlf+
                 (format nil "Content-Length: ~D" (length body)) +limits-crlf+
                 "Connection: close" +limits-crlf+
                 "Retry-After: 1" +limits-crlf+
                 +limits-crlf+
                 body)))

(defun limits-shed (acceptor sock reason)
  "Tell SOCK we cannot take it (one small write, 1 s socket timeouts), then
   close. REASON is :CONNECTION-CAP or :IP-CAP and goes to the journal via
   ACCEPTOR: the accept loop runs outside any request, so HUNCHENTOOT:*ACCEPTOR*
   is unbound there and LOG-MESSAGE* would itself signal."
  (handler-case
      (progn
        (hunchentoot::set-timeouts sock 1 1)
        (let ((stream (usocket:socket-stream sock))
              (octets (flexi-streams:string-to-octets (limits-503)
                                                     :external-format :ascii)))
          (write-sequence octets stream)
          (finish-output stream)))
    (error () nil))
  (ignore-errors
    (hunchentoot:acceptor-log-message acceptor :notice
                                      "hunchen3 limits: shed a connection (~(~a~))"
                                      reason))
  (limits-drop sock))

(defvar *limits-pump-ticks* 0
  "How many times the accept loop has polled the gate. A counter, not a log
   line: it is what tells an operator (and the tests) that the loop that is
   supposed to be gating is actually running.")

(defun limits-gate-pump (pending handoff)
  "Poll PENDING once, without blocking: ((SOCK . DEADLINE) ...).
   A socket with its first byte ready is armed for the head deadline and
   given to HANDOFF (called with the socket); a socket whose gate deadline
   passed is closed; the rest come back for the next tick."
  (incf *limits-pump-ticks*)
  (let ((keep '())
        (now (limits-now)))
    (dolist (entry pending)
      (let ((sock (car entry))
            (deadline (cdr entry)))
        (cond
          ((not (limits-armed-p sock)) nil)          ; the watchdog took it
          ((usocket:wait-for-input sock :ready-only t :timeout 0)
           (limits-arm-head sock)
           (funcall handoff sock))
          ((and deadline (>= now deadline))
           (bt:with-lock-held (*limits-lock*) (incf *limits-gate-timeouts*))
           (limits-drop sock))
          (t (push entry keep)))))
    (nreverse keep)))

(defun limits-watchdog-tick ()
  "Close every socket whose deadline passed. :NONE entries are only there to
   keep the connection counted, so they never expire. Returns how many were
   closed."
  (let ((expired '())
        (now (limits-now)))
    (bt:with-lock-held (*limits-lock*)
      (maphash (lambda (sock entry)
                 (let ((kind (limits-entry-kind entry))
                       (deadline (limits-entry-deadline entry)))
                   (when (and deadline (not (eq kind :none)) (>= now deadline))
                     (push (cons kind sock) expired))))
               *limits-armed*))
    (dolist (item expired)
      (destructuring-bind (kind . sock) item
        ;; a :HEAD entry is mid-request: its worker owns the stream. Count the
        ;; timeout only when THIS call closed it: the accept loop's pump and
        ;; this watchdog both watch the same table, and the snapshot above can
        ;; be stale by the time we get here — counting first over-reported
        ;; (measured: 160 drops for 120 sockets).
        (when (limits-drop sock :close (not (eq kind :head)))
          (bt:with-lock-held (*limits-lock*)
            (if (eq kind :head)
                (incf *limits-head-timeouts*)
                (incf *limits-gate-timeouts*))))))
    (length expired)))

(defun limits-ensure-watchdog ()
  "Start the single watchdog thread if it is not running. It stops by flag,
   never by DESTROY-THREAD: a thread killed between taking *LIMITS-LOCK* and
   releasing it would leave the lock held and the accept loop wedged."
  (unless (and *limits-watchdog* (bt:thread-alive-p *limits-watchdog*))
    (setf *limits-watchdog-stop* nil
          *limits-watchdog*
          (bt:make-thread
           (lambda ()
             (loop until *limits-watchdog-stop*
                   do (sleep 0.25)
                      (unless *limits-watchdog-stop*
                        (handler-case (limits-watchdog-tick)
                          (error (e)
                            (format *error-output* "~&[limits] watchdog: ~a~%" e))))))
           :name "hunchen3-limits-watchdog"))
    (format *error-output* "~&[limits] watchdog started~%"))
  *limits-watchdog*)

(defun wait-for-thread-exit (thread seconds)
  "Wait up to SECONDS for THREAD to finish; T when it did.

   Not BT:JOIN-THREAD: bordeaux-threads 0.9 takes a single argument, so
   (bt:join-thread thread :timeout 2) signals instead of waiting — and inside
   an IGNORE-ERRORS it looks like a clean stop while the thread keeps running."
  (let ((deadline (+ (get-internal-real-time)
                     (* seconds internal-time-units-per-second))))
    (loop
      (unless (and thread (bt:thread-alive-p thread)) (return t))
      (when (>= (get-internal-real-time) deadline) (return nil))
      (sleep 0.02))))

(defun limits-stop-watchdog ()
  "Ask the watchdog to stop and wait for it, briefly (acceptor shutdown and
   the test suite's cleanup)."
  (let ((thread *limits-watchdog*))
    (setf *limits-watchdog-stop* t
          *limits-watchdog* nil)
    (wait-for-thread-exit thread 2)))
