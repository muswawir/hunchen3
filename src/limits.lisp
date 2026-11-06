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
;;; In addition to the three stages above (which stay numbered as they are),
;;; a BODY PROGRESS deadline bounds request bodies (uploads), nginx
;;; client_body_timeout semantics: once the head is parsed, each request
;;; with a body gets BODY-TIMEOUT wall-clock seconds of *no progress*
;;; before the connection is cut with a 408. Every byte received extends
;;; the deadline, so a legitimate 2 GB upload on a slow link survives as
;;; long as it keeps moving, while a client that sends a complete head and
;;; then dribbles one byte at a time is cut. Only request bodies are timed:
;;; an SSE reply (or any long-lived response) with no request body is never
;;; armed and can stream for minutes. A body that arrives completely well
;;; within the window is never touched. Off by default (0 = disabled, the
;;; same convention as the caps), because an operator who never opts in
;;; gets byte-for-byte the old behaviour.
;;;
;;; The kill itself reuses the one lock and the one watchdog thread: at
;;; the deadline the watchdog releases the slot, records the kill and
;;; shuts the read side of the socket (the write side stays open), which
;;; wakes the worker blocked reading the body. The body stream wrapper
;;; turns that wakeup into a 408 written the low-level way — like the body
;;; ceiling in server.lisp, a refusal that waited for the body would not be
;;; a bound — and closes the connection. A socket whose worker never comes
;;; back to read (a handler streaming SSE while a body sits unread) is
;;; closed outright a few seconds later by the same watchdog sweep, so a
;;; kill never parks a connection.
;;;
;;; In addition to the three stages above (which stay numbered as they are),
;;; an opt-in token bucket bounds the REQUEST rate per peer — nginx limit_req
;;; with nodelay semantics. Each admitted connection consumes one token for
;;; its peer key; the bucket refills at RATE tokens/second up to BURST, from
;;; a timestamp, never by sleeping. An empty bucket sheds the connection at
;;; once with a 503 and a Retry-After computed from the deficit: no delay,
;;; bounded or otherwise, so a fast peer cannot park a worker by waiting.
;;; Rejection happens before any counting, so it holds no watchdog slot and
;;; leaks no admission count. Off by default (RATE and BURST are both 0) —
;;; see LIMITS-ADMIT-KEY and the `Rate limiting' section of docs/limits.md.
;;;
;;; One token covers one admitted connection, which is one request for
;;; Connection: close traffic; requests reusing a keep-alive connection
;;; share that connection's token. The per-peer concurrency cap above is
;;; what bounds simultaneous keep-alive abusers.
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
;;;   HUNCHEN3_BODY_TIMEOUT=0         seconds of NO PROGRESS on a request
;;;                                   body before a 408 (0 = off)
;;;   HUNCHEN3_RATE_LIMIT=0           admitted connections/second per peer (float allowed, 0 = off)
;;;   HUNCHEN3_RATE_BURST=0           bucket capacity per peer (0 = off)

(in-package #:hunchen3)

;;; ---------------------------------------------------------------------
;;; Configuration
;;; ---------------------------------------------------------------------

(defstruct (limits-config (:constructor make-limits-config))
  "One snapshot of the admission policy. 0 or NIL means unlimited.
   RATE-LIMIT (requests/second, float allowed) and RATE-BURST (bucket
   capacity) are the token bucket; both must be positive for it to run.
   BODY-TIMEOUT is seconds of no-progress on a request body before the
   connection is cut with a 408; 0 or NIL disables it."
  (enabled t)
  (max-connections 400 :type (or null integer))
  (max-per-ip 32 :type (or null integer))
  (loopback-exempt t)
  (first-byte-timeout 10 :type (or null integer))
  (head-timeout 15 :type (or null integer))
  (body-timeout 0 :type (or null integer))
  (rate-limit nil :type (or null real))
  (rate-burst nil :type (or null integer)))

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

(defun %limits-env-float (name default)
  "Float from the environment (0 allowed), DEFAULT when unset or junk.
   READ-FROM-STRING with *READ-EVAL* bound off, so `#.' can never eval here."
  (let ((raw (uiop:getenv name)))
    (if (null raw)
        default
        (or (ignore-errors
              (let ((*read-eval* nil))
                (let ((v (read-from-string (string-trim " " raw))))
                  (when (typep v 'real) v))))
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
               :head-timeout (%limits-env-int "HUNCHEN3_HEAD_TIMEOUT" 15)
               :body-timeout (%limits-env-int "HUNCHEN3_BODY_TIMEOUT" 0)
               :rate-limit (%limits-env-float "HUNCHEN3_RATE_LIMIT" 0)
               :rate-burst (%limits-env-int "HUNCHEN3_RATE_BURST" 0))))
    (setf *limits-config* cfg)
    (format t "~&[limits] ~:[on~;off~] max=~a per-ip=~a loopback-exempt=~:[no~;yes~] first-byte=~as head=~as body=~a rate=~a burst=~a~%"
            off
            (or (limits-config-max-connections cfg) 'unlimited)
            (or (limits-config-max-per-ip cfg) 'unlimited)
            (limits-config-loopback-exempt cfg)
            (or (limits-config-first-byte-timeout cfg) 'none)
            (or (limits-config-head-timeout cfg) 'none)
            (let ((b (limits-config-body-timeout cfg)))
              (if (and b (plusp b)) (format nil "~as" b) "off"))
            (or (limits-config-rate-limit cfg) 'off)
            (or (limits-config-rate-burst cfg) 'off))
    (finish-output)
    cfg))

(defun limits-configure (&key (enabled t) max-connections max-per-ip
                               (loopback-exempt t) first-byte-timeout head-timeout
                               (body-timeout 0) rate-limit rate-burst)
  "Rebind the policy directly (the tests use this); returns the new config.
   A cap of 0 or NIL means unlimited — 0 is a real number in Lisp, so the
   check is PLUSP, not truthiness. The rate bucket runs only when RATE-LIMIT
   and RATE-BURST are both positive."
  (setf *limits-config*
        (make-limits-config
         :enabled enabled
         :max-connections max-connections
         :max-per-ip max-per-ip
         :loopback-exempt (not (null loopback-exempt))
         :first-byte-timeout first-byte-timeout
         :head-timeout head-timeout
         :body-timeout body-timeout
         :rate-limit rate-limit
         :rate-burst rate-burst)))

;;; ---------------------------------------------------------------------
;;; State
;;; ---------------------------------------------------------------------

;;; An admission record. KIND is :GATE (no first byte yet), :HEAD (bytes
;;; arrived, head not parsed), :BODY (head parsed, body not yet fully read)
;;; or :NONE (not timed — head parsed with no body, or the body already
;;; complete — but still counted). KEY is the peer key captured at admit
;;; time, because a closed socket can no longer report its peer.
(defstruct (limits-bucket (:constructor make-limits-bucket (tokens updated)))
  "One peer's token state. TOKENS is the current fill (double-float);
   UPDATED is the LIMITS-NOW it was computed at, so refill comes from a
   timestamp and the hot path never sleeps."
  (tokens 0.0d0 :type double-float)
  (updated 0 :type real))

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
(defvar *limits-body-timeouts* 0
  "Bodies cut for making no progress (answered 408 where the worker was
   still reading; closed outright when it never came back).")
(defvar *limits-body-killed* (make-hash-table :test #'eq)
  "usocket -> LIMITS-NOW of the body kill. The watchdog releases the
   admission slot at once (so accounting never leaks) but the worker still
   owns the stream, so the dead socket cannot be closed until the worker
   has answered 408 — or until the grace below expires, whichever comes
   first. Membership here is what turns the worker's EOF into a 408
   instead of a silently truncated body.")
(defparameter *limits-body-kill-grace* 5
  "Seconds a body-killed socket may stay open for its worker to answer
   408 before the watchdog closes it outright. Bounds the pathological
   case — a handler that streams a response while a body sits unread and
   so never touches the body stream — to one grace period, not forever.")
(defvar *limits-rate-limited* 0
  "Connections shed by the token bucket (503 with Retry-After).")
(defvar *limits-rate-buckets* (make-hash-table :test #'equal)
  "Peer key -> LIMITS-BUCKET. Entries outlive the connection — that is the
   point, the bucket remembers recent requests — so unlike *LIMITS-PER-IP*
   this table needs its own bound; see *LIMITS-RATE-MAX-ENTRIES*.")
(defparameter *limits-rate-max-entries* 4096
  "Hard bound on distinct peer buckets. Inserting past it evicts the
   least-recently-updated bucket, so a peer that never returns is eventually
   forgotten and memory stays O(bound) no matter how many peers arrive.")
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
          :head-timeouts *limits-head-timeouts*
          :body-timeouts *limits-body-timeouts*
          :rate-limited *limits-rate-limited*
          :rate-peers (hash-table-count *limits-rate-buckets*))))

(defun limits-reset ()
  "Zero every counter and forget the tables (tests). Builds the plist inside
   the lock: calling LIMITS-STATS here would re-enter a non-recursive lock."
  (bt:with-lock-held (*limits-lock*)
    (clrhash *limits-per-ip*)
    (clrhash *limits-armed*)
    (clrhash *limits-body-killed*)
    (clrhash *limits-rate-buckets*)
    (setf *limits-live* 0
          *limits-shed* 0
          *limits-gate-timeouts* 0
          *limits-head-timeouts* 0
          *limits-body-timeouts* 0
          *limits-rate-limited* 0
          *limits-clock-start* (get-internal-real-time))
    (list :live *limits-live*
          :armed 0
          :peers 0
          :shed 0
          :gate-timeouts 0
          :head-timeouts 0
          :body-timeouts 0
          :rate-limited 0
          :rate-peers 0)))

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
;;; Request rate: token bucket (nginx limit_req, nodelay)
;;; ---------------------------------------------------------------------
;;;
;;; One bucket per peer key: RATE tokens/second refill up to BURST, one
;;; token per admitted connection. Empty means an immediate 503 with a
;;; Retry-After computed from the deficit — never a wait. New peers start
;;; full, so the first BURST requests pass and then the rate binds.
;;;
;;; Everything here runs under *LIMITS-LOCK*: the same single lock (and the
;;; same single watchdog thread, which this never touches) as the rest of
;;; the layer. The steady-state path — an existing peer with tokens — does
;;; no allocation: one hash lookup and two float slots updated in place.

(defun %rate-caps (cfg)
  "The (RATE BURST) pair, or NIL when the bucket is off: both must be positive."
  (let ((rate (limits-config-rate-limit cfg))
        (burst (limits-config-rate-burst cfg)))
    (when (and rate burst (plusp rate) (plusp burst))
      (values rate burst))))

(defun %rate-exempt-p (cfg key)
  "NIL keys (no peer to bill) and exempt loopback never touch the bucket."
  (or (null key)
      (and (limits-config-loopback-exempt cfg) (%loopback-key-p key))))

(defun %rate-evict-one-locked ()
  "Drop one bucket to make room. The lock must be held; this runs only
   when the table is full, so it stays off the hot path. Eviction is
   arbitrary (the first entry yielded), not LRU: a full-table scan under
   the admit lock would cost every new peer ~100us precisely while under
   distributed pressure, and precision buys nothing — an evicted peer
   simply restarts with a full bucket on its next request."
  (block nil
    (maphash (lambda (k b)
               (declare (ignore b))
               (remhash k *limits-rate-buckets*)
               (return nil))
             *limits-rate-buckets*)))

(defun %rate-fill (bucket rate burst now)
  "Current fill of BUCKET at NOW, refilled from its timestamp."
  (min (coerce burst 'double-float)
       (+ (limits-bucket-tokens bucket)
          (* (coerce rate 'double-float)
             (coerce (- now (limits-bucket-updated bucket)) 'double-float)))))

(defun %rate-allow-locked (key rate burst now)
  "Consume one token for KEY. The lock must be held. Returns (values
   ALLOWED-P RETRY-AFTER): RETRY-AFTER is the deficit in seconds and is
   meaningful only when denied. A denial consumes nothing."
  (let ((bucket (gethash key *limits-rate-buckets*)))
    (unless bucket
      (when (>= (hash-table-count *limits-rate-buckets*) *limits-rate-max-entries*)
        (%rate-evict-one-locked))
      (setf bucket (make-limits-bucket (coerce burst 'double-float) now)
            (gethash key *limits-rate-buckets*) bucket))
    (let ((fill (%rate-fill bucket rate burst now)))
      (setf (limits-bucket-tokens bucket) (if (>= fill 1.0d0) (- fill 1.0d0) fill)
            (limits-bucket-updated bucket) now)
      (if (>= fill 1.0d0)
          (values t 0.0d0)
          (values nil (/ (- 1.0d0 fill) (coerce rate 'double-float)))))))

(defun %rate-deny-locked-p (cfg key)
  "The nodelay check, under *LIMITS-LOCK*: consume one token for KEY, or
   count the shed. Returns T when the connection must be refused with
   :RATE-LIMITED. Exempt, keyless and disabled configurations never deny."
  (multiple-value-bind (rate burst) (%rate-caps cfg)
    (if (or (null rate) (%rate-exempt-p cfg key))
        nil
        (multiple-value-bind (allowed retry)
            (%rate-allow-locked key rate burst (limits-now))
          (declare (ignore retry))
          (if allowed
              nil
              (progn (incf *limits-rate-limited*) t))))))

(defun limits-rate-retry-after (key &optional (now (limits-now)))
  "Seconds until KEY holds a token, without consuming one — what LIMITS-SHED
   puts in Retry-After. 0 when a request could pass right now (unknown keys
   start full, hence 0)."
  (let ((cfg *limits-config*))
    (multiple-value-bind (rate burst) (%rate-caps cfg)
      (if (or (null rate) (%rate-exempt-p cfg key))
          0
          (bt:with-lock-held (*limits-lock*)
            (let ((bucket (gethash key *limits-rate-buckets*)))
              (if (null bucket)
                  0
                  (let ((fill (%rate-fill bucket rate burst now)))
                    (if (>= fill 1.0d0)
                        0
                        (/ (- 1.0d0 fill) (coerce rate 'double-float)))))))))))

(defun limits-rate-retry-after-for-sock (sock)
  "Integer Retry-After for a just-shed socket, from its peer's deficit. The
   shed lands microseconds after the denial, so the ceiling is the same one
   the check saw; 1 when the peer cannot be read."
  (let ((key (limits-peer-key sock)))
    (if (null key)
        1
        (max 1 (ceiling (limits-rate-retry-after key))))))

;;; ---------------------------------------------------------------------
;;; Admission
;;; ---------------------------------------------------------------------

(defun %cap (n)
  "A cap, or NIL when it is 0/unset — 0 disables that limb."
  (and n (plusp n) n))

(defun limits-admit-key (key)
  "Decide for one peer key. Returns :OK, :CONNECTION-CAP, :IP-CAP or
   :RATE-LIMITED, and counts the connection only when it says :OK. The caps
   are checked before the rate, so a rejection lands in exactly one counter.
   A rate rejection consumes no token and no admission count: the socket is
   never armed, so there is nothing for LIMITS-RELEASE to give back and no
   watchdog slot is ever held. The rate binds exactly when COUNTED does —
   keyless and loopback-exempt peers skip both."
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
        ((and counted (%rate-deny-locked-p cfg key))
         :rate-limited)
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
        (let* ((key (limits-peer-key sock)))
          (multiple-value-bind (verdict) (limits-admit-key key)
            (if (not (eq verdict :ok))
                (values verdict nil)
                (let* ((deadline (and (limits-config-first-byte-timeout cfg)
                                      (+ (limits-now) (limits-config-first-byte-timeout cfg))))
                       (armed (make-limits-entry :gate deadline key)))
                  (setf (gethash sock *limits-armed*) armed)
                  (values :ok deadline))))))))

(defun limits-release (sock)
  "Stop counting SOCK. Idempotent; T when this call did the release.
   Also clears any body-kill flag: every connection end passes through
   here (PROCESS-CONNECTION :around), so a killed socket can never leave
   its flag behind even when its worker never read again."
  (bt:with-lock-held (*limits-lock*)
    (remhash sock *limits-body-killed*)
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
  "The request head is parsed and either no body is expected or the body
   is already complete: stop timing it. The connection stays counted
   until it closes, so the caps keep seeing it (and an SSE stream or a
   long-lived h2 connection is never cut for being quiet)."
  (when sock
    (bt:with-lock-held (*limits-lock*)
      (let ((entry (gethash sock *limits-armed*)))
        (when entry
          (setf (limits-entry-kind entry) :none
                (limits-entry-deadline entry) nil))))))

;;; ---------------------------------------------------------------------
;;; Body progress: nginx client_body_timeout
;;; ---------------------------------------------------------------------
;;;
;;; The head deadline stops a trickler that never finishes its headers.
;;; A client that sends a complete head and then dribbles the BODY one
;;; byte at a time is the same attack one level down — and SO_RCVTIMEO
;;; cannot fix it either, for the same reason: it bounds one recv, so a
;;; dribble resets it forever.
;;;
;;; The bound is on PROGRESS, not on total body time: each byte received
;;; moves the deadline BODY-TIMEOUT seconds into the future, so a 2 GB
;;; upload on a slow link survives as long as it keeps moving, while a
;;; body that makes no progress for BODY-TIMEOUT seconds is cut. A body
;;; that arrives completely well within the window extends nothing and
;;; is never touched; with BODY-TIMEOUT 0 (the default) nothing is armed
;;; and the layer behaves byte-for-byte as before.
;;;
;;; Only request bodies are timed. A response stream (SSE, websocket,
;;; chunked reply) with no request body is never armed, and the arm is
;;; dropped the moment the body is fully read — before the handler starts
;;; streaming — so a long-lived reply is never cut for being quiet.
;;;
;;; Mechanism, reusing the one lock and the one watchdog thread:
;;;
;;;   * LIMITS-CALL-WITH-BODY-GUARD (run by PROCESS-REQUEST :around in
;;;     server.lisp) arms the connection :BODY when the parsed head
;;;     announces one, and swaps the request's content stream for a
;;;     BODY-PROGRESS-STREAM that extends the deadline as bytes flow.
;;;   * At the deadline the watchdog LIMITS-KILL-BODYs the socket:
;;;     release the slot (accounting stays exact — the slot is freed
;;;     exactly once, here or in the connection unwind), remember the
;;;     kill, and shut the READ side only. The worker blocked in the body
;;;     read wakes with EOF while the write side is still open.
;;;   * The wrapper turns that EOF into a BODY-TIMEOUT condition (an early
;;;     EOF with no kill flag is just a client that went away, and keeps
;;;     the old partial-body behaviour). The guard answers 408 the
;;;     low-level way — direct bytes on *HUNCHENTOOT-STREAM*, like the
;;;     body ceiling's refusal, because Hunchentoot's SEND-RESPONSE drains
;;;     the request body first and a refusal that waits for the body is
;;;     not a bound — marks the headers sent so no second reply follows,
;;;     and hangs up (Connection: close, *FINISH-PROCESSING-SOCKET*).
;;;   * A socket whose worker never reads again (a handler streaming SSE
;;;     while a body sits unread) is closed outright by the same watchdog
;;;     once *LIMITS-BODY-KILL-GRACE* passes, so a kill never parks a
;;;     connection.

(define-condition body-timeout (error)
  ((socket :initarg :socket :reader body-timeout-socket))
  (:report (lambda (c s)
               (format s "Request body made no progress (socket ~a)"
                       (body-timeout-socket c)))))

(defparameter *limits-body-note-bytes* 4096
  "Bytes of body flow between deadline extensions. Progress notes take
   the limits lock, so a per-byte note would serialize a fast upload on
   it; 4K of granularity keeps a 2 GB body to ~500k cheap notes while a
   dribble is still cut within microseconds of its deadline.")

(defun limits-body-timeout-secs ()
  "The configured no-progress budget, or NIL when the bound is off."
  (let ((cfg *limits-config*))
    (when (and cfg (limits-config-enabled cfg))
      (let ((b (limits-config-body-timeout cfg)))
        (when (and b (plusp b)) b)))))

(defun limits-body-expected-length (request)
  "How many body octets REQUEST announces: the Content-Length value when
   positive, :UNKNOWN for a finally-chunked Transfer-Encoding, or NIL
   when no body is expected or the bound is off. Only the hunchen3
   server acceptor path arms (h2c/h2 manage their own connections)."
  (when (limits-body-timeout-secs)
    (let ((headers (hunchentoot:headers-in request)))
      (let ((clen (cdr (assoc :content-length headers :test #'eq)))
            (te (cdr (assoc :transfer-encoding headers :test #'eq))))
        (cond ((let ((n (and clen
                             (ignore-errors
                               (parse-integer clen :junk-allowed t)))))
                 (and n (plusp n) n)))
              ((and te (transfer-coding-final-chunked-p te))
               :unknown)
              (t nil))))))

(defun limits-arm-body (sock)
  "The head is parsed and a body is expected: the body now has
   BODY-TIMEOUT seconds of no-progress before the cut."
  (let ((secs (limits-body-timeout-secs)))
    (when (and secs sock)
      (bt:with-lock-held (*limits-lock*)
        (let ((entry (gethash sock *limits-armed*)))
          (when entry
            (setf (limits-entry-kind entry) :body
                  (limits-entry-deadline entry) (+ (limits-now) secs))))))))

(defun limits-note-body-progress (sock)
  "A body byte flowed: the deadline moves BODY-TIMEOUT seconds out.
   Called throttled (see *LIMITS-BODY-NOTE-BYTES*), and only while the
   entry is still :BODY — after completion or a kill it is a no-op."
  (let ((secs (limits-body-timeout-secs)))
    (when (and secs sock)
      (bt:with-lock-held (*limits-lock*)
        (let ((entry (gethash sock *limits-armed*)))
          (when (and entry (eq (limits-entry-kind entry) :body))
            (setf (limits-entry-deadline entry) (+ (limits-now) secs))))))))

(defun limits-body-killed-p (sock)
  "Has the watchdog cut SOCK's body and is the worker's 408 still due?"
  (bt:with-lock-held (*limits-lock*)
    (not (null (gethash sock *limits-body-killed*)))))

(defun limits-consume-body-kill (sock)
  "The worker answered the kill: forget it. T when one was pending."
  (bt:with-lock-held (*limits-lock*)
    (when (gethash sock *limits-body-killed*)
      (remhash sock *limits-body-killed*)
      t)))

(defun limits-kill-body (sock)
  "Cut a dribbling body: release the slot, remember the kill so the
   blocked read turns into a 408 instead of a truncated body, count it,
   and shut the read side so the worker wakes NOW. The write side stays
   open so the worker can still answer. Re-checks kind and deadline under
   the lock: a watchdog snapshot may be stale by one tick, and a body
   that completed in the meantime must never be killed. T when cut."
  (let ((killed nil))
    (bt:with-lock-held (*limits-lock*)
      (let ((entry (gethash sock *limits-armed*)))
        (when (and entry
                     (eq (limits-entry-kind entry) :body)
                     (let ((d (limits-entry-deadline entry)))
                       (and d (>= (limits-now) d))))
          ;; The LIMITS-RELEASE bookkeeping, inline: RELEASE would clear
          ;; the flag this kill is about to set.
          (remhash sock *limits-armed*)
          (when (plusp *limits-live*) (decf *limits-live*))
          (let ((key (limits-entry-key entry)))
            (when key
              (let ((n (gethash key *limits-per-ip* 0)))
                (cond ((<= n 1) (remhash key *limits-per-ip*))
                      (t (setf (gethash key *limits-per-ip*) (1- n)))))))
          (setf (gethash sock *limits-body-killed*) (limits-now))
          (incf *limits-body-timeouts*)
          (setf killed t))))
    (when killed
      (ignore-errors (usocket:socket-shutdown sock :input)))
    killed))

(defun limits-sweep-body-killed ()
  "Close body-killed sockets whose worker never answered (grace passed).
   The dribble case is answered in milliseconds; this bounds only the
   pathological one — a response streaming while a body sits unread — to
   one grace period instead of forever. Returns how many were closed."
  (let ((now (limits-now))
        (due '()))
    (bt:with-lock-held (*limits-lock*)
      (maphash (lambda (sock t0)
                 (when (>= now (+ t0 *limits-body-kill-grace*))
                   (push sock due)))
               *limits-body-killed*))
    (loop for sock in due count
           (when (bt:with-lock-held (*limits-lock*)
                     (when (gethash sock *limits-body-killed*)
                       (remhash sock *limits-body-killed*)
                       t))
             (ignore-errors (usocket:socket-close sock))
             t))))

;;; ---- the progress-tracking body stream ----

(defclass body-progress-stream
    (trivial-gray-streams:fundamental-binary-input-stream)
  ((inner :initarg :inner :reader body-stream-inner)
   (socket :initarg :socket :reader body-stream-socket)
   (expected :initarg :expected :accessor body-stream-expected)
   (total :initform 0 :accessor body-stream-total)
   (since-note :initform 0 :accessor body-stream-since-note)
   (closed-p :initform nil :accessor body-stream-closed-p))
  (:documentation "Wraps a request's content stream while its body drains.
   Counts octets toward EXPECTED (an integer, or :UNKNOWN for chunked);
   every *LIMITS-BODY-NOTE-BYTES* extend the watchdog deadline, reaching
   EXPECTED (or a clean EOF for :UNKNOWN) disarms it, and an EOF past a
   watchdog kill signals BODY-TIMEOUT instead of truncating. CLOSE marks
   only the wrapper — the connection unwind still owns the inner stream."))

(defmethod cl:stream-element-type ((s body-progress-stream))
  '(unsigned-byte 8))

(defun %body-note-got (s n)
  "N body octets flowed: count them, extend the deadline throttled, and
   disarm the moment a known length is complete (before the handler can
   start streaming a long reply on a finished body)."
  (incf (body-stream-total s) n)
  (incf (body-stream-since-note s) n)
  (let ((expected (body-stream-expected s)))
    (when (and (integerp expected) (>= (body-stream-total s) expected))
      (setf (body-stream-expected s) :done)
      (limits-disarm (body-stream-socket s))
      (setf (body-stream-since-note s) 0)
      (return-from %body-note-got nil)))
  (when (>= (body-stream-since-note s) *limits-body-note-bytes*)
    (setf (body-stream-since-note s) 0)
    (limits-note-body-progress (body-stream-socket s))))

(defun %body-note-eof (s)
  "The inner stream ended. A kill in force means the watchdog cut us:
   signal so the guard answers 408. A clean end of an unknown-length
   (chunked) body disarms — the body is complete. Anything else is a
   client that went away early, and keeps the old short-read behaviour."
  (cond ((limits-body-killed-p (body-stream-socket s))
         (error 'body-timeout :socket (body-stream-socket s)))
        ((eq (body-stream-expected s) :unknown)
         (setf (body-stream-expected s) :done)
         (limits-disarm (body-stream-socket s))
         :eof)
        (t :eof)))

(defmethod trivial-gray-streams:stream-read-byte ((s body-progress-stream))
  (if (body-stream-closed-p s)
      :eof
      (let ((b (read-byte (body-stream-inner s) nil :eof)))
        (if (eq b :eof)
            (%body-note-eof s)
            (progn (%body-note-got s 1) b)))))

(defmethod sb-gray:stream-read-sequence ((s body-progress-stream) seq
                                          &optional (start 0) end)
  (let ((end (or end (length seq))))
    (if (body-stream-closed-p s)
        start
        (let ((pos (read-sequence seq (body-stream-inner s)
                                   :start start :end end)))
          (let ((got (- pos start)))
            (when (plusp got) (%body-note-got s got)))
          (if (< pos end)
              ;; Short: the inner stream is at EOF (a blocking socket
              ;; stream fills unless it ended). Complete bodies already
              ;; disarmed above; the rest is kill or early goodbye.
              (progn (%body-note-eof s) pos)
              pos)))))

(defmethod trivial-gray-streams:stream-listen ((s body-progress-stream))
  (or (body-stream-closed-p s)
      (handler-case (listen (body-stream-inner s))
        (error () nil))))

(defmethod cl:close ((s body-progress-stream) &key abort)
  (declare (ignore abort))
  (setf (body-stream-closed-p s) t)
  t)

;;; ---- answering the kill ----

(defparameter +limits-body-timeout-body+ "Request body too slow; closing."
  "The 408 page. One line: the client already proved it cannot read fast.")

(defun limits-answer-body-timeout (sock)
  "Write the 408 for a killed body, the low-level way: direct bytes on
   *HUNCHENTOOT-STREAM*, headers claimed sent so SEND-RESPONSE cannot
   follow with a second reply, Connection: close and the socket marked
   done so the connection hangs up instead of going keep-alive. Never
   waits for the body it is refusing — that is the whole point."
  (let* ((body +limits-body-timeout-body+)
         (head (format nil "HTTP/1.1 408 Request Timeout~C~CContent-Type: text/plain; charset=utf-8~C~CContent-Length: ~D~C~CConnection: close~C~C~C~C"
                         #\Return #\Newline #\Return #\Newline (length body)
                         #\Return #\Newline #\Return #\Newline #\Return #\Newline))
         (stream (and (boundp 'hunchentoot::*hunchentoot-stream*)
                      hunchentoot::*hunchentoot-stream*)))
    (when stream
      (ignore-errors
        (write-sequence (flexi-streams:string-to-octets head :external-format :latin-1)
                        stream)
        (write-sequence (flexi-streams:string-to-octets body :external-format :latin-1)
                        stream)
        (finish-output stream))))
  (when (boundp 'hunchentoot::*headers-sent*)
    (setf hunchentoot::*headers-sent* t))
  (setf hunchentoot::*finish-processing-socket* t)
  (setf (hunchentoot:return-code*) hunchentoot:+http-request-time-out+)
  (limits-consume-body-kill sock)
  nil)

;;; ---------------------------------------------------------------------
;;; Closing: gate pump, watchdog, shedding
;;; ---------------------------------------------------------------------

(defun limits-call-with-body-guard (request thunk)
  "Run THUNK (request processing) under the body progress deadline.
   No body expected, bound off, or no socket: the old disarm-and-run.
   Otherwise the connection is armed :BODY and the request's content
   stream drains through a BODY-PROGRESS-STREAM; a BODY-TIMEOUT from it
   is answered 408 and aborts the request. Always disarms on the way
   out, so a keep-alive connection never carries one request's arm into
   the next."
  (let ((sock *limits-current-socket*))
    (if (null sock)
        (funcall thunk)
        (let ((expected (limits-body-expected-length request)))
          (if (null expected)
              (progn
                (limits-disarm sock)
                (funcall thunk))
              (progn
                (limits-arm-body sock)
                (setf (slot-value request 'hunchentoot::content-stream)
                      (make-instance 'body-progress-stream
                                     :inner (slot-value request
                                                        'hunchentoot::content-stream)
                                     :socket sock
                                     :expected expected))
                (catch 'limits-body-abort
                  (handler-bind ((body-timeout
                                   (lambda (c)
                                     (when (eq (body-timeout-socket c) sock)
                                       (limits-answer-body-timeout sock)
                                       (throw 'limits-body-abort nil)))))
                    (unwind-protect (funcall thunk)
                      (limits-disarm sock))))))))))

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

(defun limits-503 (&optional (retry-after 1))
  "A complete, tiny 503. Nothing here may block the accept loop. RETRY-AFTER
   is integer seconds; the default keeps the historical bytes for cap sheds."
  (let ((body +limits-busy-body+))
    (concatenate 'string
                 "HTTP/1.1 503 Service Unavailable" +limits-crlf+
                 "Content-Type: text/plain; charset=utf-8" +limits-crlf+
                 (format nil "Content-Length: ~D" (length body)) +limits-crlf+
                 "Connection: close" +limits-crlf+
                 (format nil "Retry-After: ~D" retry-after) +limits-crlf+
                 +limits-crlf+
                 body)))

(defun limits-shed (acceptor sock reason)
  "Tell SOCK we cannot take it (one small write, 1 s socket timeouts), then
   close. REASON is :CONNECTION-CAP, :IP-CAP or :RATE-LIMITED and goes to the
   journal via ACCEPTOR: the accept loop runs outside any request, so
   HUNCHENTOOT:*ACCEPTOR* is unbound there and LOG-MESSAGE* would itself
   signal. A :RATE-LIMITED shed carries the bucket deficit as Retry-After,
   recomputed from the peer's bucket (the shed lands microseconds after the
   denial, so the ceiling matches)."
  (handler-case
      (progn
        (hunchentoot::set-timeouts sock 1 1)
        (let ((stream (usocket:socket-stream sock))
              (octets (flexi-streams:string-to-octets
                       (limits-503 (if (eq reason :rate-limited)
                                       (limits-rate-retry-after-for-sock sock)
                                       1))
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

(defun %sock-first-byte-ready-p (sock)
  "True when SOCK's first byte has arrived, without touching the Lisp stream.
   USOCKET:WAIT-FOR-INPUT calls LISTEN on the socket's stream first, and on
   SBCL LISTEN on a buffered socket stream pulls available bytes into the
   Lisp buffer (measured: MSG_PEEK on the fd reads 0 afterwards while LISTEN
   still says T). The TLS handshake reads the raw fd (cl+ssl socket BIO), so
   anything the Lisp buffer ate is lost to it — a gated TLS handshake then
   polls an empty fd forever (cl+ssl's handshake deadline is NIL). Poll the
   fd directly instead: the bytes stay in the kernel until the worker reads."
  #+sbcl
  (let ((fd (ignore-errors
              (sb-bsd-sockets:socket-file-descriptor (usocket:socket sock)))))
    (and fd (sb-sys:wait-until-fd-usable fd :input 0)))
  #-sbcl
  (usocket:wait-for-input sock :ready-only t :timeout 0))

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
          ((%sock-first-byte-ready-p sock)
           (limits-arm-head sock)
           (funcall handoff sock))
          ((and deadline (>= now deadline))
           (bt:with-lock-held (*limits-lock*) (incf *limits-gate-timeouts*))
           (limits-drop sock))
          (t (push entry keep)))))
    (nreverse keep)))

(defun limits-watchdog-tick ()
  "Close every socket whose deadline passed. :NONE entries are only there to
   keep the connection counted, so they never expire. Killed bodies are
   shut on the read side only (the worker still owes the 408); sockets
   whose worker never answers are closed outright once the grace passes.
   Returns how many were closed."
  (let ((expired '())
        (now (limits-now))
        (closed 0))
    (bt:with-lock-held (*limits-lock*)
      (maphash (lambda (sock entry)
                 (let ((kind (limits-entry-kind entry))
                       (deadline (limits-entry-deadline entry)))
                   (when (and deadline (not (eq kind :none)) (>= now deadline))
                     (push (cons kind sock) expired))))
               *limits-armed*))
    (dolist (item expired)
      (destructuring-bind (kind . sock) item
        ;; a :HEAD/:BODY entry is mid-request: its worker owns the stream.
        ;; Count the timeout only when THIS call closed it: the accept
        ;; loop's pump and this watchdog both watch the same table, and the
        ;; snapshot above can be stale by the time we get here — counting
        ;; first over-reported (measured: 160 drops for 120 sockets).
        (case kind
          (:head
           (when (limits-drop sock :close nil)
             (bt:with-lock-held (*limits-lock*) (incf *limits-head-timeouts*))
             (incf closed)))
          (:body
           (when (limits-kill-body sock)
             (incf closed)))
          (t
           (when (limits-drop sock)
             (bt:with-lock-held (*limits-lock*) (incf *limits-gate-timeouts*))
             (incf closed)))))
    (incf closed (limits-sweep-body-killed))
    closed)))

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
