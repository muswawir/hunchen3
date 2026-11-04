;;; rate-test.lisp — the token bucket (nginx limit_req, nodelay).
;;;
;;; The behaviour worth pinning: a peer gets BURST requests and then a 503
;;; with a Retry-After computed from the deficit — never a wait, never a
;;; worker held. After 1/RATE seconds the bucket refills and requests pass
;;; again. Buckets are per peer (one peer's flood never bills another), the
;;; table stays bounded under any number of distinct peers, and with the
;;; knobs unset nothing changes at all: no 503s, no state, byte-identical
;;; 503s for the cap sheds.
;;;
;;; Self-contained: its own probe handler, its own helpers, ephemeral ports.
;;; Nothing here depends on limits-test.lisp being loaded.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-rate-limit
    :description "Token-bucket request rate limiting (limit_req, nodelay).")

(fiveam:in-suite :hunchen3-rate-limit)

(hunchentoot:define-easy-handler (rate-probe :uri "/rate-probe") ()
  (setf (hunchentoot:content-type*) "text/plain")
  "ok")

;;; ---- helpers ---------------------------------------------------------

(defun %rate-read-all (sock &key (timeout 5))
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

(defun %rate-get (port path &key (timeout 5))
  "One request over a fresh connection. Returns (values STATUS RAW MS)."
  (let ((sock (usocket:socket-connect "127.0.0.1" port :element-type '(unsigned-byte 8)))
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
           (let* ((raw (%rate-read-all sock :timeout timeout))
                  (ms (/ (* 1000 (- (get-internal-real-time) start))
                         internal-time-units-per-second)))
             (values (or (ignore-errors
                          (parse-integer raw :start 9 :end 12 :junk-allowed t))
                         :no-status)
                     raw
                     ms)))
      (ignore-errors (usocket:socket-close sock)))))

(defun %rate-retry-after (raw)
  "The Retry-After integer in a raw response head, or NIL."
  (let ((pos (search "Retry-After:" raw)))
    (when pos
      (ignore-errors
        (parse-integer raw :start (+ pos (length "Retry-After:")) :junk-allowed t)))))

(defmacro %with-rate-acceptor ((acc port) &body body)
  "Run BODY with a live acceptor on an ephemeral loopback port. The start is
   retried once after a second, so a lingering socket cannot flake the suite."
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

(defun %rate-hostile-config (&key (rate 1) (burst 3))
  "Caps off, loopback NOT exempt (the tests connect from 127.0.0.1), only the
   bucket binds."
  (limits-configure :enabled t
                    :max-connections 0 :max-per-ip 0
                    :loopback-exempt nil
                    :first-byte-timeout 5 :head-timeout 5
                    :rate-limit rate :rate-burst burst))

;;; ---- live: burst, then 503 with Retry-After --------------------------

(fiveam:test rate-burst-then-503-with-retry-after
  "BURST requests pass; the next is shed at once with a 503 whose Retry-After
   matches the deficit (rate 1/s, burst 3: deficit ~1 token -> 1 second)."
  (%rate-hostile-config :rate 1 :burst 3)
  (limits-reset)
  (%with-rate-acceptor (acc port)
    (dotimes (i 3)
      (multiple-value-bind (status raw) (%rate-get port "/rate-probe")
        (fiveam:is (eql 200 status) "burst request ~d passes" (1+ i))
        (fiveam:is (null (%rate-retry-after raw)) "no Retry-After on success")))
    (multiple-value-bind (status raw ms) (%rate-get port "/rate-probe")
      (fiveam:is (eql 503 status) "the request past burst is shed")
      (fiveam:is (search "busy" raw) "and says so")
      (fiveam:is (eql 1 (%rate-retry-after raw))
                 "Retry-After is the deficit over the rate: ~as/1/s"
                 (or (%rate-retry-after raw) "?"))
      (fiveam:is (< ms 500) "nodelay: the shed is immediate, never a wait"))
    (fiveam:is (= 1 (getf (limits-stats) :rate-limited))
               "the shed is counted apart from :shed")
    (fiveam:is (= 0 (getf (limits-stats) :shed))
               "cap counters are untouched by rate sheds")))

;;; ---- live: refill, measured with scheduling tolerance ----------------

(fiveam:test rate-refill-allows-again
  "At 2 req/s with burst 1, the token comes back after ~0.5 s: an immediate
   retry is still 503, a patient one is 200. Bounds are generous by design —
   scheduling jitter must never flake this."
  (%rate-hostile-config :rate 2 :burst 1)
  (limits-reset)
  (%with-rate-acceptor (acc port)
    (multiple-value-bind (status) (%rate-get port "/rate-probe")
      (fiveam:is (eql 200 status) "first request takes the token"))
    (multiple-value-bind (status) (%rate-get port "/rate-probe")
      (fiveam:is (eql 503 status) "the token is spent: immediate retry is shed"))
    (let ((t0 (get-internal-real-time))
          (status nil))
      (loop repeat 80
            do (setf status (%rate-get port "/rate-probe"))
            when (eql 200 status) do (return)
            do (sleep 0.05))
      (let ((elapsed (/ (- (get-internal-real-time) t0)
                        internal-time-units-per-second)))
        (fiveam:is (eql 200 status) "the bucket refills and requests pass again")
        (fiveam:is (< elapsed 3.0)
                   "refill took ~,2fs against a 0.5 s rate (slack for slow boxes)"
                   elapsed)
        (fiveam:is (> elapsed 0.15)
                   "refill took ~,2fs: it really waited, it was not instant"
                   elapsed)))))

;;; ---- unit: peers are independent -------------------------------------

(fiveam:test rate-peers-independent
  "One peer's flood never bills another peer: separate buckets per key."
  (limits-configure :enabled t :max-connections 0 :max-per-ip 0
                    :loopback-exempt nil
                    :first-byte-timeout 5 :head-timeout 5
                    :rate-limit 1 :rate-burst 2)
  (limits-reset)
  (fiveam:is (eq :ok (limits-admit-key "10.0.0.1")))
  (fiveam:is (eq :ok (limits-admit-key "10.0.0.1")))
  (fiveam:is (eq :rate-limited (limits-admit-key "10.0.0.1"))
             "burst spent: this peer is shed")
  (fiveam:is (eq :ok (limits-admit-key "10.0.0.2"))
             "another peer has its own bucket")
  (let ((st (limits-stats)))
    (fiveam:is (= 1 (getf st :rate-limited)))
    (fiveam:is (= 3 (getf st :live))
               "only admitted connections are counted — the shed holds no slot")))

;;; ---- unit: Retry-After comes from the deficit (fractional rate) ------

(fiveam:test rate-retry-after-from-deficit
  "At 0.5 req/s a spent token means ~2 s: the header is the deficit over the
   rate, not a constant."
  (limits-configure :enabled t :max-connections 0 :max-per-ip 0
                    :loopback-exempt nil
                    :first-byte-timeout 5 :head-timeout 5
                    :rate-limit 0.5 :rate-burst 1)
  (limits-reset)
  (fiveam:is (eq :ok (limits-admit-key "10.7.7.7")))
  (fiveam:is (eq :rate-limited (limits-admit-key "10.7.7.7")))
  (let ((retry (limits-rate-retry-after "10.7.7.7")))
    (fiveam:is (<= 1.0 retry 3.0)
               "deficit ~1 token at 0.5/s reads ~,2fs" retry))
  (fiveam:is (= 0 (limits-rate-retry-after "unknown-peer"))
             "an unknown peer starts full: no wait"))

;;; ---- live: disabled by default ---------------------------------------

(fiveam:test rate-disabled-by-default
  "With the knobs unset the bucket does not exist: every request passes, no
   state accumulates, and the cap 503 is byte-for-byte what it always was."
  (limits-configure :enabled t :max-connections 0 :max-per-ip 0
                    :loopback-exempt t
                    :first-byte-timeout 5 :head-timeout 5)
  (limits-reset)
  (%with-rate-acceptor (acc port)
    (dotimes (i 10)
      (multiple-value-bind (status) (%rate-get port "/rate-probe")
        (fiveam:is (eql 200 status) "request ~d passes with the bucket off" (1+ i)))))
  (let ((st (limits-stats)))
    (fiveam:is (= 0 (getf st :rate-limited)))
    (fiveam:is (= 0 (getf st :rate-peers)) "no bucket was ever created"))
  (fiveam:is (search "Retry-After: 1" (limits-503))
             "the default 503 keeps its historical bytes"))

;;; ---- unit: the table is bounded --------------------------------------

(fiveam:test rate-table-bounded
  "500 distinct peers against a 128-bucket table: the count sits at the
   bound and the newest bucket survives. Eviction is arbitrary (first
   entry yielded), not LRU — a full-table scan under the admit lock
   would tax every new peer precisely under distributed pressure —
   so there is deliberately no assertion about WHICH old entry is gone."
  (fiveam:is (= 4096 *limits-rate-max-entries*)
             "the production bound is documented here, not just in code")
  (let ((*limits-rate-max-entries* 128))
    (limits-configure :enabled t :max-connections 0 :max-per-ip 0
                      :loopback-exempt nil
                      :first-byte-timeout 5 :head-timeout 5
                      :rate-limit 1000 :rate-burst 2)
    (limits-reset)
    ;; Synthetic timestamps (strictly increasing): scheduling jitter
    ;; cannot flake the fill math. Eviction ORDER is not asserted —
    ;; arbitrary eviction makes no promise about which old entry goes.
    (bt:with-lock-held (*limits-lock*)
      (loop for i below 500 for now from 1000 by 1
            do (%rate-allow-locked (format nil "peer-~d" i) 1000 2 now)))
    (fiveam:is (= (hash-table-count *limits-rate-buckets*) 128)
               "one bucket evicted per over-bound insert: exactly at bound")
    (fiveam:is (not (null (gethash "peer-499" *limits-rate-buckets*)))
               "the newest bucket survives: eviction precedes insertion")))

;;; ---- unit: loopback exemption ----------------------------------------

(fiveam:test rate-loopback-exempt
  "With LOOPBACK-EXEMPT on, 127.0.0.1 and ::1 never touch the bucket — the
   operator's probes cannot spend the budget."
  (limits-configure :enabled t :max-connections 0 :max-per-ip 0
                    :loopback-exempt t
                    :first-byte-timeout 5 :head-timeout 5
                    :rate-limit 1 :rate-burst 1)
  (limits-reset)
  (dotimes (i 5)
    (fiveam:is (eq :ok (limits-admit-key "127.0.0.1")))
    (fiveam:is (eq :ok (limits-admit-key "::1"))))
  (let ((st (limits-stats)))
    (fiveam:is (= 0 (getf st :rate-limited)))
    (fiveam:is (= 0 (getf st :rate-peers)) "exempt peers create no buckets")))

;;; ---- unit: env knobs ---------------------------------------------------

(fiveam:test rate-env-knobs
  "HUNCHEN3_RATE_LIMIT takes floats (fractional rates are the point),
   HUNCHEN3_RATE_BURST takes ints, junk falls back to the default."
  (unwind-protect
       (progn
         (sb-posix:setenv "HUNCHEN3_RATE_LIMIT" "2.5" 1)
         (sb-posix:setenv "HUNCHEN3_RATE_BURST" "4" 1)
         (let ((cfg (limits-configure-from-env)))
           (fiveam:is (= 2.5 (limits-config-rate-limit cfg)))
           (fiveam:is (= 4 (limits-config-rate-burst cfg))))
         (sb-posix:setenv "HUNCHEN3_RATE_LIMIT" "bogus" 1)
         (sb-posix:setenv "HUNCHEN3_RATE_BURST" "" 1)
         (let ((cfg (limits-configure-from-env)))
           (fiveam:is (= 0 (limits-config-rate-limit cfg)) "junk rate -> default")
           (fiveam:is (= 0 (limits-config-rate-burst cfg)) "junk burst -> default")))
         (sb-posix:setenv "HUNCHEN3_RATE_LIMIT" "0" 1)
         (sb-posix:setenv "HUNCHEN3_RATE_BURST" "0" 1)
         (let ((cfg (limits-configure-from-env)))
           (fiveam:is (null (%rate-caps cfg)) "0/0 means the bucket is off")))
    (sb-posix:unsetenv "HUNCHEN3_RATE_LIMIT")
    (sb-posix:unsetenv "HUNCHEN3_RATE_BURST"))
