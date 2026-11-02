;;; quic-pto-test.lisp — regression tests for QUIC loss recovery on slow paths.
;;;
;;; The WAN collapse (500 ms RTT, a few percent loss: every H3 GET ~23 s,
;;; connect ~10 s) was a fixed 200 ms PTO with no RTT measurement. Any RTT
;;; above 200 ms fired spuriously on every packet, kept Initial/Handshake
;;; inflight alive forever, coalesced every 1-RTT flush with a padded
;;; Initial into a fragmented >2400-byte datagram, and backed the timer off
;;; to 3.2 s via the Initial-only counter. Loopback (RTT ~1 ms) never fired,
;;; so the suites stayed green.
;;;
;;; These tests pin the fix without any network: PTO math per RFC 9002 §6.2,
;;; RTT estimation per §5.3, per-connection backoff reset, and handshake
;;; flight discard after confirmation. They fail on the old code (no RTT
;;; slots, fixed 200 ms base) and pass with the fix.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-quic-pto
    :description "QUIC PTO/RTT recovery for high-latency paths.")

(fiveam:in-suite :hunchen3-quic-pto)

(defun %pto-test-conn ()
  "Fresh client conn with no socket: timers and spaces only, no network."
  (quic-new-conn :client nil "127.0.0.1" 9999
                 (quic-random-cid) (quic-random-cid)))

(fiveam:test initial-pto-above-wan-rtt
  "A fresh conn arms PTO above a 500 ms RTT, so the first WAN flight does
   not fire spuriously. The old fixed 200 ms always fired (RTT > PTO)."
  (let ((c (%pto-test-conn)))
    (let ((pto (quic-pto-duration c)))
      (fiveam:is (> pto 0.5)
                 "initial PTO ~,3fs must exceed 500 ms RTT (was fixed 0.2)"
                 pto)
      (fiveam:is (< pto 5.0)
                 "but stay bounded (no minutes-long timer): ~,3fs" pto))))

(fiveam:test rtt-sample-raises-pto-above-sample
  "After one 500 ms RTT sample, PTO stays above the sample: the next
   flight on the same path must not fire spuriously either."
  (let ((c (%pto-test-conn)))
    (let ((sent (- (quic-now) 0.5)))
      (quic-update-rtt c sent)
      (fiveam:is (< (abs (- (quic-conn-smoothed-rtt c) 0.5)) 0.05)
                 "smoothed tracks the 500 ms sample: ~,3f"
                 (quic-conn-smoothed-rtt c))
      (fiveam:is (> (quic-pto-duration c) 0.5)
                 "PTO ~,3fs stays above the 500 ms sample"
                 (quic-pto-duration c)))))

(fiveam:test pto-backoff-doubles-and-resets
  "PTO backs off per-connection on expiry and resets on forward progress.
   The old code backed off from the Initial-only counter, so 1-RTT stalls
   grew even when only the handshake was spurious."
  (let ((c (%pto-test-conn)))
    (quic-update-rtt c (- (quic-now) 0.5))
    (let* ((base (quic-pto-duration c))
           (backed (progn (incf (quic-conn-pto-count c))
                          (quic-pto-duration c))))
      (fiveam:is (< (abs (- backed (* 2 base))) 0.001)
                 "one expiry doubles PTO: base ~,3f backed ~,3f"
                 base backed)
      ;; Simulate forward progress: an ACK with newly acked inflight on the
      ;; same 500 ms path. The second sample tightens the variance, so PTO
      ;; settles slightly below the first base — the invariant is that the
      ;; backoff is gone (PTO < doubled) and the count is reset.
      (let ((space (quic-conn-app c)))
        (setf (qspace-inflight space)
              (list (list 0 (- (quic-now) 0.5) t nil nil nil)))
        (quic-on-ack c 2 '((0 . 0)))
        (fiveam:is (= 0 (quic-conn-pto-count c))
                   "ACK resets the backoff count")
        (fiveam:is (< (quic-pto-duration c) backed)
                   "and PTO drops back below the backed-off ~,3f to ~,3f"
                   backed (quic-pto-duration c))))))

(fiveam:test handshake-flight-discarded-after-done
  "Once the handshake confirms, Initial/Handshake retransmit state is
   dropped: PTO must not rewind them, or every 1-RTT packet stays
   coalesced with a padded Initial. Without the discard the timer keeps
   the handshake alive forever on any RTT > PTO."
  (let ((c (%pto-test-conn)))
    ;; Fake handshake bytes and inflight as if mid-handshake.
    (qspace-crypto-queue (quic-conn-initial c) #(1 2 3))
    (qspace-crypto-queue (quic-conn-handshake c) #(4 5 6))
    (setf (qspace-inflight (quic-conn-initial c))
          (list (list 0 (quic-now) t (cons 0 3) nil nil)))
    (setf (qspace-inflight (quic-conn-handshake c))
          (list (list 0 (quic-now) t (cons 0 3) nil nil)))
    ;; Fake handshake confirmation without keys: discard only touches
    ;; inflight and sent pointers, so a bare DONE session suffices.
    (setf (quic-conn-tls c) (make-tls-session :role :client :state :ready
                                              :done t))
    (quic-discard-handshake-flight c)
    (fiveam:is (null (qspace-inflight (quic-conn-initial c))))
    (fiveam:is (null (qspace-inflight (quic-conn-handshake c))))
    (fiveam:is (= (length (qspace-crypto-out (quic-conn-initial c)))
                  (qspace-crypto-sent (quic-conn-initial c))))
    ;; PTO with an expired deadline and only handshake inflight rearmed
    ;; must not resend it and must not touch the socket (no flush).
    (setf (qspace-inflight (quic-conn-initial c))
          (list (list 9 (quic-now) t (cons 0 1) nil nil)))
    (setf (quic-conn-pto-deadline c) (- (quic-now) 1))
    (quic-check-pto c)
    (fiveam:is (null (qspace-inflight (quic-conn-initial c)))
               "PTO clears handshake inflight after done instead of resending")
    (fiveam:is (null (qspace-inflight (quic-conn-handshake c))))))

(fiveam:test peer-max-ack-delay-feeds-pto
  "The peer's MAX_ACK_DELAY transport parameter feeds PTO per RFC 9002
   §6.2.1 instead of a hardcoded constant."
  (let ((c (%pto-test-conn)))
    (setf (quic-conn-tls c) (make-tls-session :role :client :state :wait-ee
                                              :peer-tp (list (cons +tp-max-ack-delay+
                                                                   (coerce (quic-varint-encode 100)
                                                                           '(simple-array (unsigned-byte 8) (*)))))))
    (quic-note-peer-tp c)
    (fiveam:is (< (abs (- (quic-conn-max-ack-delay c) 0.1)) 0.0001)
               "100 ms peer delay stored as 0.1 s: ~,4f"
               (quic-conn-max-ack-delay c))))

(defun run-quic-pto-tests ()
  "Run the QUIC PTO suite. Returns T when all tests pass."
  (fiveam:run! :hunchen3-quic-pto))
