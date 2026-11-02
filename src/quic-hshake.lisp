;;; quic-hshake.lisp — QUIC handshake driver: send/recv, ACKs, PTO, streams.
;;;
;;; Roles: server (listener socket, many conns) and client (one conn).
;;; All packet processing for a conn happens in exactly one thread
;;; (the receiver), under the conn lock. Stream/H3 layers block on
;;; stream CVs and send under the conn lock. A small ticker thread per
;;; listener/client drives PTO. See quic-conn.lisp for the documented
;;; simplifications (fixed 2-byte PNs, no Retry/0-RTT/migration, PTO
;;; only, generous flow control, ack-everything).
;;;
;;; TLS 1.3 handshake (our constrained profile: AES-128-GCM only,
;;; x25519 only, server-only RSA-PSS auth, ALPN h3) runs over CRYPTO
;;; frames; see tls13.lisp. Message flow:
;;;   client: CH[initial] -> <- SH[initial] EE CERT CV SFIN[handshake]
;;;   client: CFIN[handshake] -> <- HANDSHAKE_DONE[1rtt]
;;; The client pins the expected server certificate DER (passed to
;;; QUIC-CONNECT); real chain validation is out of scope.
(in-package #:hunchen3)

;;; ---- interval sets (contiguous-ack tracking) ----

(defun intervals-add (ranges start end)
  "Add [START,END) to sorted RANGES list of (lo . hi). Returns new list."
  (let ((out nil) (lo start) (hi end) (done nil))
    (dolist (r ranges)
      (cond ((< (cdr r) lo) (push r out))
             ((> (car r) hi) (unless done (push (cons lo hi) out) (setf done t)) (push r out))
             (t (setf lo (min lo (car r)) hi (max hi (cdr r))))))
    (unless done (push (cons lo hi) out))
    (nreverse out)))

(defun intervals-contig (ranges)
  "Length of contiguous prefix from 0, or NIL if 0 not covered."
  (let ((pos 0))
    (dolist (r ranges)
      (if (= (car r) pos) (setf pos (cdr r)) (return nil)))
    pos))

;;; ---- sending ----

(defun quic-conn-keys (conn space)
  "Outbound packet-protection keys for SPACE (0/1/2). Plus the qspace."
  (let ((s (quic-space conn space)))
    (values (qspace-key s) (qspace-iv s) (qspace-hp s) s)))

(defun quic-compose-space (conn space-id)
  "Collect pending output for SPACE-ID. Returns (specs crypto stream-ranges).
   SPECS is a list of (:ack) (:crypto off bytes) (:hs-done)
   (:stream id off bytes fin-p). Caller must hold the conn lock."
  (let ((space (quic-space conn space-id))
        (frames nil) (crypto-range nil) (stream-ranges nil))
    (when (and (qspace-ack-needed space)
               (>= (qspace-recv-largest space) 0))
      (push (list :ack) frames))
    ;; Chunk straight out of CRYPTO-OUT: QSPACE-CRYPTO-UNSENT would
    ;; SUBSEQ-copy every unsent byte only for us to keep <=1100 of them.
    (let* ((off (qspace-crypto-sent space))
           (total (- (length (qspace-crypto-out space)) off)))
      (when (plusp total)
        (let* ((chunk (subseq (qspace-crypto-out space)
                              off (min (length (qspace-crypto-out space))
                                       (+ off 1100)))))
          (push (list :crypto off chunk) frames)
          (setf crypto-range (cons off (+ off (length chunk))))
          ;; reserve as in-flight so the next flush sends fresh bytes;
          ;; PTO rewinds to the acked prefix on loss.
          (setf (qspace-crypto-sent space) (+ off (length chunk))))))
    (when (and (= space-id 2) (quic-conn-hs-done-pending conn))
      (push (list :hs-done) frames))
    (when (= space-id 2)
      (maphash (lambda (id s)
                 (declare (ignore id))
                 (bt:with-lock-held ((qstream-lock s))
                   (let ((avail (- (length (qstream-send-buf s))
                                   (qstream-send-sent s))))
                     (when (plusp avail)
                       (let* ((off (qstream-send-sent s))
                              (n (min avail 1300))
                              (chunk (subseq (qstream-send-buf s) off (+ off n)))
                              (fin-p (and (qstream-send-fin s)
                                          (= (+ off n)
                                             (length (qstream-send-buf s))))))
                         (push (list :stream (qstream-id s) off chunk fin-p)
                               frames)
                         (push (list (qstream-id s) off (+ off n) fin-p)
                               stream-ranges)
                         ;; reserve as in-flight so the next flush sends
                         ;; fresh bytes; PTO rewinds to send-acked on loss.
                         (setf (qstream-send-sent s) (+ off n)))))))
               (quic-conn-streams conn)))
    (if (null frames) nil (values frames crypto-range stream-ranges))))

(defun quic-build-space-packet (conn space-id &key pad-to)
  "Compose + protect one packet for SPACE-ID. Returns bytes or NIL.
   Caller must hold the conn lock."
  (multiple-value-bind (key iv hp) (quic-conn-keys conn space-id)
    (unless (and key iv hp) (return-from quic-build-space-packet nil))
    (multiple-value-bind (frame-specs crypto-range stream-ranges)
        (quic-compose-space conn space-id)
      (unless frame-specs (return-from quic-build-space-packet nil))
      (let ((space (quic-space conn space-id))
            (hs-done-p nil)
            (payload (make-ub8 1200)))
        (dolist (fs frame-specs)
          (let ((fb (ecase (car fs)
                      (:ack (concatenate '(simple-array (unsigned-byte 8) (*))
                                         (vector +qf-ack+)
                                         (qf-encode-ack (quic-ack-ranges space) 0)))
                      (:crypto (qf-encode-crypto (second fs) (third fs)))
                      (:hs-done (setf hs-done-p t)
                                (vector +qf-handshake-done+))
                      (:stream (qf-encode-stream (second fs) (third fs)
                                                (fourth fs) (fifth fs))))))
            (ub8-append payload fb)))
        (when (and pad-to (< (length payload) pad-to))
          (ub8-append payload
                      (make-array (- pad-to (length payload))
                                  :element-type '(unsigned-byte 8)
                                  :initial-element 0)))
        (let* ((pn (qspace-send-pn space))
               (long-p (< space-id 2))
               (packet (if long-p
                           (quic-protect-long (if (= space-id 0) 0 2)
                                              (quic-conn-dcid conn)
                                              (quic-conn-scid conn)
                                              (when (= space-id 0) #())
                                              pn payload key iv hp)
                           (quic-protect-short (quic-conn-dcid conn)
                                               pn payload key iv hp))))
          (unless packet (return-from quic-build-space-packet nil))
          (incf (qspace-send-pn space))
          (setf (qspace-ack-needed space) nil
                (qspace-ack-pending space) 0)
          (when (and (= space-id 2) (quic-conn-hs-done-pending conn) hs-done-p)
            (setf (quic-conn-hs-done-pending conn) nil))
          (when (or crypto-range stream-ranges hs-done-p)
            (push (list pn (quic-now) t crypto-range stream-ranges hs-done-p)
                  (qspace-inflight space))
            (quic-arm-pto conn))
          packet)))))

(defun quic-ack-ranges (space)
  "Build (largest . smallest) list, highest first, from RECV-RANGES.
   The old implementation rescanned every packet number from the
   largest down to 0 with a gethash per number on EVERY ack, so ack
   construction cost grew linearly with connection age (quadratic
   over a transfer; ~17% of client CPU in profiling). Ranges are now
   maintained incrementally as intervals on packet receipt."
  (when (< (qspace-recv-largest space) 0)
    (return-from quic-ack-ranges nil))
  (loop for (lo . hi) in (reverse (qspace-recv-ranges space))
        collect (cons (1- hi) lo)))

(defun quic-now ()
  (/ (get-internal-real-time) internal-time-units-per-second))

(defun quic-send-space (conn space-id &key pad-to)
  "Build + send one packet for SPACE-ID. Caller must hold conn lock."
  (let ((pkt (quic-build-space-packet conn space-id :pad-to pad-to)))
    (when pkt
      (usocket:socket-send (quic-conn-socket conn) pkt (length pkt)
                           :host (quic-conn-peer-host conn)
                           :port (quic-conn-peer-port conn))
      t)))

(defconstant +quic-max-datagram+ 1400
  "Largest UDP datagram we emit. Coalescing every pending packet into
   one datagram produced ~2400-byte handshake flights, which IP-fragment
   at the usual 1500 MTU: lose one fragment and the whole flight waits
   for the probe timeout. Packets still coalesce, but a datagram is
   closed before adding a packet would push it past this size (a single
   packet larger than it — only a padded Initial — travels alone).")

(defun quic-flush (conn)
  "Build packets for all spaces with pending data and send them,
   coalesced into datagrams of at most +QUIC-MAX-DATAGRAM+ bytes.
   Initials are padded to 1200 bytes (RFC 9000 §14.4.1, conservative:
   always, both roles). Caller holds conn lock.

   One pass composes at most one packet per space (<=1000 stream bytes
   for space 2), so drain in rounds until nothing is pending: without
   this the sender is ACK-clocked at one packet per round trip, which
   on a WAN path caps a large body at ~1000 bytes per RTT. The round
   cap bounds how long one flush can hold the conn lock; ACKs clock
   the rest in, exactly as before."
  (let ((sent nil))
    (loop repeat 512 do
      (let ((parts nil))
        (dolist (sid '(0 1 2))
          (let ((pkt (quic-build-space-packet conn sid
                                              :pad-to (when (= sid 0) 1200))))
            (when pkt (push pkt parts))))
        (unless parts (return))
        (setf parts (nreverse parts))
        (let ((dgram nil) (dlen 0))
          (flet ((emit ()
                   (when dgram
                     (usocket:socket-send (quic-conn-socket conn)
                                          (apply #'concatenate
                                                 '(simple-array (unsigned-byte 8) (*))
                                                 (nreverse dgram))
                                          dlen
                                          :host (quic-conn-peer-host conn)
                                          :port (quic-conn-peer-port conn))
                     (setf dgram nil dlen 0 sent t))))
            (dolist (pkt parts)
              (when (and dgram (> (+ dlen (length pkt)) +quic-max-datagram+))
                (emit))
              (push pkt dgram)
              (incf dlen (length pkt)))
            (emit)))))
    sent))

(defun quic-handshake-done-p (conn)
  "T when the TLS handshake confirmed 1-RTT (server verified CFIN or
   client saw HANDSHAKE_DONE). After this, Initial/Handshake flights are
   complete: PTO must not rewind them, or every 1-RTT flush stays
   coalesced with a padded Initial into a fragmented datagram."
  (let ((tls (quic-conn-tls conn)))
    (and tls (tls-session-done tls))))

(defun quic-note-peer-tp (conn)
  "Refresh MAX-ACK-DELAY from the peer transport parameters, if known.
   The peer's MAX_ACK_DELAY (milliseconds) feeds PTO per RFC 9002 §6.2.1.
   Caller must hold the conn lock."
  (let ((tls (quic-conn-tls conn)))
    (when (and tls (tls-session-peer-tp tls))
      (let ((v (tls-tp-integer (tls-session-peer-tp tls)
                               +tp-max-ack-delay+ nil)))
        (when (and v (plusp v))
          ;; TP value is milliseconds; clamp absurd values (peer bug or
          ;; hostile peer must not push PTO to minutes).
          (setf (quic-conn-max-ack-delay conn)
                (min 0.25 (/ v 1000.0))))))))

(defun quic-pto-duration (conn)
  "Current PTO duration in seconds (RFC 9002 §6.2.1): smoothed RTT plus
   four times the variation plus the peer's max_ack_delay, backed off
   per-connection. Caller must hold the conn lock."
  (* (+ (quic-conn-smoothed-rtt conn)
        (max (* 4 (quic-conn-rttvar conn)) +quic-pto-granularity+)
        (quic-conn-max-ack-delay conn))
     (expt 2 (min 4 (quic-conn-pto-count conn)))))

(defun quic-update-rtt (conn sent-time)
  "Fold one RTT sample (NOW - SENT-TIME) into smoothed/variance per
   RFC 9002 §5.3. The peer always sends ack_delay 0 today, so no
   subtraction; the update still clamps spikes via the variance term.
   Caller must hold the conn lock."
  (let* ((now (quic-now))
         (sample (max 0.001 (- now sent-time))))
    (if (null (quic-conn-min-rtt conn))
        (setf (quic-conn-smoothed-rtt conn) sample
              (quic-conn-rttvar conn) (/ sample 2)
              (quic-conn-min-rtt conn) sample)
        (progn
          (setf (quic-conn-min-rtt conn)
                (min (quic-conn-min-rtt conn) sample))
          (let ((delta (abs (- (quic-conn-smoothed-rtt conn) sample))))
            (setf (quic-conn-rttvar conn)
                  (+ (* 0.75 (quic-conn-rttvar conn)) (* 0.25 delta)))
            (setf (quic-conn-smoothed-rtt conn)
                  (+ (* 0.875 (quic-conn-smoothed-rtt conn))
                     (* 0.125 sample))))))))

(defun quic-discard-handshake-flight (conn)
  "Drop Initial/Handshake retransmit state once the handshake confirmed.
   At confirmation both sides already hold every handshake byte (the TLS
   pump consumed them); any unsent tail is a duplicate of received data.
   Keeping inflight would rewind on every PTO and keep coalescing padded
   Initials with 1-RTT data into fragmented datagrams. ACKs for peer
   retransmits are still sent (ACK-NEEDED still works); only our resends
   stop. Caller must hold the conn lock."
  (dolist (sid '(0 1))
    (let ((space (quic-space conn sid)))
      (setf (qspace-inflight space) nil)
      ;; Mark every handshake byte as sent so COMPOSE has no crypto left;
      ;; the acked prefix stays for accounting, but nothing rewinds to it.
      (setf (qspace-crypto-sent space)
            (max (qspace-crypto-sent space)
                 (length (qspace-crypto-out space)))))))

(defun quic-arm-pto (conn)
  "Caller must hold the conn lock."
  (unless (quic-conn-pto-deadline conn)
    (setf (quic-conn-pto-deadline conn)
          (+ (quic-now) (quic-pto-duration conn)))))

(defun quic-check-pto (conn)
  "Fire PTO: rewind unacked crypto/stream bytes, resend. Call with lock.
   Also flushes a decimated ACK that has not reached its threshold:
   the ticker calls this every 50 ms, so a trailing ACK waits at most
   one tick (well inside the advertised max_ack_delay)."
  (let ((now (quic-now)))
    (when (plusp (qspace-ack-pending (quic-conn-app conn)))
      (setf (qspace-ack-pending (quic-conn-app conn)) 0
            (qspace-ack-needed (quic-conn-app conn)) t)
      (quic-flush conn))
    (when (and (quic-conn-pto-deadline conn)
               (>= now (quic-conn-pto-deadline conn))
               (not (quic-conn-closed conn)))
      (let ((any nil)
            (done (quic-handshake-done-p conn)))
        (dolist (sid '(0 1 2))
          ;; After the handshake confirmed, Initial/Handshake are done:
          ;; never rewind or resend them, or 1-RTT stays fragmented.
          (when (and done (< sid 2))
            (setf (qspace-inflight (quic-space conn sid)) nil))
          (let ((space (quic-space conn sid)))
            (when (and (qspace-inflight space)
                       (not (and done (< sid 2))))
              (setf any t)
              ;; A lost HANDSHAKE_DONE must be re-emitted: re-arm it.
              (dolist (e (qspace-inflight space))
                (when (sixth e)
                  (setf (quic-conn-hs-done-pending conn) t)))
              (setf (qspace-crypto-sent space)
                    (qspace-crypto-acked-prefix space))
              (setf (qspace-inflight space) nil)
              (when (= sid 2)
                (maphash (lambda (id s)
                           (declare (ignore id))
                           (bt:with-lock-held ((qstream-lock s))
                             (setf (qstream-send-sent s)
                                   (qstream-send-acked s))))
                         (quic-conn-streams conn))))))
        (when any
          (incf (quic-conn-pto-count conn))
          (setf (quic-conn-pto-deadline conn)
                (+ now (quic-pto-duration conn)))
          (quic-flush conn))))))

(defun quic-stream-note-ack (conn spec)
  "Record an acked stream range (sid s0 s1 fin-p). Caller holds conn lock."
  (destructuring-bind (sid s0 s1 fin-p) spec
    (let ((s (gethash sid (quic-conn-streams conn))))
      (when s
        (bt:with-lock-held ((qstream-lock s))
          (setf (qstream-send-acked-ranges s)
                (intervals-add (qstream-send-acked-ranges s) s0 s1))
          (let ((p (intervals-contig (qstream-send-acked-ranges s))))
            (when p
              (setf (qstream-send-acked s)
                    (max (qstream-send-acked s) p))))
          (when (and fin-p (qstream-send-fin s)
                     (= s1 (length (qstream-send-buf s))))
            (setf (qstream-send-fin-acked s) t)))))))

(defun quic-on-ack (conn space-id ranges)
  "Process an ACK for SPACE-ID. Updates RTT from the largest newly acked
   packet (RFC 9002 §5.3), clears acked inflight, and resets the PTO
   backoff: an ACK is forward progress, so the deadline re-arms from the
   current PTO duration while anything is still in flight and clears when
   fully drained. Caller must hold the conn lock."
  (let ((space (quic-space conn space-id))
        (acked nil))
    (dolist (r ranges)
      (loop for pn from (cdr r) to (car r) do (push pn acked)))
    (let ((still nil)
          (newly-acked-times nil))
      (dolist (e (qspace-inflight space))
        (destructuring-bind (pn time eliciting crypto-range stream-ranges hs-done-p) e
          (declare (ignore eliciting))
          (if (member pn acked)
              (progn
                (push time newly-acked-times)
                (when crypto-range
                  (setf (qspace-crypto-acked-ranges space)
                        (intervals-add (qspace-crypto-acked-ranges space)
                                       (car crypto-range) (cdr crypto-range)))
                  (let ((p (intervals-contig
                            (qspace-crypto-acked-ranges space))))
                    (when p
                      (setf (qspace-crypto-acked-prefix space)
                            (max (qspace-crypto-acked-prefix space) p)))))
                (dolist (sr stream-ranges)
                  (quic-stream-note-ack conn sr))
                (when hs-done-p
                  (setf (quic-conn-hs-done-pending conn) nil)))
              (push e still))))
      (setf (qspace-inflight space) (nreverse still))
      ;; RTT sample from the largest newly acked: its send time is the most
      ;; recent, so NOW - TIME is the current path RTT (ack_delay is 0).
      (when newly-acked-times
        ;; The inflight list is in send order; the first newly acked entry
        ;; processed is not necessarily the largest, so take the minimum
        ;; send-time delta: the largest PN was sent last (highest time).
        ;; Times increase with PN, so the smallest (NOW - TIME) is the
        ;; largest PN. Use the most recent send time.
        (quic-update-rtt conn (apply #'max newly-acked-times))))
    ;; Any newly acked packet is forward progress: reset the backoff.
    (setf (quic-conn-pto-count conn) 0)
    (if (or (qspace-inflight (quic-conn-initial conn))
            (qspace-inflight (quic-conn-handshake conn))
            (qspace-inflight (quic-conn-app conn)))
        (setf (quic-conn-pto-deadline conn)
              (+ (quic-now) (quic-pto-duration conn)))
        (setf (quic-conn-pto-deadline conn) nil))))

;;; ---- receiving: datagram -> packets -> frames ----

(defun quic-on-datagram (conn bytes)
  "Process one received UDP datagram. Caller must hold the conn lock."
  (let ((pos 0) (len (length bytes)))
    (loop while (< pos len) do
      (let ((first (aref bytes pos)))
        (if (logbitp 7 first)
            (multiple-value-bind (space-id end)
                (quic-long-extent conn bytes pos)
              (unless (and space-id end (>= space-id 0) (> end pos))
                (return nil))
              (quic-on-long-packet conn bytes pos end)
              (setf pos end))
            (progn
              ;; Short headers always run to the end of the datagram;
              ;; we emit at most one short packet per flush.
              (quic-on-short-packet conn (subseq bytes pos))
              (setf pos len)))))))

(defun quic-long-extent (conn bytes pos)
  "Parse a long-header packet at POS. Returns (space-id end-pos) or NIL."
  (declare (ignore conn))
  (handler-case
      (let ((first (aref bytes pos)))
        (unless (logbitp 7 first) (return-from quic-long-extent nil))
        (let* ((ptype (ldb (byte 2 4) first))
               (p (+ pos 1 4))
               (dl (aref bytes p))
               (dcid (subseq bytes (1+ p) (+ p 1 dl))))
          (declare (ignore dcid))
          (setf p (+ p 1 dl))
          (let ((sl (aref bytes p)))
            (setf p (+ p 1 sl))
            (multiple-value-bind (toklen tp)
                (if (= ptype 0)
                    (quic-varint-decode bytes :start p) (values 0 p))
              (multiple-value-bind (pktlen lp)
                  (quic-varint-decode bytes :start (+ tp toklen))
                (values (cond ((= ptype 0) 0) ((= ptype 2) 1) (t -1))
                        (+ lp pktlen)))))))
    (error () nil)))

(defun quic-on-long-packet (conn bytes start end)
  "Unprotect + process one long-header packet. Caller holds conn lock."
  (let* ((first (aref bytes start))
         (ptype (ldb (byte 2 4) first)))
    (unless (or (= ptype 0) (= ptype 2))
      (return-from quic-on-long-packet nil))
    (let ((space-id (if (= ptype 0) 0 1)))
      (when (and (= space-id 0) (eq (quic-conn-role conn) :server)
                 (null (qspace-rkey (quic-conn-initial conn))))
        ;; First Initial: both Initial key sets derive from the
        ;; packet's DCID (RFC 9001 §7.2: the client's original DCID).
        (let ((dcid (quic-peek-long-dcid bytes start)))
          (unless (and dcid (plusp (length dcid)))
            (return-from quic-on-long-packet nil))
          (setf (quic-conn-orig-dcid conn) (copy-seq dcid))
          (multiple-value-bind (ckey civ chp) (quic-client-initial-keys dcid)
            (multiple-value-bind (skey siv shp) (quic-server-initial-keys dcid)
              (let ((sp (quic-conn-initial conn)))
                (setf (qspace-rkey sp) ckey (qspace-riv sp) civ
                      (qspace-rhp sp) chp)
                (setf (qspace-key sp) skey (qspace-iv sp) siv
                      (qspace-hp sp) shp))))))
      (multiple-value-bind (key iv hp) (quic-conn-in-keys conn space-id)
        (unless (and key iv hp) (return-from quic-on-long-packet nil))
        (let ((space (quic-space conn space-id)))
          (multiple-value-bind (payload pn long-p type dcid scid)
              (quic-unprotect (subseq bytes start end) key iv hp nil
                              (qpn-expected space))
            (declare (ignore long-p type dcid))
            (unless payload
              (format *error-output* "hunchen3 quic: long-header open failed~%")
              (return-from quic-on-long-packet nil))
            (when (and (eq (quic-conn-role conn) :server) (= space-id 0)
                       (null (quic-conn-peer-cid conn)))
              ;; learn client SCID from first Initial
              (setf (quic-conn-peer-cid conn) scid
                    (quic-conn-dcid conn) scid))
            (when (and (eq (quic-conn-role conn) :client)
                       (null (quic-conn-peer-cid conn)))
              (setf (quic-conn-peer-cid conn) scid
                    (quic-conn-dcid conn) scid))
            (quic-on-packet conn space-id pn payload scid)))))))

(defun quic-on-short-packet (conn bytes)
  "Unprotect + process one short-header packet. Caller holds conn lock."
  (multiple-value-bind (key iv hp) (quic-conn-in-keys conn 2)
    (unless (and key iv hp) (return-from quic-on-short-packet nil))
    (let ((space (quic-conn-app conn))
          (dcid-len (length (quic-conn-scid conn))))
      (multiple-value-bind (payload pn long-p ptype dcid scid)
          (quic-unprotect bytes key iv hp dcid-len (qpn-expected space))
        (declare (ignore long-p ptype scid))
        (cond ((eq payload :key-phase-error)
               (quic-close-local conn #x10e "key update not supported")
               nil)
              ((null payload)
               (format *error-output* "hunchen3 quic: short-header open failed~%")
               nil)
              ((not (equalp dcid (quic-conn-scid conn)))
               ;; not for us (wrong CID)
               nil)
              (t (quic-on-packet conn 2 pn payload nil)))))))

(defun quic-on-packet (conn space-id pn payload peer-scid)
  "Process decrypted payload frames. Caller holds conn lock."
  (declare (ignore peer-scid))
  (let ((space (quic-space conn space-id)))
    (when (gethash pn (qspace-recv-seen space))
      (return-from quic-on-packet :duplicate))
    (setf (gethash pn (qspace-recv-seen space)) t)
    (setf (qspace-recv-ranges space)
          (intervals-add (qspace-recv-ranges space) pn (1+ pn)))
    (when (> pn (qspace-recv-largest space))
      (setf (qspace-recv-largest space) pn))
    (handler-case
        (let ((frames (qf-decode-frames payload)))
          ;; ACK-only/PADDING/CLOSE packets are not ack-eliciting
          ;; (RFC 9000 §13.2); acking them would ping-pong forever.
          (when (some (lambda (f)
                        (not (member (getf f :type)
                                     '(:ack :padding :close))))
                      frames)
            ;; ACK decimation in the app space: one ACK per datagram
            ;; doubles packet count on bulk transfers and churns the
            ;; peer's ack path. ACK every 8th ack-eliciting packet;
            ;; the 50 ms ticker flushes any trailing ACK (see
            ;; QUIC-CHECK-PTO). Handshake spaces still ACK at once:
            ;; delaying those costs handshake round trips.
            (if (= space-id 2)
                (when (>= (incf (qspace-ack-pending space)) 8)
                  (setf (qspace-ack-pending space) 0
                        (qspace-ack-needed space) t))
                (setf (qspace-ack-needed space) t)))
          (dolist (f frames)
            (quic-on-frame conn space-id space pn f)))
      (quic-frame-error (e)
        (quic-close-local conn #x01
                          (format nil "frame error: ~a in ~a-byte payload ~a"
                                  (quic-frame-detail e) (length payload)
                                  (subseq payload 0 (min (length payload) 24))))
        (return-from quic-on-packet :closed)))
    ;; after processing: drive TLS + flush responses
    (quic-drive-tls conn)
    (quic-flush conn)
    :ok))

(defun quic-on-frame (conn space-id space pn f)
  (declare (ignore pn))
  (ecase (getf f :type)
    (:padding nil)
    (:ping nil) ; ack-needed already set; nothing else
    (:ack (quic-on-ack conn space-id (getf f :ranges)))
    (:crypto
     (qspace-record-crypto space (getf f :offset) (getf f :data)))
    (:stream
     (quic-on-stream-frame conn f))
    (:max-data nil) ; generous limits; nothing to enforce locally
    (:max-stream-data nil)
    (:max-streams nil)
    (:close
     (format *error-output* "hunchen3 quic (~a): peer closed ~a ~a~%"
             (quic-conn-role conn) (getf f :code) (getf f :reason))
     (setf (quic-conn-closed conn) t)
     (quic-notify-all conn))
    (:handshake-done
     (when (eq (quic-conn-role conn) :client)
       (quic-client-confirm conn)))))

;;; ---- streams on the receive path ----

(defun quic-ensure-stream (conn id)
  (or (gethash id (quic-conn-streams conn))
      (let ((s (make-qstream :id id :lock (bt:make-lock "qs")
                             :cv (bt:make-condition-variable))))
        (setf (gethash id (quic-conn-streams conn)) s)
        s)))

(defun quic-stream-initiator (id)
  "Who opened stream ID: :client or :server (RFC 9000 §2.1)."
  (if (zerop (logand id 1)) :client :server))

(defun quic-stream-bidi-p (id)
  (zerop (logand id 2)))

(defun quic-on-stream-frame (conn f)
  "File a STREAM frame. Caller must hold the conn lock."
  (let* ((id (getf f :id))
         (initiator (quic-stream-initiator id))
         (me (quic-conn-role conn))
         (known (gethash id (quic-conn-streams conn))))
    (when (and (eq initiator me) (not known))
      ;; peer sent on our own stream id that we never created
      (quic-close-local conn #x05 "stream id confusion")
      (return-from quic-on-stream-frame nil))
    (let ((s (quic-ensure-stream conn id)))
      (unless known
        ;; first sight of a peer-initiated stream: announce
        (when (quic-stream-bidi-p id)
          (push id (quic-conn-peer-streams-pending conn))
          (bt:condition-notify (quic-conn-streams-cv conn)))
        (when (quic-conn-h3-handler conn)
          (funcall (quic-conn-h3-handler conn) conn id)))
      (qstream-record s (getf f :offset) (getf f :data) (getf f :fin)))))

(defun quic-notify-all (conn)
  (maphash (lambda (id s)
             (declare (ignore id))
             (bt:with-lock-held ((qstream-lock s))
               (bt:condition-notify (qstream-cv s))))
           (quic-conn-streams conn))
  (bt:condition-notify (quic-conn-streams-cv conn))
  (bt:condition-notify (quic-conn-h3-ready-cv conn)))

(defun quic-close-local (conn code reason)
  "Send CONNECTION_CLOSE in 1-RTT if keys exist. Caller holds conn lock."
  (unless (quic-conn-closed conn)
    (format *error-output* "hunchen3 quic (~a): local close ~a ~a~%"
            (quic-conn-role conn) code reason)
    (setf (quic-conn-closed conn) t)
    (let ((space (quic-conn-app conn)))
      (when (qspace-key space)
        (ignore-errors
          (let* ((pn (qspace-send-pn space))
                 (pkt (quic-protect-short
                       (quic-conn-dcid conn) pn
                       (qf-encode-close-app code (ascii-bytes reason))
                       (qspace-key space) (qspace-iv space)
                       (qspace-hp space))))
            (when pkt
              (incf (qspace-send-pn space))
              (usocket:socket-send (quic-conn-socket conn) pkt (length pkt)
                                   :host (quic-conn-peer-host conn)
                                   :port (quic-conn-peer-port conn)))))))
    (quic-notify-all conn)))

;;; ---- TLS message pump ----

(defun quic-tls-next-msg (space)
  "If a full handshake message is buffered, return (type body fulllen)."
  (let ((buf (qspace-crypto-in space))
        (off (qspace-crypto-processed space)))
    (when (>= (- (length buf) off) 4)
      (let ((len (+ (ash (aref buf (+ off 1)) 16)
                    (ash (aref buf (+ off 2)) 8)
                    (aref buf (+ off 3)))))
        (when (>= (- (length buf) off) (+ 4 len))
          (values (aref buf off)
                  (subseq buf (+ off 4) (+ off 4 len))
                  (+ 4 len)))))))

(defun quic-tls-consume (space n)
  (incf (qspace-crypto-processed space) n))

(defun quic-tls-raw-msg (space len)
  "The last LEN consumed bytes (type+length+body), for transcripts."
  (let ((end (qspace-crypto-processed space)))
    (subseq (qspace-crypto-in space) (- end len) end)))

(defun quic-server-on-ch (conn)
  "Process a buffered ClientHello; emit SH + EE CERT CV SFIN.
   Caller holds the conn lock."
  (let ((tls (quic-conn-tls conn))
        (space (quic-conn-initial conn)))
    (multiple-value-bind (mtype body mlen) (quic-tls-next-msg space)
      (unless (and mtype (= mtype +tls-msg-client-hello+))
        (return-from quic-server-on-ch nil))
      (let ((ch (handler-case (tls-parse-client-hello body)
                  (tls-error (e)
                    (quic-close-local
                     conn #x100 (format nil "bad ClientHello: ~a" e))
                    (return-from quic-server-on-ch nil)))))
        (quic-tls-consume space mlen)
        (let* ((ch-raw (quic-tls-raw-msg space mlen))
               (kp (tls-generate-x25519))
               (shared (tls-x25519-shared (tls-keypair-private kp)
                                          (tls-client-hello-key-share ch)))
               (hs (tls-handshake-secret shared))
               (random (tls-random32))
               (sh (tls-build-server-hello random (tls-keypair-public kp)))
               (h0 (tls-transcript-hash (list ch-raw sh)))
               (c-hs (tls-derive hs "c hs traffic" h0))
               (s-hs (tls-derive hs "s hs traffic" h0)))
          (quic-install-keys conn 1 s-hs c-hs)
          (setf (tls-session-keypair tls) kp
                (tls-session-shared-secret tls) shared
                (tls-session-handshake-secret tls) hs
                (tls-session-c-hs tls) c-hs
                (tls-session-s-hs tls) s-hs
                (tls-session-ch-bytes tls) ch-raw
                (tls-session-sh-bytes tls) sh
                (tls-session-peer-share tls)
                (tls-client-hello-key-share ch)
                (tls-session-peer-tp tls)
                (tls-tp-decode (tls-client-hello-quic-tp ch)))
          (quic-note-peer-tp conn)
          (qspace-crypto-queue (quic-conn-initial conn) sh)
          (let* ((ee (tls-build-encrypted-extensions
                      (tls-tp-encode
                       (quic-tp-our-defaults
                        conn :original-dcid (quic-conn-orig-dcid conn)))))
                 (cert (tls-build-certificate
                        (quic-conn-creds-cert conn)))
                 (h1 (tls-transcript-hash (list ch-raw sh ee cert)))
                 (cv (tls-build-certificate-verify
                      (quic-conn-creds-rsa conn) h1))
                 (h2 (tls-transcript-hash (list ch-raw sh ee cert cv)))
                 (sfin (tls-build-finished s-hs h2)))
            (setf (tls-session-ee-bytes tls) ee
                  (tls-session-cert-bytes tls) cert
                  (tls-session-cv-bytes tls) cv
                  (tls-session-sfin-bytes tls) sfin)
            (qspace-crypto-queue
             (quic-conn-handshake conn)
             (concatenate '(simple-array (unsigned-byte 8) (*))
                          ee cert cv sfin))
            (setf (tls-session-state tls) :need-cfin)
            t))))))

(defun quic-server-on-cfin (conn)
  "Verify client Finished; install 1-RTT keys; arm HANDSHAKE_DONE."
  (let ((tls (quic-conn-tls conn))
        (space (quic-conn-handshake conn)))
    (multiple-value-bind (mtype body mlen) (quic-tls-next-msg space)
      (unless (and mtype (= mtype +tls-msg-finished+))
        (return-from quic-server-on-cfin nil))
      (let ((h (tls-transcript-hash
                (list (tls-session-ch-bytes tls)
                      (tls-session-sh-bytes tls)
                      (tls-session-ee-bytes tls)
                      (tls-session-cert-bytes tls)
                      (tls-session-cv-bytes tls)
                      (tls-session-sfin-bytes tls)))))
        (handler-case (tls-check-finished (tls-session-c-hs tls) h body)
          (tls-error (e)
            (quic-close-local conn #x100 (format nil "bad Finished: ~a" e))
            (return-from quic-server-on-cfin nil)))
        (quic-tls-consume space mlen)
        (setf (tls-session-cfin-bytes tls) (quic-tls-raw-msg space mlen))
        (let* ((master (tls-master-secret (tls-session-handshake-secret tls)))
               (c-ap (tls-derive master "c ap traffic" h))
               (s-ap (tls-derive master "s ap traffic" h)))
          (setf (tls-session-master-secret tls) master
                (tls-session-c-ap tls) c-ap
                (tls-session-s-ap tls) s-ap)
          (quic-install-keys conn 2 s-ap c-ap)
          (setf (tls-session-state tls) :ready
                (tls-session-done tls) t)
          (quic-discard-handshake-flight conn)
          (setf (quic-conn-hs-done-pending conn) t)
          (bt:condition-notify (quic-conn-h3-ready-cv conn))
          t)))))

(defun quic-client-on-sh (conn)
  "Process a buffered ServerHello; install handshake keys."
  (let ((tls (quic-conn-tls conn))
        (space (quic-conn-initial conn)))
    (multiple-value-bind (mtype body mlen) (quic-tls-next-msg space)
      (unless (and mtype (= mtype +tls-msg-server-hello+))
        (return-from quic-client-on-sh nil))
      (multiple-value-bind (random share)
          (handler-case (tls-parse-server-hello body)
            (tls-error (e)
              (quic-close-local conn #x100 (format nil "bad SH: ~a" e))
              (return-from quic-client-on-sh nil)))
        (declare (ignore random))
        (quic-tls-consume space mlen)
        (let* ((sh (quic-tls-raw-msg space mlen))
               (shared (tls-x25519-shared
                        (tls-keypair-private (tls-session-keypair tls))
                        share))
               (hs (tls-handshake-secret shared))
               (h0 (tls-transcript-hash
                    (list (tls-session-ch-bytes tls) sh)))
               (c-hs (tls-derive hs "c hs traffic" h0))
               (s-hs (tls-derive hs "s hs traffic" h0)))
          (quic-install-keys conn 1 c-hs s-hs)
          (setf (tls-session-shared-secret tls) shared
                (tls-session-handshake-secret tls) hs
                (tls-session-c-hs tls) c-hs
                (tls-session-s-hs tls) s-hs
                (tls-session-sh-bytes tls) sh
                (tls-session-peer-share tls) share
                (tls-session-state tls) :wait-ee)
          t)))))

(defun quic-client-on-hs (conn)
  "Process one buffered EE/CERT/CV/SFIN message, in strict order."
  (let ((tls (quic-conn-tls conn))
        (space (quic-conn-handshake conn)))
    (multiple-value-bind (mtype body mlen) (quic-tls-next-msg space)
      (unless mtype (return-from quic-client-on-hs nil))
      (ecase (tls-session-state tls)
        (:wait-ee
         (unless (= mtype +tls-msg-encrypted-extensions+)
           (quic-close-local conn #x100 "unexpected handshake message")
           (return-from quic-client-on-hs nil))
         (let ((tp (handler-case (tls-ee-quic-tp body)
                       (tls-error (e)
                         (quic-close-local
                          conn #x100 (format nil "bad EE: ~a" e))
                         (return-from quic-client-on-hs nil)))))
           (quic-tls-consume space mlen)
           (setf (tls-session-ee-bytes tls) (quic-tls-raw-msg space mlen)
                 (tls-session-peer-tp tls) (tls-tp-decode tp)
                 (tls-session-state tls) :wait-cert)
           (quic-note-peer-tp conn)
           t))
        (:wait-cert
         (unless (= mtype +tls-msg-certificate+)
           (quic-close-local conn #x100 "unexpected handshake message")
           (return-from quic-client-on-hs nil))
         (let ((der (handler-case (tls-parse-certificate body)
                        (tls-error (e)
                          (quic-close-local
                           conn #x100 (format nil "bad CERT: ~a" e))
                          (return-from quic-client-on-hs nil)))))
           (unless (equalp der (tls-session-cert-der tls))
             (quic-close-local conn #x100 "certificate mismatch (not pinned)")
             (return-from quic-client-on-hs nil))
           (quic-tls-consume space mlen)
           (setf (tls-session-cert-bytes tls) (quic-tls-raw-msg space mlen)
                 (tls-session-state tls) :wait-cv)
           t))
        (:wait-cv
         (unless (= mtype +tls-msg-certificate-verify+)
           (quic-close-local conn #x100 "unexpected handshake message")
           (return-from quic-client-on-hs nil))
         (let ((h (tls-transcript-hash
                   (list (tls-session-ch-bytes tls)
                         (tls-session-sh-bytes tls)
                         (tls-session-ee-bytes tls)
                         (tls-session-cert-bytes tls)))))
           (handler-case
               (tls-verify-certificate-verify
                (tls-session-cert-pub tls) body h t)
             (tls-error (e)
               (quic-close-local conn #x100 (format nil "bad CV: ~a" e))
               (return-from quic-client-on-hs nil)))
           (quic-tls-consume space mlen)
           (setf (tls-session-cv-bytes tls) (quic-tls-raw-msg space mlen)
                 (tls-session-state tls) :wait-sfin)
           t))
        (:wait-sfin
         (unless (= mtype +tls-msg-finished+)
           (quic-close-local conn #x100 "unexpected handshake message")
           (return-from quic-client-on-hs nil))
         (let ((h (tls-transcript-hash
                   (list (tls-session-ch-bytes tls)
                         (tls-session-sh-bytes tls)
                         (tls-session-ee-bytes tls)
                         (tls-session-cert-bytes tls)
                         (tls-session-cv-bytes tls)))))
           (handler-case
               (tls-check-finished (tls-session-s-hs tls) h body)
             (tls-error (e)
               (quic-close-local conn #x100 (format nil "bad SFIN: ~a" e))
               (return-from quic-client-on-hs nil)))
           (quic-tls-consume space mlen)
           (setf (tls-session-sfin-bytes tls) (quic-tls-raw-msg space mlen))
           (let* ((master (tls-master-secret
                           (tls-session-handshake-secret tls)))
                  (h2 (tls-transcript-hash
                       (list (tls-session-ch-bytes tls)
                             (tls-session-sh-bytes tls)
                             (tls-session-ee-bytes tls)
                             (tls-session-cert-bytes tls)
                             (tls-session-cv-bytes tls)
                             (tls-session-sfin-bytes tls))))
                  (c-ap (tls-derive master "c ap traffic" h2))
                  (s-ap (tls-derive master "s ap traffic" h2))
                  (cfin (tls-build-finished (tls-session-c-hs tls) h2)))
             (setf (tls-session-master-secret tls) master
                   (tls-session-c-ap tls) c-ap
                   (tls-session-s-ap tls) s-ap
                   (tls-session-cfin-bytes tls) cfin
                   (tls-session-state tls) :wait-done)
             (quic-install-keys conn 2 c-ap s-ap)
             (qspace-crypto-queue (quic-conn-handshake conn) cfin)
             ;; 1-RTT keys exist now; wake QUIC-CONNECT so it can
             ;; return without waiting for HANDSHAKE_DONE (one RTT).
             (bt:condition-notify (quic-conn-h3-ready-cv conn))
             t)))))))

(defun quic-client-confirm (conn)
  "Handshake confirmed via HANDSHAKE_DONE. Idempotent."
  (let ((tls (quic-conn-tls conn)))
    (when (and tls (not (tls-session-done tls)))
      (setf (tls-session-state tls) :ready
            (tls-session-done tls) t)
      (quic-discard-handshake-flight conn)
      (bt:condition-notify (quic-conn-h3-ready-cv conn)))))

(defun quic-drive-tls-progress (conn)
  "Snapshot of TLS pump progress: state + consumed offsets."
  (let ((tls (quic-conn-tls conn)))
    (list (and tls (tls-session-state tls))
          (qspace-crypto-processed (quic-conn-initial conn))
          (qspace-crypto-processed (quic-conn-handshake conn)))))

(defun quic-drive-tls-once (conn)
  "Single TLS pump step. Caller holds conn lock."
  (let ((tls (quic-conn-tls conn)))
    (when (or (null tls) (quic-conn-closed conn))
      (return-from quic-drive-tls-once nil))
    (ecase (quic-conn-role conn)
      (:server
       (ecase (tls-session-state tls)
         (:need-ch (quic-server-on-ch conn))
         (:need-cfin (quic-server-on-cfin conn))
         (:ready nil)))
      (:client
       (ecase (tls-session-state tls)
         (:wait-sh (quic-client-on-sh conn))
         ((:wait-ee :wait-cert :wait-cv :wait-sfin)
          (quic-client-on-hs conn))
         (:wait-done nil)
         (:ready nil))))))

(defun quic-drive-tls (conn)
  "Advance the TLS handshake from buffered CRYPTO. Caller holds conn lock.
   Loops until no progress: several handshake messages often arrive in one
   flight, and each pump step consumes only one. Without the loop the rest
   would wait for packets that never come."
  (loop with last = (quic-drive-tls-progress conn)
        with guard = 0
        do (quic-drive-tls-once conn)
           (let ((now (quic-drive-tls-progress conn)))
             (when (equal now last) (return nil))
             (setf last now)
             (incf guard)
             (when (> guard 64) (return nil)))))

;;; ---- stream send/recv API (caller need not hold the conn lock) ----

(defun quic-require-ready (conn)
  ;; A client in :WAIT-DONE has verified the server Finished, sent its
  ;; own, and installed 1-RTT keys: sending application data then is
  ;; ordinary QUIC (HANDSHAKE_DONE confirms, it does not enable).
  (unless (and (quic-conn-tls conn)
               (or (tls-session-done (quic-conn-tls conn))
                   (and (eq (quic-conn-role conn) :client)
                        (eq (tls-session-state (quic-conn-tls conn))
                            :wait-done))))
    (error 'quic-conn-error :detail "connection not ready"))
  (when (quic-conn-closed conn)
    (error 'quic-conn-error :detail "connection closed")))

(defun quic-open-stream (conn &key uni)
  "Open a locally-initiated stream. Returns its id."
  (bt:with-lock-held ((quic-conn-lock conn))
    (quic-require-ready conn)
    (let ((id (if uni
                  (prog1 (quic-conn-next-local-uni conn)
                    (incf (quic-conn-next-local-uni conn) 4))
                  (prog1 (quic-conn-next-local-bidi conn)
                    (incf (quic-conn-next-local-bidi conn) 4)))))
      (quic-ensure-stream conn id)
      id)))

(defun quic-send-stream (conn id bytes &key end)
  "Queue BYTES on stream ID and flush. END marks stream end."
  (bt:with-lock-held ((quic-conn-lock conn))
    (quic-require-ready conn)
    (let ((s (gethash id (quic-conn-streams conn))))
      (unless s
        (error 'quic-conn-error
               :detail (format nil "no stream ~a" id)))
      (bt:with-lock-held ((qstream-lock s))
        (when (qstream-send-fin s)
          (error 'quic-conn-error :detail "stream already finished"))
        (ub8-append (qstream-send-buf s) bytes)
        (when end (setf (qstream-send-fin s) t)))
      (quic-flush conn)
      t)))

(defun quic-read-stream (conn id)
  "Block until stream ID delivers bytes or ends. Returns (bytes end-p)."
  (let ((s (gethash id (quic-conn-streams conn))))
    (unless s
      (error 'quic-conn-error :detail (format nil "no stream ~a" id)))
    (bt:with-lock-held ((qstream-lock s))
      (loop
        (let ((avail (- (qstream-recv-contig s) (qstream-recv-read s))))
          (when (plusp avail)
            (let ((out (subseq (qstream-recv-buf s)
                               (qstream-recv-read s)
                               (qstream-recv-contig s))))
              (incf (qstream-recv-read s) avail)
              (return (values out (and (qstream-recv-fin-len s)
                                       (= (qstream-recv-contig s)
                                          (qstream-recv-fin-len s)))))))
          (when (and (qstream-recv-fin-len s)
                     (= (qstream-recv-contig s) (qstream-recv-fin-len s)))
            (return (values #() t)))
          (when (quic-conn-closed conn)
            (error 'quic-conn-error :detail "connection closed"))
          (bt:condition-wait (qstream-cv s) (qstream-lock s)))))))

(defun quic-accept-stream (conn &key timeout)
  "Block until a peer opens a bidi stream. Returns its id."
  (bt:with-lock-held ((quic-conn-lock conn))
    (loop
      (when (quic-conn-peer-streams-pending conn)
        (return (pop (quic-conn-peer-streams-pending conn))))
      (when (quic-conn-closed conn)
        (error 'quic-conn-error :detail "connection closed"))
      (if timeout
          (unless (bt:condition-wait (quic-conn-streams-cv conn)
                                     (quic-conn-lock conn)
                                     :timeout timeout)
            (error 'quic-conn-error :detail "accept-stream timed out"))
          (bt:condition-wait (quic-conn-streams-cv conn)
                             (quic-conn-lock conn))))))

;;; ---- listener (server) + client ----

(defstruct quic-listener
  socket host port
  (conns (make-hash-table :test 'equalp)) ; scid-or-orig-dcid -> conn
  (lock (bt:make-lock "quic-listen"))
  (ready-cv (bt:make-condition-variable))
  (pending nil) ; ready conns awaiting accept
  (receiver nil) (ticker nil)
  (rsa-key nil) (cert-der nil)
  (closed nil))

(defun quic-listen (&key (host "127.0.0.1") (port 4433) rsa-key cert-der)
  "Bind a UDP socket and serve QUIC handshakes. RSA-KEY is an ironclad
   private key, CERT-DER the server certificate bytes clients pin."
  (unless (and rsa-key cert-der)
    (error 'quic-conn-error
           :detail "quic-listen needs :rsa-key and :cert-der"))
  (let ((l (make-quic-listener
            :socket (usocket:socket-connect
                     nil nil :protocol :datagram
                     :element-type '(unsigned-byte 8)
                     :local-host host :local-port port)
            :host host :port port
            :rsa-key rsa-key :cert-der (copy-seq cert-der))))
    (setf (quic-listener-receiver l)
          (bt:make-thread (lambda () (quic-listener-loop l))
                          :name "hunchen3/quic-listen-rx"))
    (setf (quic-listener-ticker l)
          (bt:make-thread (lambda () (quic-listener-pto-loop l))
                          :name "hunchen3/quic-listen-pto"))
    l))

(defun quic-new-server-conn (l host port)
  "Fresh server conn with Initial send keys from our fresh SCID."
  (let* ((scid (quic-random-cid))
         (conn (quic-new-conn :server (quic-listener-socket l)
                              host port #() scid)))
    (multiple-value-bind (skey siv shp) (quic-server-initial-keys scid)
      (let ((sp (quic-conn-initial conn)))
        (setf (qspace-key sp) skey (qspace-iv sp) siv (qspace-hp sp) shp)))
    (setf (quic-conn-tls conn)
          (make-tls-session :role :server :state :need-ch))
    (setf (quic-conn-creds-rsa conn) (quic-listener-rsa-key l)
          (quic-conn-creds-cert conn) (quic-listener-cert-der l))
    conn))

(defun quic-listener-note-ready (l conn)
  "Caller holds NO locks."
  (bt:with-lock-held ((quic-listener-lock l))
    (unless (quic-listener-closed l)
      (push conn (quic-listener-pending l))
      (bt:condition-notify (quic-listener-ready-cv l)))))

(defun quic-listener-deliver (l conn bytes)
  "Process BYTES on CONN; announce it if the handshake just completed.
   Caller holds NO locks."
  (let (became-ready)
    (bt:with-lock-held ((quic-conn-lock conn))
      (unless (quic-conn-closed conn)
        (let ((was-ready (tls-session-done (quic-conn-tls conn))))
          (quic-on-datagram conn bytes)
          (setf became-ready (and (not was-ready)
                                  (tls-session-done (quic-conn-tls conn)))))))
    (when became-ready
      (quic-listener-note-ready l conn))))

(defun quic-listener-on-initial (l bytes host port)
  "Route an Initial: existing conn by DCID, else a fresh server conn."
  (let ((dcid (quic-peek-long-dcid bytes 0)))
    (unless (and dcid (plusp (length dcid)))
      (return-from quic-listener-on-initial nil))
    (let ((conn (bt:with-lock-held ((quic-listener-lock l))
                  (or (gethash dcid (quic-listener-conns l))
                      (let ((c (quic-new-server-conn l host port)))
                        (setf (gethash (quic-conn-scid c)
                                       (quic-listener-conns l))
                              c)
                        (setf (gethash dcid (quic-listener-conns l)) c)
                        c)))))
      (quic-listener-deliver l conn bytes))))

(defun quic-listener-handle (l bytes host port)
  "Route one datagram to its conn. Caller holds NO locks."
  (when (zerop (length bytes)) (return-from quic-listener-handle nil))
  (let ((first (aref bytes 0)))
    (if (logbitp 7 first)
        (let ((ptype (ldb (byte 2 4) first)))
          (if (= ptype 0)
              (quic-listener-on-initial l bytes host port)
              (let ((dcid (quic-peek-long-dcid bytes 0)))
                (when dcid
                  (let ((conn (bt:with-lock-held ((quic-listener-lock l))
                                (gethash dcid (quic-listener-conns l)))))
                    (when conn
                      (quic-listener-deliver l conn bytes)))))))
        ;; Short header: our server CIDs are always 8 bytes.
        (when (>= (length bytes) 9)
          (let ((conn (bt:with-lock-held ((quic-listener-lock l))
                        (gethash (subseq bytes 1 9)
                                 (quic-listener-conns l)))))
            (when conn
              (quic-listener-deliver l conn bytes)))))))

(defun quic-listener-loop (l)
  (let ((buf (make-array 65535 :element-type '(unsigned-byte 8))))
    (loop
      (handler-case
          (multiple-value-bind (rbuf len host port)
              (usocket:socket-receive (quic-listener-socket l) buf 65535)
            (declare (ignore rbuf))
            (when (plusp len)
              (quic-listener-handle l (subseq buf 0 len) host port)))
        (error (e)
          (when (quic-listener-closed l) (return))
          (format *error-output* "hunchen3 quic listener error: ~a~%" e))))))

(defun quic-listener-pto-loop (l)
  (loop
    (sleep 0.05)
    (when (quic-listener-closed l) (return))
    (let ((conns nil))
      (bt:with-lock-held ((quic-listener-lock l))
        (maphash (lambda (k c)
                   (declare (ignore k))
                   (pushnew c conns))
                 (quic-listener-conns l)))
      (dolist (c conns)
        (ignore-errors
          (bt:with-lock-held ((quic-conn-lock c))
            (quic-check-pto c)))))))

(defun quic-accept (l &key (timeout 5))
  "Block until a client handshake completes. Returns the ready conn."
  (let ((deadline (+ (quic-now) timeout)))
    (bt:with-lock-held ((quic-listener-lock l))
      (loop
        (when (quic-listener-pending l)
          (return (pop (quic-listener-pending l))))
        (when (quic-listener-closed l)
          (error 'quic-conn-error :detail "listener closed"))
        (let ((left (- deadline (quic-now))))
          (unless (plusp left)
            (error 'quic-conn-error :detail "accept timed out"))
          (bt:condition-wait (quic-listener-ready-cv l)
                             (quic-listener-lock l)
                             :timeout left))))))

(defun quic-listener-close (l)
  (let ((conns nil))
    (bt:with-lock-held ((quic-listener-lock l))
      (setf (quic-listener-closed l) t)
      (maphash (lambda (k c)
                 (declare (ignore k))
                 (pushnew c conns))
               (quic-listener-conns l))
      (bt:condition-notify (quic-listener-ready-cv l)))
    (dolist (c conns)
      (ignore-errors
        (bt:with-lock-held ((quic-conn-lock c))
          (unless (quic-conn-closed c)
            (setf (quic-conn-closed c) t)
            (quic-notify-all c)))))
    (ignore-errors (usocket:socket-close (quic-listener-socket l)))))

(defun quic-client-loop (conn)
  (let ((buf (make-array 65535 :element-type '(unsigned-byte 8))))
    (loop
      (handler-case
          (multiple-value-bind (rbuf len host port)
              (usocket:socket-receive (quic-conn-socket conn) buf 65535)
            (declare (ignore rbuf host port))
            (when (plusp len)
              (bt:with-lock-held ((quic-conn-lock conn))
                (unless (quic-conn-closed conn)
                  (quic-on-datagram conn (subseq buf 0 len))))))
        (error ()
          (bt:with-lock-held ((quic-conn-lock conn))
            (unless (quic-conn-closed conn)
              (setf (quic-conn-closed conn) t)
              (quic-notify-all conn)))
          (return))))))

(defun quic-client-ticker (conn)
  (loop
    (sleep 0.05)
    (bt:with-lock-held ((quic-conn-lock conn))
      (when (quic-conn-closed conn) (return))
      (ignore-errors (quic-check-pto conn)))))

(defun quic-connect (host port &key server-cert-der (timeout 5))
  "Connect to HOST:PORT, run the TLS handshake, return a :ready conn.
   SERVER-CERT-DER pins the expected server certificate."
  (unless server-cert-der
    (error 'quic-conn-error
           :detail "quic-connect needs :server-cert-der (cert pinning)"))
  (let* ((sock (usocket:socket-connect host port :protocol :datagram
                                       :element-type '(unsigned-byte 8)))
         (orig (quic-random-cid))
         (scid (quic-random-cid))
         ;; Resolve once, here: the peer host goes on every socket-send,
         ;; and usocket re-resolves a string host with a fresh DNS lookup
         ;; per send (measured ~300 ms each on a slow resolver, pacing
         ;; every ACK and stream packet at one per DNS round trip).
         ;; A vector quad resolves locally in libc, no network.
         (peer (or (first (ignore-errors (usocket:get-hosts-by-name host)))
                   host))
         (conn (quic-new-conn :client sock peer port
                              (copy-seq orig) scid)))
    (multiple-value-bind (ckey civ chp) (quic-client-initial-keys orig)
      (multiple-value-bind (skey siv shp) (quic-server-initial-keys orig)
        (let ((sp (quic-conn-initial conn)))
          (setf (qspace-key sp) ckey (qspace-iv sp) civ (qspace-hp sp) chp)
          (setf (qspace-rkey sp) skey (qspace-riv sp) siv
                (qspace-rhp sp) shp))))
    (setf (quic-conn-orig-dcid conn) (copy-seq orig)
          (quic-conn-owns-socket conn) t)
    (multiple-value-bind (n e) (cert-spki-rsa server-cert-der)
      (let* ((kp (tls-generate-x25519))
             (tls (make-tls-session
                   :role :client :state :wait-sh
                   :keypair kp
                   :cert-der (copy-seq server-cert-der)
                   :cert-pub (ironclad:make-public-key :rsa :n n :e e)))
             (random (tls-random32))
             (ch (tls-build-client-hello
                  random (tls-keypair-public kp)
                  (tls-tp-encode (quic-tp-our-defaults conn)))))
        (setf (quic-conn-tls conn) tls
              (tls-session-ch-bytes tls) ch)
        (bt:with-lock-held ((quic-conn-lock conn))
          (qspace-crypto-queue (quic-conn-initial conn) ch)
          (quic-flush conn))))
    (bt:make-thread (lambda () (quic-client-loop conn))
                    :name "hunchen3/quic-cli-rx")
    (bt:make-thread (lambda () (quic-client-ticker conn))
                    :name "hunchen3/quic-cli-pto")
    (let ((deadline (+ (quic-now) timeout)))
      (bt:with-lock-held ((quic-conn-lock conn))
        (loop
          (when (or (tls-session-done (quic-conn-tls conn))
                    (eq (tls-session-state (quic-conn-tls conn)) :wait-done))
            (return conn))
          (when (quic-conn-closed conn)
            (error 'quic-conn-error :detail "handshake failed (closed)"))
          (let ((left (- deadline (quic-now))))
            (unless (plusp left)
              (error 'quic-conn-error :detail "connect timed out"))
            (unless (bt:condition-wait (quic-conn-h3-ready-cv conn)
                                       (quic-conn-lock conn)
                                       :timeout left)
              (error 'quic-conn-error :detail "connect timed out"))))))))

(defun quic-close (conn &key (code 0) (reason "closed"))
  "Send CONNECTION_CLOSE and release the conn (and its socket if ours)."
  (bt:with-lock-held ((quic-conn-lock conn))
    (quic-close-local conn code reason))
  (when (quic-conn-owns-socket conn)
    (ignore-errors (usocket:socket-close (quic-conn-socket conn)))))
