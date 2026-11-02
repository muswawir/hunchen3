;;; quic-conn.lisp — QUIC connection: packets, spaces, handshake, streams.
;;;
;;; A real RFC 9000/9001 connection in both roles (client + server),
;;; speaking fully valid wire packets over UDP. Deliberate, documented
;;; simplifications (all interoperable with any RFC-compliant peer):
;;;  - Fixed 2-byte packet numbers in every space (up to 16383 packets
;;;    per space; every compliant peer decodes 2-byte PNs).
;;;  - No Retry, no 0-RTT, no Version Negotiation, no migration, no
;;;    key update (key phase 0 only), no ECN, no congestion control
;;;    (loopback/lab use), no NEW_TOKEN.
;;;  - PTO-based retransmission only (RFC 9002 §6.2: RTT-measured PTO
;;;    with per-connection exponential backoff; no packet-threshold
;;;    fast retransmit, no congestion control). Recovers loss on
;;;    high-latency paths within a small multiple of RTT.
;;;  - Flow control: generous fixed limits advertised; enforcement
;;;    against our own peer is unnecessary (documented, not skipped
;;;    silently: see quic-tp-our-defaults).
;;;  - ACK strategy: acknowledge every ack-eliciting packet (simple,
;;;    chatty; fine on loopback).
(in-package #:hunchen3)

(define-condition quic-conn-error (error)
  ((detail :initarg :detail :reader quic-conn-detail)))

(defconstant +quic-version-1+ 1)
(defconstant +quic-space-initial+ 0)
(defconstant +quic-space-handshake+ 1)
(defconstant +quic-space-app+ 2)

;;; ---- packet number encode/decode (RFC 9000 App A, fixed 2 bytes) ----

(defconstant +qpn-length+ 2)

(defun qpn-expand (truncated expected)
  "Expand a 2-byte truncated packet number to full space near EXPECTED."
  (let* ((nbits 16)
         (win (ash 1 nbits))
         (hwin (ash 1 (1- nbits)))
         (mask (1- win))
         (candidate (logior (logand expected (lognot mask)) truncated)))
    (cond ((and (<= candidate (- expected hwin)) (< candidate win))
           (+ candidate win))
          ((and (> candidate (+ expected hwin)) (>= candidate win))
           (- candidate win))
          (t candidate))))

(defun qpn-expected (space)
  (1+ (qspace-recv-largest space)))

;;; ---- general packet protection (long + short header, PN len 2) ----

(defun quic-long-header (type dcid scid token payload-len pn)
  (let ((hdr (concatenate '(simple-array (unsigned-byte 8) (*))
                          (vector (logior #xc0 (ash type 4) (1- +qpn-length+)))
                          (vector 0 0 0 +quic-version-1+)
                          (vector (length dcid)) (coerce dcid '(simple-array (unsigned-byte 8) (*)))
                          (vector (length scid)) (coerce scid '(simple-array (unsigned-byte 8) (*))))))
    (when token
      (setf hdr (concatenate '(simple-array (unsigned-byte 8) (*))
                            hdr (coerce (quic-varint-encode (length token)) '(simple-array (unsigned-byte 8) (*)))
                            (coerce token '(simple-array (unsigned-byte 8) (*))))))
    (setf hdr (concatenate '(simple-array (unsigned-byte 8) (*))
                           hdr (coerce (quic-varint-encode (+ +qpn-length+ payload-len 16)) '(simple-array (unsigned-byte 8) (*)))
                           (vector (ldb (byte 8 8) pn) (ldb (byte 8 0) pn))))
    hdr))

(defun quic-protect-long (type dcid scid token pn payload key iv hp-key)
  (let* ((payload (quic-pad-payload payload 2))
         (header (quic-long-header type dcid scid token (length payload) pn))
         (pn-off (- (length header) +qpn-length+))
         (nonce (quic-nonce iv pn))
         (sealed (quic-seal key nonce header payload))
         (protected (concatenate '(simple-array (unsigned-byte 8) (*)) header sealed))
         ;; The header-protection sample is protected[pn-off+4 .. +20];
         ;; SEALED starts at pn-off+2 in PROTECTED, so the same 16 bytes
         ;; are sealed[2..18] -- no full-packet SUBSEQ copy needed.
         (mask (quic-hp-mask hp-key (subseq sealed 2 18))))
    (setf (aref protected 0) (logxor (aref protected 0) (logand (aref mask 0) #x0f)))
    (loop for i below +qpn-length+ do
      (setf (aref protected (+ pn-off i))
            (logxor (aref protected (+ pn-off i)) (aref mask (1+ i)))))
    protected))

(defun quic-protect-short (dcid pn payload key iv hp-key)
  (let* ((payload (quic-pad-payload payload 4))
         (header (concatenate '(simple-array (unsigned-byte 8) (*))
                              (vector (logior #x40 (1- +qpn-length+)))
                              (coerce dcid '(simple-array (unsigned-byte 8) (*)))
                              (vector (ldb (byte 8 8) pn) (ldb (byte 8 0) pn))))
         (pn-off (- (length header) +qpn-length+))
         (sealed (quic-seal key (quic-nonce iv pn) header payload))
         (protected (concatenate '(simple-array (unsigned-byte 8) (*)) header sealed))
         ;; Sample = sealed[2..18]; see QUIC-PROTECT-LONG.
         (mask (quic-hp-mask hp-key (subseq sealed 2 18))))
    (setf (aref protected 0) (logxor (aref protected 0) (logand (aref mask 0) #x1f)))
    (loop for i below +qpn-length+ do
      (setf (aref protected (+ pn-off i))
            (logxor (aref protected (+ pn-off i)) (aref mask (1+ i)))))
    protected))

(defun quic-unprotect (datagram key iv hp-key dcid-len expected)
  "Remove protection. DCID-LEN: expected long-header DCID length, or NIL
   to skip the check (lengths in long headers are self-describing).
   EXPECTED is the next expected packet number in this space, used to
   expand the truncated on-wire packet number to its full value.
   Returns (payload pn long-p type dcid scid), the keyword
   :KEY-PHASE-ERROR if the key-phase bit is set, or NIL on failure."
  (handler-case
      (progn
        (when (< (length datagram) 25)
          (return-from quic-unprotect nil))
        (let ((first (aref datagram 0)))
          (if (logbitp 7 first)
              (quic-unprotect-long datagram first key iv hp-key
                                   dcid-len expected)
              (quic-unprotect-short datagram first key iv hp-key
                                    dcid-len expected))))
    (error () nil)))

(defun quic-unprotect-long (datagram first key iv hp-key dcid-len expected)
  (let ((pos 1))
    (let ((version (+ (ash (aref datagram pos) 24)
                      (ash (aref datagram (+ pos 1)) 16)
                      (ash (aref datagram (+ pos 2)) 8)
                      (aref datagram (+ pos 3)))))
      (unless (= version +quic-version-1+)
        (return-from quic-unprotect-long nil)))
    (setf pos (+ pos 4))
    (let ((dl (aref datagram pos)))
      (when (and dcid-len (/= dl dcid-len))
        (return-from quic-unprotect-long nil))
      (setf pos (+ pos 1))
      (let ((dcid (subseq datagram pos (+ pos dl))))
        (setf pos (+ pos dl))
        (let ((sl (aref datagram pos)))
          (setf pos (+ pos 1))
          (let ((scid (subseq datagram pos (+ pos sl))))
            (setf pos (+ pos sl))
            (let ((ptype (ldb (byte 2 4) first)))
              (unless (or (= ptype 0) (= ptype 2))
                (return-from quic-unprotect-long nil))
              (multiple-value-bind (toklen tpos)
                  (if (= ptype 0)
                      (quic-varint-decode datagram :start pos)
                      (values 0 pos))
                (when (plusp toklen)
                  (return-from quic-unprotect-long nil))
                (multiple-value-bind (pktlen lpos)
                    (quic-varint-decode datagram :start tpos)
                  (declare (ignore pktlen))
                  (let ((pn-off lpos))
                    (unless (<= (+ pn-off 20) (length datagram))
                      (return-from quic-unprotect-long nil))
                    (let ((sample (subseq datagram (+ pn-off 4) (+ pn-off 20))))
                      (let ((mask (quic-hp-mask hp-key sample)))
                        (let ((trunc (+ (ash (logxor (aref datagram pn-off)
                                                     (aref mask 1))
                                              8)
                                          (logxor (aref datagram (1+ pn-off))
                                                  (aref mask 2)))))
                          (let ((pn (qpn-expand trunc expected)))
                            (let ((h (subseq datagram 0 (+ pn-off +qpn-length+))))
                              (setf (aref h 0)
                                    (logior (logand (aref h 0) #xf0)
                                            (logand (logxor first
                                                            (logand (aref mask 0) #x0f))
                                                    #x0f)))
                              (setf (aref h pn-off) (ldb (byte 8 8) pn))
                              (setf (aref h (1+ pn-off)) (ldb (byte 8 0) pn))
                              (values (quic-open key (quic-nonce iv pn) h
                                                 (subseq datagram (+ pn-off +qpn-length+)))
                                      pn t ptype dcid scid))))))))))))))))

(defun quic-unprotect-short (datagram first key iv hp-key dcid-len expected)
  (let ((pn-off (+ 1 dcid-len)))
    (unless (<= (+ pn-off 20) (length datagram))
      (return-from quic-unprotect-short nil))
    (let ((sample (subseq datagram (+ pn-off 4) (+ pn-off 20))))
      (let ((mask (quic-hp-mask hp-key sample)))
        (let ((b0 (logxor first (logand (aref mask 0) #x1f))))
          (when (logbitp 2 b0)
            (return-from quic-unprotect-short :key-phase-error))
          (let ((trunc (+ (ash (logxor (aref datagram pn-off) (aref mask 1)) 8)
                            (logxor (aref datagram (1+ pn-off)) (aref mask 2)))))
            (let ((pn (qpn-expand trunc expected)))
              (let ((dcid (subseq datagram 1 pn-off)))
                (let ((h (subseq datagram 0 (+ pn-off +qpn-length+))))
                  (setf (aref h 0) b0)
                  (setf (aref h pn-off) (ldb (byte 8 8) pn))
                  (setf (aref h (1+ pn-off)) (ldb (byte 8 0) pn))
                  (values (quic-open key (quic-nonce iv pn) h
                                     (subseq datagram (+ pn-off +qpn-length+)))
                          pn nil nil dcid nil))))))))))

;;; ---- RTT estimation (RFC 9002 §5) and PTO (RFC 9002 §6.2) ----
;;;
;;; The old code armed a fixed 200 ms PTO with no RTT measurement. On a
;;; 500 ms-RTT path every packet spuriously PTO-fired (RTT > PTO), kept
;;; Initial/Handshake inflight alive forever, coalesced every 1-RTT flush
;;; with a padded Initial into a fragmented >2400-byte datagram, and backed
;;; the timer off to 3.2 s via the Initial-only counter. The fix measures
;;; smoothed_rtt/rttvar per RFC 9002 §5.3 and arms
;;; PTO = smoothed + max(4*rttvar, 1ms) + max_ack_delay (RFC 9002 §6.2.1),
;;; backed off per-connection. Initial PTO is 1 s so the first flights
;;; never fire spuriously on a high-latency path.

(defconstant +quic-initial-rtt+ 0.333)
(defconstant +quic-initial-rttvar+ 0.166)
(defconstant +quic-pto-granularity+ 0.001)
(defconstant +quic-default-max-ack-delay+ 0.025)

;;; ---- spaces ----

(defstruct qspace
  key iv hp ; outbound packet-protection keys for this space
  rkey riv rhp ; inbound packet-protection keys for this space
  (crypto-acked-ranges nil)
  (crypto-acked-prefix 0)
  (crypto-processed 0)
  (send-pn 0)
  (recv-largest -1)
  (recv-seen (make-hash-table))
  (recv-ranges nil) ; sorted (lo . hi) intervals of received packet numbers
  (ack-needed nil)
  (ack-pending 0) ; ack-eliciting app packets received since the last ACK
  ;; crypto byte-stream state
  (crypto-in (make-array 0 :element-type '(unsigned-byte 8)
                         :adjustable t :fill-pointer 0))
  (crypto-in-contig 0)
  (crypto-pending nil) ; list of (offset . bytes), unordered
  (crypto-out (make-array 0 :element-type '(unsigned-byte 8)
                          :adjustable t :fill-pointer 0))
  (crypto-sent 0)   ; bytes handed to packets
  (crypto-acked 0)  ; contiguous acked prefix
  ;; sent packets awaiting ack: list of (pn time eliciting-p c0 c1)
  ;; where [c0,c1) is the crypto range carried
  (inflight nil)
  (pto-count 0))

(defun qspace-record-crypto (space offset bytes)
  "File CRYPTO bytes; returns T if new contiguous data arrived."
  (let ((contig (qspace-crypto-in-contig space)))
    (cond ((< (+ offset (length bytes)) contig)
           nil)
          ((<= offset contig)
           (qspace-absorb space offset bytes)
           t)
          (t
           (push (cons offset (copy-seq bytes))
                 (qspace-crypto-pending space))
           nil))))

(defun qspace-absorb (space offset bytes)
  "Append the fresh tail of BYTES at OFFSET, then absorb any pending
   chunks that now connect. Caller handles the cond dispatch."
  (let ((skip (max 0 (- (qspace-crypto-in-contig space) offset))))
    (ub8-append-from (qspace-crypto-in space) bytes skip)
    (incf (qspace-crypto-in-contig space) (- (length bytes) skip)))
  (loop
    (let ((hit (assoc (qspace-crypto-in-contig space)
                      (qspace-crypto-pending space)
                      :test #'=)))
      (unless hit (return nil))
      (setf (qspace-crypto-pending space)
            (remove hit (qspace-crypto-pending space)))
      (let ((chunk (cdr hit)))
        (ub8-append (qspace-crypto-in space) chunk)
        (incf (qspace-crypto-in-contig space) (length chunk))))))

(defun qspace-crypto-unsent (space)
  (subseq (qspace-crypto-out space) (qspace-crypto-sent space)))

(defun qspace-crypto-queue (space bytes)
  ;; Bulk copy: this used to VECTOR-PUSH-EXTEND once per byte (a full
  ;; generic call per byte, per the disassembly).
  (ub8-append (qspace-crypto-out space) bytes))

;;; ---- streams (QUIC byte streams) ----

(defstruct qstream
  id
  (send-buf (make-array 0 :element-type '(unsigned-byte 8)
                        :adjustable t :fill-pointer 0))
  (send-fin nil)
  (send-sent 0)
  (send-acked 0)
  (send-acked-ranges nil)
  (send-fin-acked nil)
  (recv-buf (make-array 0 :element-type '(unsigned-byte 8)
                        :adjustable t :fill-pointer 0))
  (recv-contig 0)
  (recv-read 0) ; consumed prefix of recv-buf (stream lock)
  (recv-pending nil)
  (recv-fin-len nil) ; final size when FIN seen
  (lock) (cv))

(defun qstream-record (stream offset bytes fin-p)
  "File STREAM bytes; returns T if readable progress was made."
  (bt:with-lock-held ((qstream-lock stream))
    (let ((contig (qstream-recv-contig stream)))
      (when fin-p
        (setf (qstream-recv-fin-len stream) (+ offset (length bytes))))
      (cond ((< (+ offset (length bytes)) contig)
             (bt:condition-notify (qstream-cv stream))
             nil)
            ((<= offset contig)
             (qstream-absorb stream offset bytes)
             (bt:condition-notify (qstream-cv stream))
             t)
            (t
             (push (cons offset (copy-seq bytes))
                   (qstream-recv-pending stream))
             (bt:condition-notify (qstream-cv stream))
             nil)))))

(defun qstream-absorb (stream offset bytes)
  "Append the fresh tail of BYTES at OFFSET, then absorb connected
   pending chunks. Caller holds the stream lock."
  (let ((skip (max 0 (- (qstream-recv-contig stream) offset))))
    (ub8-append-from (qstream-recv-buf stream) bytes skip)
    (incf (qstream-recv-contig stream) (- (length bytes) skip)))
  (loop
    (let ((hit (assoc (qstream-recv-contig stream)
                      (qstream-recv-pending stream)
                      :test #'=)))
      (unless hit (return nil))
      (setf (qstream-recv-pending stream)
            (remove hit (qstream-recv-pending stream)))
      (let ((chunk (cdr hit)))
        (ub8-append (qstream-recv-buf stream) chunk)
        (incf (qstream-recv-contig stream) (length chunk))))))

;;; ---- connection ----

(defstruct quic-conn
  role ; :client or :server
  socket peer-host peer-port
  dcid scid peer-cid ; our-dcid(their scid) our-scid their... see below
  ;; wire CIDs: we SEND with dcid = peer's scid; we receive on our scid.
  (orig-dcid nil) ; client's original DCID (server learns it on 1st Initial)
  (hs-done-pending nil) ; server: HANDSHAKE_DONE frame still to emit
  (creds-rsa nil) ; server: ironclad RSA private key for CertificateVerify
  (creds-cert nil) ; server: certificate DER bytes offered in CERT
  (owns-socket nil) ; client conns own (and close) their socket
  initial handshake app ; qspace per level
  tls ; tls-session struct (below)
  streams ; hash id -> qstream
  (lock) (closed nil)
  (streams-cv)
  (peer-streams-pending nil) ; peer-opened bidi ids awaiting accept
  (next-local-bidi 0) ; client: 0,4,8... server: 1,5,9...
  (next-local-uni 2)  ; client: 2,6... server: 3,7...
  (h3-ready nil) (h3-ready-cv)
  (smoothed-rtt +quic-initial-rtt+) (rttvar +quic-initial-rttvar+)
  (min-rtt nil) (pto-count 0) (max-ack-delay +quic-default-max-ack-delay+)
  (pto-deadline nil)
  (h3-handler nil)) ; set by H3 layer: (conn stream-id) on peer bidi

(defstruct tls-session
  role
  state ; :need-ch :flight-sent :need-finished :wait-done :ready
  keypair ; our x25519
  peer-share
  shared-secret
  handshake-secret master-secret
  c-hs s-hs c-ap s-ap ; traffic secrets
  ch-bytes sh-bytes ; transcript messages (raw, with headers)
  ee-bytes cert-bytes cv-bytes sfin-bytes cfin-bytes
  cert-der ; server certificate bytes being offered/verified
  cert-pub ; pinned/checked RSA public key (client verifies)
  peer-tp ; decoded transport params alist
  done)

(defun quic-space (conn space-id)
  "The qspace for SPACE-ID (0 initial, 1 handshake, 2 app)."
  (ecase space-id
    (0 (quic-conn-initial conn))
    (1 (quic-conn-handshake conn))
    (2 (quic-conn-app conn))))

(defun quic-conn-in-keys (conn space-id)
  "Inbound packet-protection keys for SPACE-ID."
  (let ((s (quic-space conn space-id)))
    (values (qspace-rkey s) (qspace-riv s) (qspace-rhp s))))

(defun quic-install-keys (conn space-id out-secret in-secret)
  "Install packet protection from handshake/1-RTT traffic SECRETS."
  (let ((s (quic-space conn space-id)))
    (multiple-value-bind (k iv hp) (quic-protection-keys out-secret)
      (setf (qspace-key s) k (qspace-iv s) iv (qspace-hp s) hp))
    (multiple-value-bind (k iv hp) (quic-protection-keys in-secret)
      (setf (qspace-rkey s) k (qspace-riv s) iv (qspace-rhp s) hp))))

(defun quic-peek-long-dcid (bytes start)
  "Read the DCID from a long-header packet without decrypting.
   Returns the DCID bytes or NIL."
  (handler-case
      (let ((pos (1+ start)))
        (incf pos 4) ; version
        (let ((dl (aref bytes pos)))
          (subseq bytes (1+ pos) (+ pos 1 dl))))
    (error () nil)))

(defun quic-space-for-packet (conn long-p ptype)
  (cond ((not long-p) (quic-conn-app conn))
        ((= ptype 0) (quic-conn-initial conn))
        ((= ptype 2) (quic-conn-handshake conn))
        (t nil)))

(defun quic-new-conn (role socket peer-host peer-port dcid scid)
  (flet ((mk () (make-qspace :recv-seen (make-hash-table))))
    (make-quic-conn
     :role role :socket socket :peer-host peer-host :peer-port peer-port
     :dcid dcid :scid scid
     :initial (mk) :handshake (mk) :app (mk)
     :streams (make-hash-table)
     :lock (bt:make-lock "quic-conn") :streams-cv (bt:make-condition-variable)
     :h3-ready-cv (bt:make-condition-variable)
     :next-local-bidi (if (eq role :client) 0 1)
     :next-local-uni (if (eq role :client) 2 3))))

;;; ---- transport parameter ids (RFC 9000 §18) ----

(defconstant +tp-original-dcid+ 0)
(defconstant +tp-max-idle-timeout+ 1)
(defconstant +tp-max-udp-payload+ 3)
(defconstant +tp-initial-max-data+ 4)
(defconstant +tp-initial-max-stream-data-bidi-local+ 5)
(defconstant +tp-initial-max-stream-data-bidi-remote+ 6)
(defconstant +tp-initial-max-stream-data-uni+ 7)
(defconstant +tp-initial-max-streams-bidi+ 8)
(defconstant +tp-initial-max-streams-uni+ 9)
(defconstant +tp-ack-delay-exponent+ 10)
(defconstant +tp-max-ack-delay+ 11)
(defconstant +tp-active-connection-id-limit+ 14)
(defconstant +tp-initial-source-cid+ 15)

;;; ---- transport parameters (ours) ----

(defun quic-tp-our-defaults (conn &key original-dcid)
  (let ((tp (list (cons +tp-max-idle-timeout+ 30000)
                  (cons +tp-max-udp-payload+ 1452)
                  (cons +tp-initial-max-data+ 1048576)
                  (cons +tp-initial-max-stream-data-bidi-local+ 262144)
                  (cons +tp-initial-max-stream-data-bidi-remote+ 262144)
                  (cons +tp-initial-max-stream-data-uni+ 262144)
                  (cons +tp-initial-max-streams-bidi+ 100)
                  (cons +tp-initial-max-streams-uni+ 100)
                  (cons +tp-ack-delay-exponent+ 3)
                  (cons +tp-max-ack-delay+ 25)
                  (cons +tp-active-connection-id-limit+ 2)
                  (cons +tp-initial-source-cid+ (quic-conn-scid conn)))))
    (when original-dcid
      (push (cons +tp-original-dcid+ original-dcid) tp))
    tp))
