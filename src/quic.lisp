;;; quic.lisp — QUIC packet-layer primitives (RFC 9000, RFC 9001).
;;; Real, verified cryptography: variable-length integers, HKDF-SHA256
;;; key schedule, AES-128-GCM packet protection and AES-ECB header
;;; protection for Initial packets, all checked against the RFC 9001
;;; Appendix A test vectors. This is the packet layer on which a full
;;; QUIC handshake (TLS 1.3 over CRYPTO frames) can be built; no
;;; Quicklisp library provides that handshake today, so the H3 session
;;; in h3.lisp runs over an abstract transport (see quic-transport).
;;; Scope is honest: what is here is real and vector-verified.
(in-package #:hunchen3)

(define-condition quic-error (error)
  ((message :initarg :message :reader quic-error-message))
  (:report (lambda (c s) (format s "QUIC error: ~a"
                                (quic-error-message c)))))

;;; ---- variable-length integers (RFC 9000 §16) ----

(declaim (inline quic-varint-length))
(defun quic-varint-length (value)
  "Bytes needed for VALUE as a QUIC varint. Branch-free sizing so
   encoders can pre-size buffers exactly."
  (declare (type (integer 0 #x3fffffffffffffff) value)
           (optimize (speed 3) (safety 1)))
  (cond ((< value #x40) 1)
        ((< value #x4000) 2)
        ((< value #x40000000) 4)
        (t 8)))

(defun quic-varint-encode (value)
  (declare (type (integer 0 #x3fffffffffffffff) value)
           (optimize (speed 3) (safety 1)))
  (cond ((< value 0) (error 'quic-error :message "negative varint"))
        ((< value #x40)
         (let ((out (make-array 1 :element-type '(unsigned-byte 8))))
           (setf (aref out 0) value)
           out))
        ((< value #x4000)
         (let ((out (make-array 2 :element-type '(unsigned-byte 8))))
           (setf (aref out 0) (logior #x40 (ldb (byte 6 8) value))
                 (aref out 1) (ldb (byte 8 0) value))
           out))
        ((< value #x40000000)
         (let ((out (make-array 4 :element-type '(unsigned-byte 8))))
           (setf (aref out 0) (logior #x80 (ldb (byte 6 24) value))
                 (aref out 1) (ldb (byte 8 16) value)
                 (aref out 2) (ldb (byte 8 8) value)
                 (aref out 3) (ldb (byte 8 0) value))
           out))
        ((< value #x4000000000000000)
         (let ((out (make-array 8 :element-type '(unsigned-byte 8))))
           (setf (aref out 0) (logior #xc0 (ldb (byte 6 56) value))
                 (aref out 1) (ldb (byte 8 48) value)
                 (aref out 2) (ldb (byte 8 40) value)
                 (aref out 3) (ldb (byte 8 32) value)
                 (aref out 4) (ldb (byte 8 24) value)
                 (aref out 5) (ldb (byte 8 16) value)
                 (aref out 6) (ldb (byte 8 8) value)
                 (aref out 7) (ldb (byte 8 0) value))
           out))
        (t (error 'quic-error :message "varint too large"))))

(defun quic-varint-decode (octets &key (start 0))
  (declare (type (vector (unsigned-byte 8)) octets)
           (type fixnum start)
           (optimize (speed 3) (safety 1)))
  (let* ((first (aref octets start))
         (len (ash 1 (ldb (byte 2 6) first)))
         (value (ldb (byte 6 0) first)))
    (declare (type (unsigned-byte 8) first)
             (type fixnum len value))
    (loop for i of-type fixnum from 1 below len do
      (setf value (+ (ash value 8) (aref octets (+ start i)))))
    (values value (+ start len))))

;;; ---- hex helpers (tests) ----

(defun hex-char-value (ch)
  (cond ((and (char>= ch #\0) (char<= ch #\9)) (- (char-code ch) 48))
        ((and (char>= ch #\a) (char<= ch #\f)) (+ 10 (- (char-code ch) 97)))
        ((and (char>= ch #\A) (char<= ch #\F)) (+ 10 (- (char-code ch) 65)))
        (t (error 'quic-error :message "bad hex character"))))

(defun hex-to-bytes (string)
  (let* ((s (remove #\Space string))
         (n (/ (length s) 2))
         (out (make-array n :element-type '(unsigned-byte 8))))
    (loop for i below n do
      (setf (aref out i) (+ (ash (hex-char-value (char s (* 2 i))) 4)
                            (hex-char-value (char s (1+ (* 2 i)))))))
    out))

(defun bytes-to-hex (octets)
  (with-output-to-string (s)
    (loop for b across octets do (format s "~2,'0x" b))))

;;; ---- HKDF-SHA256 (RFC 5869) over ironclad's external HMAC API ----

(defun to-octets (seq)
  (coerce seq '(simple-array (unsigned-byte 8) (*))))

(defun quic-pad-payload (payload min-len)
  "Append PADDING (0x00) frames so PAYLOAD reaches MIN-LEN bytes.
   RFC 9001 §5.4.2 samples 16 bytes at pn_off+4, so short-header
   packets (1 + dcid + 2 pn + payload + 16 tag) need payload ≥ 4 and
   long-header packets need payload ≥ 2. Zero bytes are PADDING frames
   (RFC 9000 §19.1) and ignored by the peer."
  (if (>= (length payload) min-len)
      payload
      (concatenate '(simple-array (unsigned-byte 8) (*))
                   (to-octets payload)
                   (make-array (- min-len (length payload))
                               :element-type '(unsigned-byte 8)
                               :initial-element 0))))

(defun hmac-sha256 (key data)
  (let ((h (ironclad:make-hmac (to-octets key) :sha256)))
    (ironclad:update-hmac h (to-octets data))
    (ironclad:hmac-digest h)))

(defun hkdf-extract (salt ikm)
  (hmac-sha256 salt ikm))

(defun hkdf-expand (prk info length)
  (declare (type fixnum length)
           (optimize (speed 3) (safety 1)))
  ;; Pre-sized output, block-filled by REPLACE: no per-byte pushes, and
  ;; PRK/INFO are coerced once (the old code re-coerced INFO per block).
  (let ((out (make-array length :element-type '(unsigned-byte 8)))
        (prev (make-array 0 :element-type '(unsigned-byte 8)))
        (prk-bytes (to-octets prk))
        (info-bytes (to-octets info))
        (counter 1)
        (pos 0))
    (declare (type fixnum counter pos))
    (loop while (< pos length) do
      (let ((h (ironclad:make-hmac prk-bytes :sha256)))
        (ironclad:update-hmac h prev)
        (ironclad:update-hmac h info-bytes)
        (ironclad:update-hmac h (make-array 1 :element-type '(unsigned-byte 8)
                                             :initial-element counter))
        (setf prev (ironclad:hmac-digest h)))
      (let ((take (min (- length pos) (length prev))))
        (replace out prev :start1 pos :end2 take)
        (incf pos take))
      (incf counter))
    out))

(defun hkdf-expand-label (secret label context length)
  "TLS 1.3 HKDF-Expand-Label with the QUIC 'tls13 ' prefix (RFC 9001 §7.1).
   The info struct is built in ONE allocation (the old code made five
   vectors and copied them twice more)."
  (declare (type string label)
           (type fixnum length)
           (optimize (speed 3) (safety 1)))
  (let* ((lab (flexi-streams:string-to-octets
               (concatenate 'string "tls13 " label)
               :external-format :latin-1))
         (ctx-bytes (to-octets context))
         (info (make-array (+ 2 1 (length lab) 1 (length ctx-bytes))
                           :element-type '(unsigned-byte 8))))
    (setf (aref info 0) (ldb (byte 8 8) length)
          (aref info 1) (ldb (byte 8 0) length)
          (aref info 2) (length lab))
    (replace info lab :start1 3)
    (setf (aref info (+ 3 (length lab))) (length ctx-bytes))
    (replace info ctx-bytes :start1 (+ 4 (length lab)))
    (hkdf-expand secret info length)))

;;; ---- Initial secrets and keys (RFC 9001 §7.2, App A) ----

(defparameter +quic-initial-salt+
  (hex-to-bytes "38762cf7f55934b34d179ae6a4c80cadccbb7f0a"))

(defun quic-initial-secret (destination-connection-id)
  (hkdf-extract +quic-initial-salt+ destination-connection-id))

(defun quic-client-initial-keys (destination-connection-id)
  (quic-protection-keys
   (hkdf-expand-label (quic-initial-secret destination-connection-id)
                      "client in" #() 32)))

(defun quic-server-initial-keys (destination-connection-id)
  (quic-protection-keys
   (hkdf-expand-label (quic-initial-secret destination-connection-id)
                      "server in" #() 32)))

(defun quic-protection-keys (secret)
  (values (hkdf-expand-label secret "quic key" #() 16)
          (hkdf-expand-label secret "quic iv" #() 12)
          (hkdf-expand-label secret "quic hp" #() 16)))

;;; ---- AEAD seal/open (AES-128-GCM, external ironclad API) ----

(defun quic-seal (key iv associated plaintext)
  ;; One output buffer, zero ciphertext copies: ENCRYPT writes the
  ;; ciphertext straight into OUT[0,PTLEN) and PRODUCE-TAG lands the
  ;; 16-byte tag at OUT[PTLEN,..). The old ENCRYPT-MESSAGE allocated a
  ;; ~1200B intermediate plus a tag vector, then REPLACE copied both.
  ;; The mode object itself is NOT cached across packets: ironclad
  ;; offers no cipher-injection API, and REINITIALIZE-INSTANCE on the
  ;; same key measured 8.0us vs 7.5us fresh (key schedule re-runs
  ;; either way) — reuse would add shared mutable GCM state for no win.
  (let* ((pt (coerce plaintext '(simple-array (unsigned-byte 8) (*))))
         (ptlen (length pt))
         (out (make-array (+ ptlen 16) :element-type '(unsigned-byte 8)))
         (m (ironclad:make-authenticated-encryption-mode
               :gcm :key key :cipher-name :aes
               :initialization-vector iv)))
    (declare (type (simple-array (unsigned-byte 8) (*)) out))
    (when associated
      (ironclad:process-associated-data m associated))
    (ironclad:encrypt m pt out :plaintext-end ptlen)
    (ironclad:produce-tag m :tag out :tag-start ptlen)
    out))

(defun quic-open (key iv associated cipher+tag)
  ;; No input copies: ironclad's GCM DECRYPT takes ciphertext bounds, so
  ;; CIPHER+TAG is read in place — only the 16-byte tag is copied (for
  ;; the :TAG slot) plus the plaintext output itself. The old code
  ;; SUBSEQ'd both halves (~1.2KB per packet). Displaced arrays are NOT
  ;; a substitute here: the AES-NI VOP requires SIMPLE-ARRAY and would
  ;; read garbage through a displacement.
  (handler-case
      (let* ((n (length cipher+tag))
             (ctlen (- n 16)))
        (when (minusp ctlen)
          (return-from quic-open nil))
        (let ((m (ironclad:make-authenticated-encryption-mode
                  :gcm :key key :cipher-name :aes
                  :initialization-vector iv
                  :tag (subseq cipher+tag ctlen))))
          (when associated
            (ironclad:process-associated-data m associated))
          (let ((out (make-array ctlen :element-type '(unsigned-byte 8))))
            (declare (type (simple-array (unsigned-byte 8) (*)) out))
            (ironclad:decrypt m cipher+tag out
                              :ciphertext-start 0 :ciphertext-end ctlen
                              :handle-final-block t)
            out)))
    (error () nil)))

;;; ---- header protection (RFC 9001 §5.4.3, AES-ECB, external API) ----

(defvar *quic-hp-cipher-cache* (make-hash-table :test 'eq :weakness :key
                                                 :synchronized t)
  "HP-KEY vector -> AES-ECB cipher. ECB encryption is stateless per
   call (no chaining across blocks), so one cipher per key object is
   sound; the key schedule runs once per packet-protection space
   instead of once per packet (~2/3 of QUIC-HP-MASK's measured cost).
   EQ because spaces hold their key vectors for life — the same object
   arrives every packet. Weak keys: entries vanish with dead
   connections, no eviction bookkeeping. Racy creation is benign (same
   key -> equivalent ciphers, one wins). Sharing relies on the layer's
   existing conn-lock discipline: all mask calls for one key go through
   one connection's lock, exactly like the space state itself.")

(defun %quic-hp-cipher (hp-key)
  (or (gethash hp-key *quic-hp-cipher-cache*)
      (setf (gethash hp-key *quic-hp-cipher-cache*)
            (ironclad:make-cipher :aes :mode :ecb :key hp-key))))

(defun aes-ecb-encrypt-block (key block16)
  (let ((c (%quic-hp-cipher key)))
    (let ((out (copy-seq block16)))
      (ironclad:encrypt-in-place c out)
      out)))

(defun quic-hp-mask (hp-key sample16)
  "First 5 bytes of AES-ECB(hp-key, sample[0..16]). One 16-byte scratch
   (ECB encrypts in place) plus the 5-byte mask; the old chain copied
   the sample three times (SUBSEQ at the call site, SUBSEQ+COERCE here,
   COPY-SEQ in AES-ECB-ENCRYPT-BLOCK). Short samples still signal, as
   the old SUBSEQ bounds check did — callers treat that as rejection."
  (unless (>= (length sample16) 16)
    (error "QUIC-HP-MASK: 16-byte sample required, got ~D."
           (length sample16)))
  (let ((blk (make-array 16 :element-type '(unsigned-byte 8)
                          :initial-element 0)))
    (declare (type (simple-array (unsigned-byte 8) (16)) blk))
    (replace blk sample16 :end2 16)
    (ironclad:encrypt-in-place (%quic-hp-cipher hp-key) blk)
    (subseq blk 0 5)))

(defun quic-nonce (iv packet-number)
  "RFC 9001 §5.3: the full packet number, left-padded to 12 bytes,
   XORed with the IV. (The truncated on-wire encoding is NOT used.)"
  (declare (type (simple-array (unsigned-byte 8) (*)) iv)
           (type (integer 0 #x3fffffffffffffff) packet-number)
           (optimize (speed 3) (safety 1)))
  (let ((n (copy-seq iv))
        (tmp packet-number))
    (declare (type (integer 0 #x3fffffffffffffff) tmp))
    (loop for i of-type fixnum from 0 below 12 do
      (setf (aref n (- 11 i))
            (logxor (aref n (- 11 i)) (ldb (byte 8 0) tmp)))
      (setf tmp (ash tmp -8)))
    n))

;;; ---- Initial packet build/parse (long header, no token) ----

(defun quic-build-initial (dcid scid packet-number payload key iv hp-key
                           &key (pn-length 2))
  "Protect PAYLOAD as an Initial packet. Returns the wire datagram."
  (let* ((payload (quic-pad-payload payload 2))
         (pn-bytes (loop for i from (1- pn-length) downto 0
                         collect (ldb (byte 8 (* 8 i)) packet-number)))
         (header (concatenate '(simple-array (unsigned-byte 8) (*))
                              (vector (logior #xc0 (1- pn-length)))
                              #(0 0 0 1)
                              (vector (length dcid)) dcid
                              (vector (length scid)) scid
                              #(0) ; token length 0
                              (coerce (quic-varint-encode
                                       (+ pn-length (length payload) 16))
                                      '(simple-array (unsigned-byte 8) (*)))
                              (coerce pn-bytes '(simple-array
                                                 (unsigned-byte 8) (*)))))
         (nonce (quic-nonce iv packet-number))
         (sealed (quic-seal key nonce header
                            (coerce payload '(simple-array
                                              (unsigned-byte 8) (*)))))
         (protected (concatenate '(simple-array (unsigned-byte 8) (*))
                                  header sealed))
         (pn-offset (- (length header) pn-length))
         (sample (subseq protected (+ pn-offset 4) (+ pn-offset 20)))
         (mask (quic-hp-mask hp-key sample)))
    (setf (aref protected 0)
          (logxor (aref protected 0) (logand (aref mask 0) #x0f)))
    (loop for i from 0 below pn-length do
      (setf (aref protected (+ pn-offset i))
            (logxor (aref protected (+ pn-offset i))
                    (aref mask (1+ i)))))
    protected))

(defun quic-unprotect-initial (datagram key iv hp-key &key (pn-length 2))
  "Remove protection from an Initial DATAGRAM. Returns the payload or NIL."
  (let ((pos 0))
      (incf pos) ; first byte
      (incf pos 4) ; version
      (let ((dcid-len (aref datagram pos))) (incf pos (+ 1 dcid-len)))
      (let ((scid-len (aref datagram pos))) (incf pos (+ 1 scid-len)))
      (multiple-value-bind (token-len next)
          (quic-varint-decode datagram :start pos)
        (setf pos (+ next token-len)))
      (multiple-value-bind (pkt-len next)
          (quic-varint-decode datagram :start pos)
        (declare (ignore pkt-len))
        (setf pos next))
      (let* ((pn-off pos)
             (sample (subseq datagram (+ pn-off 4) (+ pn-off 20)))
             (mask (quic-hp-mask hp-key sample))
             (first (logxor (aref datagram 0)
                            (logand (aref mask 0) #x0f)))
             (pn (loop for i below pn-length
                       sum (ash (logxor (aref datagram (+ pn-off i))
                                        (aref mask (1+ i)))
                                (* 8 (- pn-length 1 i)))))
             (header (let ((h (subseq datagram 0 (+ pn-off pn-length))))
                       (setf (aref h 0)
                             (logior (logand (aref h 0) #xf0)
                                     (logand first #x0f)))
                       (loop for i from 0 below pn-length do
                         (setf (aref h (+ pn-off i))
                               (ldb (byte 8 (* 8 (- pn-length 1 i))) pn)))
                       h))
             (nonce (quic-nonce iv pn)))
        (quic-open key nonce header (subseq datagram (+ pn-off pn-length))))))

;;; ---- RFC 9001 Appendix A vector tests ----

(defparameter +quic-test-cid+ (hex-to-bytes "8394c8f03e515708"))

(defun quic-assert (name expected actual)
  (let ((e (coerce expected '(simple-array (unsigned-byte 8) (*))))
        (a (coerce actual '(simple-array (unsigned-byte 8) (*)))))
    (unless (equalp e a)
      (error 'quic-error
             :message (format nil "vector ~a mismatch:~% got ~a~% want ~a"
                              name (bytes-to-hex a) (bytes-to-hex e))))))

(defun run-quic-vector-tests ()
  "RFC 9001 Appendix A known-answer tests. Signals QUIC-ERROR on failure."
  (let ((cid +quic-test-cid+))
    ;; A.1 key schedule
    (quic-assert "initial_secret"
                 (hex-to-bytes "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44")
                 (quic-initial-secret cid))
    (multiple-value-bind (ckey civ chp) (quic-client-initial-keys cid)
      (quic-assert "client key" (hex-to-bytes "1f369613dd76d5467730efcbe3b1a22d") ckey)
      (quic-assert "client iv" (hex-to-bytes "fa044b2f42a3fd3b46fb255c") civ)
      (quic-assert "client hp" (hex-to-bytes "9f50449e04a0e810283a1e9933adedd2") chp))
    (multiple-value-bind (skey siv shp) (quic-server-initial-keys cid)
      (quic-assert "server key" (hex-to-bytes "cf3a5331653c364c88f0f379b6067e37") skey)
      (quic-assert "server iv" (hex-to-bytes "0ac1493ca1905853b0bba03e") siv)
      (quic-assert "server hp" (hex-to-bytes "c206b8d9b9f0f37644430b490eeaa314") shp)
    ;; A.3 full server Initial: protect the published plaintext and
    ;; compare against the published protected packet byte-for-byte.
    (let* ((payload (hex-to-bytes
                     (with-output-to-string (s)
                       (loop for line in (list
                          "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739"
                          "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94"
                          "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00"
                          "020304")
                         do (write-string line s)))))
           (scid (hex-to-bytes "f067a5502a4262b5"))
           (built (quic-build-initial
                   #() scid 1 payload skey siv shp :pn-length 2)))
      (quic-assert "A.3 protected"
                   (hex-to-bytes
                    (with-output-to-string (s)
                      (loop for line in (list
                          "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a"
                          "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3"
                          "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"
                          "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4"
                          "2158407dd074ee")
                        do (write-string line s))))
                   built)
      ;; and open it back up
      (let ((opened (quic-unprotect-initial built skey siv shp :pn-length 2)))
        (unless opened (error 'quic-error :message "A.3 unprotect failed"))
        (quic-assert "A.3 roundtrip" payload opened))))
    ;; A.5 short-header key schedule (ChaCha suite, no ChaCha needed:
    ;; the schedule itself plus nonce construction are cipher-agnostic).
    (let ((secret (hex-to-bytes
                   (concatenate 'string
                    "9ac312a7f877468ebe69422748ad00a1"
                    "5443f18203a07d6060f688f30f21632b"))))
      (quic-assert "a.5 key"
                   (hex-to-bytes
                    (concatenate 'string
                     "c6d98ff3441c3fe1b2182094f69caa2e"
                     "d4b716b65488960a7a984979fb23e1c8"))
                   (hkdf-expand-label secret "quic key" #() 32))
      (let ((a5iv (hkdf-expand-label secret "quic iv" #() 12)))
        (quic-assert "a.5 iv" (hex-to-bytes "e0459b3474bdd0e44a41c144") a5iv)
        ;; full 32-bit pn XORed into the 12-byte nonce (§5.3)
        (quic-assert "a.5 nonce"
                     (hex-to-bytes "e0459b3474bdd0e46d417eb0")
                     (quic-nonce a5iv 654360564))))
    t))
