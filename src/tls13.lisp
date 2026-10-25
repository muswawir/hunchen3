;;; tls13.lisp — minimal TLS 1.3 for QUIC (RFC 8446, QUIC profile RFC 9001).
;;;
;;; Constrained on purpose; every constraint is documented:
;;;  - Cipher suite: TLS_AES_128_GCM_SHA256 (0x1301) only.
;;;  - Key exchange: x25519 (0x001d) only. No HelloRetryRequest: both
;;;    endpoints are ours, so the client always offers what the server
;;;    wants. A third-party client offering only other groups fails
;;;    fast with handshake_failure.
;;;  - Authentication: server-only, RSA-PSS (rsa_pss_rsae_sha256,
;;;    0x0804) via ironclad. No client certs, no PSK/resumption/0-RTT.
;;;  - No TLS *record* layer: per RFC 9001 §5, handshake messages ride
;;;    QUIC CRYPTO frames directly (records are conceptual only).
;;;
;;; What this gives QUIC: traffic secrets per phase, from which
;;; quic.lisp derives packet protection keys, plus peer transport
;;; parameters and ALPN ("h3") negotiation.
(in-package #:hunchen3)

(define-condition tls-error (error)
  ((detail :initarg :detail :reader tls-detail))
  (:report (lambda (c s)
             (format s "TLS 1.3 error: ~a" (tls-detail c)))))

(defun tls-fail (format &rest args)
  (error 'tls-error :detail (apply #'format nil format args)))

;;; ---- byte utilities ----

(defun u16 (octets start)
  (+ (ash (aref octets start) 8) (aref octets (1+ start))))

(defun u24 (octets start)
  (+ (ash (aref octets start) 16)
     (ash (aref octets (1+ start)) 8)
     (aref octets (+ start 2))))

(defun bytes-u16 (value)
  (vector (ldb (byte 8 8) value) (ldb (byte 8 0) value)))

(defun bytes-u24 (value)
  (vector (ldb (byte 8 16) value) (ldb (byte 8 8) value)
          (ldb (byte 8 0) value)))

(defun bytes-with-u16-length (payload)
  (concatenate '(simple-array (unsigned-byte 8) (*))
               (bytes-u16 (length payload)) payload))

(defun bytes-with-u24-length (payload)
  (concatenate '(simple-array (unsigned-byte 8) (*))
               (bytes-u24 (length payload)) payload))

(defun ascii-bytes (string)
  (map '(simple-array (unsigned-byte 8) (*)) #'char-code string))

;;; ---- minimal DER parser (for RSA keys + SPKI pinning) ----
;;; Returns nested lists: (:seq (children...)) (:int n) (:raw tag bytes)
;;; Only what we need: SEQUENCE, INTEGER, OID/NULL (skipped as raw),
;;; BIT STRING, OCTET STRING, explicit [n].

(defun der-parse (octets &optional (start 0) end)
  "Parse one DER TLV at START. Returns (node next-offset)."
  (let* ((end (or end (length octets)))
         (tag (aref octets start))
         (pos (1+ start))
         (len-byte (aref octets pos)))
    (incf pos)
    (let ((len (if (< len-byte 128)
                   len-byte
                   (let ((n (- len-byte 128)) (v 0))
                     (when (> n 4) (tls-fail "DER length too long"))
                     (loop for i below n do
                       (setf v (+ (ash v 8) (aref octets pos)))
                       (incf pos))
                     v))))
      (when (> (+ pos len) end)
        (tls-fail "DER overrun tag=~x len=~a" tag len))
      (let ((body-start pos) (body-end (+ pos len)))
        (values
         (cond
           ((= tag #x30) ; SEQUENCE
            (list :seq (loop with p = body-start with out = nil
                            while (< p body-end) do
                              (multiple-value-bind (node np)
                                  (der-parse octets p body-end)
                                (push node out)
                                (setf p np))
                            finally (return (nreverse out)))))
           ((= tag #x02) ; INTEGER (unsigned)
            (list :int (loop with v = 0
                            for i from body-start below body-end do
                              (setf v (+ (ash v 8) (aref octets i)))
                            finally (return v))))
           ((= tag #x03) ; BIT STRING: first content byte = unused bits
            (list :bits (subseq octets (1+ body-start) body-end)))
           ((= tag #x04) ; OCTET STRING
            (list :octets (subseq octets body-start body-end)))
           ((and (>= tag #xa0) (<= tag #xbf)) ; constructed [n]
            (list :explicit (- tag #xa0)
                  (loop with p = body-start with out = nil
                        while (< p body-end) do
                          (multiple-value-bind (node np)
                              (der-parse octets p body-end)
                            (push node out)
                            (setf p np))
                        finally (return (nreverse out)))))
           (t (list :raw tag (subseq octets body-start body-end))))
         body-end)))))

(defun der-int (node)
  (unless (and (consp node) (eq (car node) :int))
    (tls-fail "DER: expected INTEGER, got ~a" (if (consp node) (car node) node)))
  (cadr node))

(defun der-seq (node)
  (unless (and (consp node) (eq (car node) :seq))
    (tls-fail "DER: expected SEQUENCE, got ~a" (if (consp node) (car node) node)))
  (cadr node))

(defun pem-bytes-to-der (bytes)
  "Strip PEM armor from BYTES, returning the DER octets.
   Returns NIL when BYTES are not PEM (no armor header), so callers
   can accept either encoding: DER passes through untouched."
  (when (and (>= (length bytes) 10)
             (equalp (subseq bytes 0 10)
                     (map '(simple-array (unsigned-byte 8) (*))
                           #'char-code "-----BEGIN")))
    (let ((text (map 'string #'code-char bytes)))
      (let* ((head-end (position #\Newline text))
             (foot-start (search "-----END" text)))
        (unless (and head-end foot-start (< head-end foot-start))
          (tls-fail "PEM: malformed armor"))
        (let ((body (remove-if-not
                       (lambda (ch)
                         (or (alphanumericp ch)
                             (char= ch #\+) (char= ch #\/) (char= ch #\=)))
                       (subseq text (1+ head-end) foot-start))))
          (handler-case (cl-base64:base64-string-to-usb8-array body)
            (error () (tls-fail "PEM: bad base64 armor"))))))))

(defun read-der-or-pem-file (path)
  "Read PATH as DER bytes, transparently stripping PEM armor.
   The QUIC backend takes DER, but operators keep PEM (letsencrypt,
   cl+ssl); sniffing the armor header accepts both spellings."
  (let ((bytes (read-der-file path)))
    (or (pem-bytes-to-der bytes) bytes)))

(defun load-rsa-private-key (der-path)
  "Load an RSA private key from DER (or PEM: armor is stripped).
   Accepts PKCS#1 (9 INTEGERs) and PKCS#8 (version, algorithm,
   OCTET STRING wrapping PKCS#1)."
  (let* ((bytes (read-der-or-pem-file der-path))
         (children (der-seq (der-parse bytes))))
    (when (and (= (length children) 3)
               (eq (car (first children)) :int)
               (eq (car (second children)) :seq)
               (eq (car (third children)) :octets))
      ;; PKCS#8: unwrap the inner OCTET STRING as PKCS#1
      (setf children (der-seq (der-parse (cadr (third children))))))
    (unless (= (length children) 9)
      (tls-fail "PKCS#1: expected 9 fields, got ~a" (length children)))
    (ironclad:make-private-key
     :rsa :n (der-int (second children)) :e (der-int (third children))
     :d (der-int (fourth children)) :p (der-int (fifth children))
     :q (der-int (sixth children)))))

(defun read-der-file (path)
  (with-open-file (in path :element-type '(unsigned-byte 8))
    (let ((out (make-array (file-length in) :element-type '(unsigned-byte 8))))
      (read-sequence out in)
      out)))

(defun cert-spki-rsa (cert-der)
  "Extract (n e) from a DER certificate's SubjectPublicKeyInfo.
   Used by our test client to pin the test certificate."
  (let* ((tbs (first (der-seq (der-parse cert-der))))
         ;; tbs: [version-explicit serial sigalg issuer validity subject spki ...]
         (tbs-children (der-seq tbs))
         (spki (find-if (lambda (c)
                          (and (consp c) (eq (car c) :seq)
                               (= (length (cadr c)) 2)
                               (eq (caar (cadr c)) :seq)))
                        tbs-children)))
    (unless spki
      (tls-fail "cert: SubjectPublicKeyInfo not found"))
    (let* ((bits (second (der-seq spki)))
           (rsa-key (der-seq (der-parse (cadr bits)))))
      (values (der-int (first rsa-key)) (der-int (second rsa-key))))))

;;; ---- TLS constants (constrained profile) ----

(defconstant +tls-aes-128-gcm-sha256+ #x1301)
(defconstant +tls-group-x25519+ #x001d)
(defconstant +tls-sig-rsa-pss-rsaes-sha256+ #x0804)
(defconstant +tls-version-12+ #x0303)   ; legacy_version on the wire
(defconstant +tls-version-13+ #x0304)

(defconstant +tls-ext-server-name+ #x0000)
(defconstant +tls-ext-signature-algorithms+ #x000d)
(defconstant +tls-ext-alpn+ #x0010)
(defconstant +tls-ext-supported-versions+ #x002b)
(defconstant +tls-ext-psk-modes+ #x002d)
(defconstant +tls-ext-key-share+ #x0033)
(defconstant +tls-ext-quic-tp+ #x0039)

(defconstant +tls-msg-client-hello+ 1)
(defconstant +tls-msg-server-hello+ 2)
(defconstant +tls-msg-encrypted-extensions+ 8)
(defconstant +tls-msg-certificate+ 11)
(defconstant +tls-msg-certificate-verify+ 15)
(defconstant +tls-msg-finished+ 20)

;;; ---- handshake message framing ----

(defun tls-handshake-wrap (msg-type body)
  (concatenate '(simple-array (unsigned-byte 8) (*))
               (vector msg-type) (bytes-u24 (length body)) body))

(defun tls-handshake-parse (octets start)
  "Parse one handshake message at START. Returns (type body next)."
  (let ((msg-type (aref octets start))
        (len (u24 octets (1+ start))))
    (values msg-type (subseq octets (+ start 4) (+ start 4 len))
            (+ start 4 len))))

;;; ---- ClientHello build (test client) ----

(defstruct tls-keypair
  (private nil) (public nil)) ; ironclad keys + raw pub bytes

(defun tls-generate-x25519 ()
  (multiple-value-bind (priv pub)
      (ironclad:generate-key-pair :curve25519)
    (make-tls-keypair
     :private priv
     :public (cadr (ironclad:destructure-public-key pub)))))

(defun tls-x25519-shared (priv-key peer-pub-bytes)
  (ironclad:diffie-hellman
   priv-key (ironclad:make-public-key :curve25519 :y peer-pub-bytes)))

(defun tls-build-client-hello (random32 key-share-pub quic-tp-bytes)
  "Build a constrained ClientHello. Returns raw handshake message."
  (let ((exts
         (concatenate
          '(simple-array (unsigned-byte 8) (*))
          ;; server_name: empty (we connect by IP in tests)
          ;; signature_algorithms: rsa_pss_rsae_sha256 only
          (bytes-u16 +tls-ext-signature-algorithms+)
          (bytes-with-u16-length
           (bytes-with-u16-length (bytes-u16 +tls-sig-rsa-pss-rsaes-sha256+)))
          ;; alpn: h3 (ProtocolNameList: u16 total, u8 len, bytes)
          (bytes-u16 +tls-ext-alpn+)
          (bytes-with-u16-length
           (concatenate '(simple-array (unsigned-byte 8) (*))
                        (bytes-u16 3) (vector 2) (ascii-bytes "h3")))
          ;; supported_versions: 1.3 only
          (bytes-u16 +tls-ext-supported-versions+)
          (bytes-with-u16-length (bytes-u16 +tls-version-13+))
          ;; key_share: x25519 only
          (bytes-u16 +tls-ext-key-share+)
          (bytes-with-u16-length
           (concatenate '(simple-array (unsigned-byte 8) (*))
                        (bytes-u16 (+ 2 2 32))
                        (bytes-u16 +tls-group-x25519+)
                        (bytes-with-u16-length key-share-pub)))
          ;; quic_transport_parameters (opaque to TLS)
          (bytes-u16 +tls-ext-quic-tp+)
          (bytes-with-u16-length quic-tp-bytes))))
    (tls-handshake-wrap
     +tls-msg-client-hello+
     (concatenate
      '(simple-array (unsigned-byte 8) (*))
      (bytes-u16 +tls-version-12+) random32
      (vector 0) ; empty session id
      (bytes-with-u16-length (bytes-u16 +tls-aes-128-gcm-sha256+))
      (vector 1 0) ; compression: null
      (bytes-with-u16-length exts)))))

;;; ---- ClientHello parse (server) ----

(defstruct tls-client-hello
  (random nil) (key-share nil) (alpn nil) (quic-tp nil))

(defun tls-parse-extensions (octets start end)
  "Parse extension list. Returns alist of (type . data)."
  (loop with pos = start with out = nil
        while (< pos end) do
          (let ((etype (u16 octets pos))
                (elen (u16 octets (+ pos 2))))
            (push (cons etype (subseq octets (+ pos 4) (+ pos 4 elen))) out)
            (setf pos (+ pos 4 elen)))
        finally (return (nreverse out))))

(defun tls-parse-client-hello (body)
  "Parse + validate a constrained ClientHello body. Signals tls-error."
  (let ((pos 0))
    (unless (= (u16 body pos) +tls-version-12+)
      (tls-fail "ClientHello: bad legacy_version ~x" (u16 body pos)))
    (let ((random (subseq body 2 34)))
      (setf pos 34)
      (let ((sid-len (aref body pos)))
        (setf pos (+ pos 1 sid-len))
        (let* ((cs-len (u16 body pos))
               (cs (loop for i from (+ pos 2) below (+ pos 2 cs-len) by 2
                         collect (u16 body i))))
          (unless (member +tls-aes-128-gcm-sha256+ cs)
            (tls-fail "ClientHello: no TLS_AES_128_GCM_SHA256"))
          (setf pos (+ pos 2 cs-len))
          (let ((comp-len (aref body pos)))
            (setf pos (+ pos 1 comp-len)) ; skip length byte + methods
            (let* ((ext-len (u16 body pos))
                   (exts (tls-parse-extensions body (+ pos 2) (+ pos 2 ext-len))))
              (tls-require-extensions exts random))))))))

(defun tls-require-extensions (exts random)
  (let ((sv (cdr (assoc +tls-ext-supported-versions+ exts)))
        (ks (cdr (assoc +tls-ext-key-share+ exts)))
        (sa (cdr (assoc +tls-ext-signature-algorithms+ exts)))
        (alpn (cdr (assoc +tls-ext-alpn+ exts)))
        (qtp (cdr (assoc +tls-ext-quic-tp+ exts))))
    (unless (and sv (= (length sv) 2) (= (u16 sv 0) +tls-version-13+))
      (tls-fail "ClientHello: supported_versions must be exactly 1.3"))
    (unless sa
      (tls-fail "ClientHello: missing signature_algorithms"))
    (let ((schemes (loop for i from 2 below (length sa) by 2
                         collect (u16 sa i))))
      (unless (member +tls-sig-rsa-pss-rsaes-sha256+ schemes)
        (tls-fail "ClientHello: no rsa_pss_rsae_sha256")))
    (unless (tls-alpn-offers-h3-p alpn)
      (tls-fail "ClientHello: ALPN must offer h3"))
    (unless qtp (tls-fail "ClientHello: missing quic_transport_parameters"))
    (make-tls-client-hello
     :random random
     :key-share (tls-find-x25519-share ks)
     :alpn "h3"
     :quic-tp qtp)))

(defun tls-alpn-offers-h3-p (alpn-data)
  (and alpn-data
       (let ((list-len (u16 alpn-data 0))
             (pos 2))
         (loop while (< pos (+ 2 list-len)) do
           (let ((n (aref alpn-data pos)))
             (when (and (= n 2)
                        (= (aref alpn-data (1+ pos)) (char-code #\h))
                        (= (aref alpn-data (+ pos 2)) (char-code #\3)))
               (return t))
             (setf pos (+ pos 1 n)))))))

(defun tls-find-x25519-share (ks-data)
  (unless ks-data (tls-fail "ClientHello: missing key_share"))
  (let ((list-len (u16 ks-data 0))
        (pos 2))
    (loop while (< pos (+ 2 list-len)) do
      (let ((group (u16 ks-data pos))
            (klen (u16 ks-data (+ pos 2))))
        (when (= group +tls-group-x25519+)
          (unless (= klen 32)
            (tls-fail "ClientHello: bad x25519 share length ~a" klen))
          (return (subseq ks-data (+ pos 4) (+ pos 4 klen))))
        (setf pos (+ pos 4 klen)))
      finally (tls-fail "ClientHello: no x25519 key share"))))

;;; ---- ServerHello / EncryptedExtensions build (server) ----

(defun tls-build-server-hello (random32 server-pub)
  (tls-handshake-wrap
   +tls-msg-server-hello+
   (concatenate
    '(simple-array (unsigned-byte 8) (*))
    (bytes-u16 +tls-version-12+) random32
    (vector 0) ; empty session id echo
    (bytes-u16 +tls-aes-128-gcm-sha256+)
    (vector 0) ; null compression
    (bytes-with-u16-length
     (concatenate
      '(simple-array (unsigned-byte 8) (*))
      ;; supported_versions
      (bytes-u16 +tls-ext-supported-versions+)
      (bytes-with-u16-length (bytes-u16 +tls-version-13+))
      ;; key_share
      (bytes-u16 +tls-ext-key-share+)
      (bytes-with-u16-length
       (concatenate '(simple-array (unsigned-byte 8) (*))
                    (bytes-u16 +tls-group-x25519+)
                    (bytes-with-u16-length server-pub))))))))

(defun tls-build-encrypted-extensions (quic-tp-bytes)
  (tls-handshake-wrap
   +tls-msg-encrypted-extensions+
   (bytes-with-u16-length
    (concatenate
     '(simple-array (unsigned-byte 8) (*))
     ;; alpn: h3 selected
     (bytes-u16 +tls-ext-alpn+)
     (bytes-with-u16-length
      (concatenate '(simple-array (unsigned-byte 8) (*))
                   (bytes-u16 3) (vector 2) (ascii-bytes "h3")))
     ;; quic transport parameters
     (bytes-u16 +tls-ext-quic-tp+)
     (bytes-with-u16-length quic-tp-bytes)))))

(defun tls-build-certificate (cert-der)
  (tls-handshake-wrap
   +tls-msg-certificate+
   (concatenate
    '(simple-array (unsigned-byte 8) (*))
    (vector 0) ; request_context empty
    (bytes-with-u24-length
     (concatenate '(simple-array (unsigned-byte 8) (*))
                  (bytes-with-u24-length cert-der)
                  (bytes-u16 0)))))) ; no extensions

(defun tls-cv-content (transcript-hash server-p)
  "The signed content for CertificateVerify (RFC 8446 §4.4.3)."
  (concatenate
   '(simple-array (unsigned-byte 8) (*))
   (make-array 64 :element-type '(unsigned-byte 8) :initial-element #x20)
   (ascii-bytes (if server-p "TLS 1.3, server CertificateVerify"
                    "TLS 1.3, client CertificateVerify"))
   (vector 0)
   transcript-hash))

(defun tls-rsa-signature-bytes (rsa-priv message)
  "Sign MESSAGE with RSA-PSS/SHA-256. Returns the 256-byte signature."
  (let* ((sig (ironclad:sign-message rsa-priv message :pss :sha256))
         (parts (ironclad:destructure-signature :rsa sig)))
    (ironclad:integer-to-octets (getf parts :s)
                                :n-bits (getf parts :n-bits))))

(defun tls-build-certificate-verify (rsa-priv transcript-hash)
  (tls-handshake-wrap
   +tls-msg-certificate-verify+
   (concatenate
    '(simple-array (unsigned-byte 8) (*))
    (bytes-u16 +tls-sig-rsa-pss-rsaes-sha256+)
    (bytes-with-u16-length
     (tls-rsa-signature-bytes
      rsa-priv (tls-cv-content transcript-hash t))))))

(defun tls-verify-certificate-verify (rsa-pub cv-body transcript-hash server-p)
  (let ((scheme (u16 cv-body 0))
        (sig-len (u16 cv-body 2)))
    (unless (= scheme +tls-sig-rsa-pss-rsaes-sha256+)
      (tls-fail "CertificateVerify: unexpected scheme ~x" scheme))
    (let ((sig (subseq cv-body 4 (+ 4 sig-len))))
      (unless (ironclad:verify-signature
               rsa-pub (tls-cv-content transcript-hash server-p)
               sig :pss :sha256)
        (tls-fail "CertificateVerify: bad signature")))))

(defun tls-build-finished (base-key transcript-hash)
  "Finished message from BASE-KEY (handshake or ap traffic secret)."
  (let* ((finished-key (hkdf-expand-label base-key "finished" #() 32))
         (m (ironclad:make-mac :hmac finished-key :sha256)))
    (ironclad:update-mac m transcript-hash)
    (let ((verify-data (ironclad:produce-mac m)))
      (tls-handshake-wrap +tls-msg-finished+ verify-data))))

(defun tls-check-finished (base-key transcript-hash body)
  (let* ((finished-key (hkdf-expand-label base-key "finished" #() 32))
         (m (ironclad:make-mac :hmac finished-key :sha256)))
    (ironclad:update-mac m transcript-hash)
    (unless (equalp (ironclad:produce-mac m) body)
      (tls-fail "Finished: verify_data mismatch"))))

;;; ---- key schedule (RFC 8446 §7.1; reuses quic.lisp HKDF) ----

(defun tls-empty-hash ()
  (ironclad:digest-sequence
   :sha256 (make-array 0 :element-type '(unsigned-byte 8))))

(defun tls-transcript-hash (messages)
  "SHA-256 over concatenated handshake messages (each with its header)."
  (declare (optimize (speed 3) (safety 1)))
  (let ((digest (ironclad:make-digest :sha256)))
    (dolist (m messages)
      ;; COERCE is a no-op when M is already a simple octet vector.
      (ironclad:update-digest
       digest (coerce m '(simple-array (unsigned-byte 8) (*)))))
    (ironclad:produce-digest digest)))

(defun tls-early-secret ()
  (hkdf-extract (make-array 32 :element-type '(unsigned-byte 8)
                            :initial-element 0)
                (make-array 32 :element-type '(unsigned-byte 8)
                            :initial-element 0)))

(defun tls-handshake-secret (shared-secret)
  (hkdf-extract (hkdf-expand-label (tls-early-secret) "derived"
                                   (tls-empty-hash) 32)
                shared-secret))

(defun tls-master-secret (handshake-secret)
  (hkdf-extract (hkdf-expand-label handshake-secret "derived"
                                   (tls-empty-hash) 32)
                (make-array 32 :element-type '(unsigned-byte 8)
                            :initial-element 0)))

(defun tls-derive (secret label transcript-hash)
  (hkdf-expand-label secret label transcript-hash 32))

;;; ---- QUIC transport parameter codec (RFC 9000 §18) ----

(defun tls-tp-encode (alist)
  "ALIST of (id . bytes-or-integer). Integers encode as varints."
  (apply #'concatenate '(simple-array (unsigned-byte 8) (*))
         (mapcar (lambda (tp)
                   (let ((val (if (integerp (cdr tp))
                                  (coerce (quic-varint-encode (cdr tp))
                                          '(simple-array (unsigned-byte 8) (*)))
                                  (cdr tp))))
                     (concatenate '(simple-array (unsigned-byte 8) (*))
                                  (coerce (quic-varint-encode (car tp))
                                          '(simple-array (unsigned-byte 8) (*)))
                                  (coerce (quic-varint-encode (length val))
                                          '(simple-array (unsigned-byte 8) (*)))
                                  val)))
                 alist)))

(defun tls-tp-decode (octets)
  "Decode transport parameter list into alist of (id . bytes)."
  (loop with pos = 0 with out = nil
        while (< pos (length octets)) do
          (multiple-value-bind (id p1)
              (quic-varint-decode octets :start pos)
            (multiple-value-bind (len p2)
                (quic-varint-decode octets :start p1)
              (push (cons id (subseq octets p2 (+ p2 len))) out)
              (setf pos (+ p2 len))))
        finally (return (nreverse out))))

(defun tls-tp-integer (alist id &optional default)
  (let ((tp (assoc id alist)))
    (if tp
        (quic-varint-decode (cdr tp))
        default)))

;;; ---- ServerHello / EncryptedExtensions / Certificate parse (client) ----

(defun tls-random32 ()
  "32 fresh random bytes for ServerHello/ClientHello random."
  (coerce (ironclad:random-data 32)
          '(simple-array (unsigned-byte 8) (*))))

(defun quic-random-cid ()
  "An 8-byte random connection ID."
  (coerce (ironclad:random-data 8)
          '(simple-array (unsigned-byte 8) (*))))

(defun tls-parse-server-share (ks-data)
  "Parse a server KeyShareEntry (no list wrapper, RFC 8446 §4.2.8)."
  (unless (and ks-data (>= (length ks-data) 4)
                (= (u16 ks-data 0) +tls-group-x25519+))
    (tls-fail "ServerHello: bad x25519 key_share"))
  (let ((klen (u16 ks-data 2)))
    (unless (= klen 32)
      (tls-fail "ServerHello: bad x25519 share length ~a" klen))
    (subseq ks-data 4 (+ 4 klen))))

(defun tls-parse-server-hello (body)
  "Parse + validate a ServerHello BODY. Returns (random key-share-pub)."
  (unless (= (u16 body 0) +tls-version-12+)
    (tls-fail "ServerHello: bad legacy_version ~x" (u16 body 0)))
  (let ((random (subseq body 2 34))
        (pos 34))
    (let ((sid-len (aref body pos)))
      (setf pos (+ pos 1 sid-len))
      (unless (= (u16 body pos) +tls-aes-128-gcm-sha256+)
        (tls-fail "ServerHello: unexpected cipher ~x" (u16 body pos)))
      (setf pos (+ pos 2))
      (incf pos 1) ; compression byte
      (let* ((ext-len (u16 body pos))
             (exts (tls-parse-extensions body (+ pos 2) (+ pos 2 ext-len))))
        (let ((sv (cdr (assoc +tls-ext-supported-versions+ exts)))
              (ks (cdr (assoc +tls-ext-key-share+ exts))))
          (unless (and sv (= (length sv) 2)
                       (= (u16 sv 0) +tls-version-13+))
            (tls-fail "ServerHello: supported_versions must be 1.3"))
          (values random (tls-parse-server-share ks)))))))

(defun tls-parse-certificate (body)
  "Parse a Certificate BODY. Returns the first certificate DER."
  (let ((pos 0))
    (let ((ctx-len (aref body pos)))
      (setf pos (+ pos 1 ctx-len))
      (let ((list-len (u24 body pos)))
        (setf pos (+ pos 3))
        (let ((end (+ pos list-len)))
          (when (>= pos end)
            (tls-fail "Certificate: empty chain"))
          (let ((cert-len (u24 body pos)))
            (setf pos (+ pos 3))
            (subseq body pos (+ pos cert-len))))))))

(defun tls-ee-quic-tp (body)
  "Extract quic_transport_parameters bytes from an EE BODY."
  (let* ((ext-len (u16 body 0))
         (exts (tls-parse-extensions body 2 (+ 2 ext-len)))
         (tp (cdr (assoc +tls-ext-quic-tp+ exts))))
    (unless tp
      (tls-fail "EncryptedExtensions: missing quic_transport_parameters"))
    tp))
