;;; bench-all.lisp — benchmark every hot path in hunchen3.
;;; Run: sbcl --non-interactive --load bench/bench-all.lisp
;;; Prints: name | iters | total-ms | us/op | bytes-consed/op
(in-package #:cl-user)

(ql:quickload :hunchen3 :silent t)
(defpackage #:hunchen3-bench (:use #:cl #:hunchen3))
(in-package #:hunchen3-bench)

(defmacro bench (name n &body body)
  (let ((g (gensym)))
    `(progn
       ;; warmup
       (dotimes (,g (max 1 (floor ,n 10))) ,@body)
       (sb-ext:gc :full t)
       (let ((t0 (get-internal-real-time))
             (c0 (sb-ext:get-bytes-consed)))
         (dotimes (,g ,n) ,@body)
         (let ((t1 (get-internal-real-time))
               (c1 (sb-ext:get-bytes-consed)))
           (format t "~&~A | iters=~D | total-ms=~,1F | us/op=~,3F | B/op=~,1F~%"
                   ,name ,n
                   (/ (* 1000.0 (- t1 t0)) internal-time-units-per-second)
                   (/ (* 1000000.0 (- t1 t0)) internal-time-units-per-second ,n)
                   (/ (float (- c1 c0)) ,n)))))))

(defun %octets (string)
  (flexi-streams:string-to-octets string :external-format :utf-8))

;;; ---------- fixtures ----------

(defparameter *ua* "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36")
(defparameter *req-headers*
  `((":authority" . "example.com") (":method" . "GET") (":path" . "/index.html?x=1&y=2")
    (":scheme" . "https") ("user-agent" . ,*ua*)
    ("accept" . "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
    ("accept-encoding" . "gzip, deflate, br") ("cookie" . "sess=abc123; theme=dark; lang=en")))
(defparameter *resp-headers*
  `((":status" . "200") ("content-type" . "text/html; charset=utf-8")
    ("content-length" . "12345") ("server" . "hunchen3")
    ("date" . "Wed, 21 Oct 2015 07:28:00 GMT") ("cache-control" . "no-cache")
    ("set-cookie" . "sess=xyz789; Path=/; HttpOnly") ("vary" . "accept-encoding")))

(defparameter *req-block* (hpack-encode *req-headers*))
(defparameter *resp-block* (hpack-encode-block (hunchen3::make-hpack-encoder) *resp-headers*))
(defparameter *huff-sample* (%octets *ua*))
(defparameter *huff-enc* (huffman-encode *huff-sample*))
(defparameter *qpack-block* (qpack-encode-block *resp-headers*))

(defparameter *frame-payload* (make-array 4096 :element-type '(unsigned-byte 8) :initial-element 65))
(defparameter *key16* (make-array 16 :element-type '(unsigned-byte 8) :initial-element 7))
(defparameter *iv12* (make-array 12 :element-type '(unsigned-byte 8) :initial-element 9))
(defparameter *aad* (make-array 24 :element-type '(unsigned-byte 8) :initial-element 3))
(defparameter *pt* (make-array 1200 :element-type '(unsigned-byte 8) :initial-element 42))
(defparameter *ct+tag* nil)
(defparameter *nonce-test* nil)

(defparameter *sites*
  (list (make-edge-site :hostname "deepreed.com" :apex "deepreed.com"
                        :server-header "Deepreed" :max-body-bytes (* 64 1024 1024))
        (make-edge-site :hostname "ninx.xyz" :apex "ninx.xyz"
                        :server-header "Ninx" :max-body-bytes (* 1024 1024))))

(defparameter *decode-int-vec* (make-array 3 :element-type '(unsigned-byte 8) :initial-contents #(31 154 10)))
(defparameter *chunked-wire* (let ((out (flexi-streams:make-in-memory-output-stream :element-type '(unsigned-byte 8))))
  (dotimes (i 64)
    (write-sequence (%octets (format nil "4000~C~C" #\Return #\Linefeed)) out)
    (write-sequence (make-array 16384 :element-type '(unsigned-byte 8) :initial-element 66) out)
    (write-sequence (%octets (format nil "~C~C" #\Return #\Linefeed)) out))
  (write-sequence (%octets (format nil "0~C~C~C~C" #\Return #\Linefeed #\Return #\Linefeed)) out)
  (flexi-streams:get-output-stream-sequence out)))

(defparameter *h1-head*
  (%octets (format nil "HTTP/1.1 200 OK~C~Ccontent-type: text/html~C~Ccontent-length: 12345~C~Cserver: hunchen3~C~C~C~C"
                   #\Return #\Linefeed #\Return #\Linefeed #\Return #\Linefeed #\Return #\Linefeed #\Return #\Linefeed)))

(defparameter *b64-settings* "TQAAAGQAAAGh___8AAAGi_wAAEpA")
(defparameter *h3-frame* (hunchen3::h3-encode-frame 1 (make-array 200 :element-type '(unsigned-byte 8) :initial-element 68)))
(defparameter *h3-payload* (subseq *h3-frame* 2))
(defparameter *ws-1k* (make-array 1000 :element-type '(unsigned-byte 8) :initial-element 65))
(defparameter *secret32* (make-array 32 :element-type '(unsigned-byte 8) :initial-element 11))
(defparameter *ws-frame-plain* (hunchen3::ws-encode-frame 2 (make-array 1000 :element-type '(unsigned-byte 8) :initial-element 65)))
(defparameter *ws-frame-masked* (hunchen3::ws-encode-frame 2 (make-array 1000 :element-type '(unsigned-byte 8) :initial-element 65) :mask t :mask-key (make-array 4 :element-type '(unsigned-byte 8) :initial-element 9)))
(defparameter *ws-key* "dGhlIHNhbXBsZSBub25jZQ==")
(defparameter *kp1* (hunchen3::tls-generate-x25519))
(defparameter *kp2* (hunchen3::tls-generate-x25519))
(defparameter *msgs* (make-array 2048 :element-type '(unsigned-byte 8) :initial-element 13))

(defun run-all ()
  (format t "~&=== hunchen3基准 bench (SBCL ~A) ===~%" (lisp-implementation-version))
  (bench "huffman-encode/300B" 3000 (huffman-encode *huff-sample*))
  (bench "huffman-decode/300B" 3000 (hunchen3::huffman-decode *huff-enc*))
  (bench "huffman-encoded-length" 10000 (hunchen3::huffman-encoded-length *huff-sample*))
  (bench "hpack-encode-block/resp8" 1000 (hpack-encode-block (hunchen3::make-hpack-encoder) *resp-headers*))
  (bench "hpack-encode/req8" 1000 (hpack-encode *req-headers*))
  (bench "hpack-decode-block/req" 2000 (hpack-decode-block (hunchen3::make-hpack-context) *req-block*))
  (bench "hpack-encode-integer" 50000 (hunchen3::hpack-encode-integer 1337 5 0))
  (bench "hpack-decode-integer" 50000 (hunchen3::hpack-decode-integer *decode-int-vec* 5))
  (bench "frame-write+read/4K" 1000
    (let* ((f (hunchen3::make-frame :type +frame-headers+ :flags #x4 :stream-id 1 :payload *frame-payload*))
           (s (flexi-streams:make-in-memory-output-stream :element-type '(unsigned-byte 8))))
      (write-frame f s)
      (read-frame (flexi-streams:make-in-memory-input-stream
                   (flexi-streams:get-output-stream-sequence s)))))
  (bench "quic-varint-enc+dec" 50000
    (let ((v (hunchen3::quic-varint-encode 151288809941952652)))
      (hunchen3::quic-varint-decode v)))
  (bench "hkdf-expand-label/32" 300 (hunchen3::hkdf-expand-label *secret32* "quic key" #() 32))
  (bench "quic-seal/1200B" 300 (setf *ct+tag* (hunchen3::quic-seal *key16* *iv12* *aad* *pt*)))
  (bench "quic-open/1200B" 300 (hunchen3::quic-open *key16* *iv12* *aad* *ct+tag*))
  (bench "quic-nonce" 20000 (setf *nonce-test* (hunchen3::quic-nonce *iv12* 151288809941952652)))
  (bench "quic-hp-mask" 2000 (hunchen3::quic-hp-mask *key16* (make-array 16 :element-type '(unsigned-byte 8) :initial-element 5)))
  (bench "qpack-encode-block/resp8" 1000 (qpack-encode-block *resp-headers*))
  (bench "qpack-decode-block/resp8" 1000 (qpack-decode-block (make-qpack-context) *qpack-block*))
  (bench "dechunk/1MB-64chunks" 10 (dechunk-stream (flexi-streams:make-in-memory-input-stream *chunked-wire*) (* 8 1024 1024)))
  (bench "normalize-host" 100000 (normalize-host "WWW.DeepReed.COM:443"))
  (bench "find-edge-site" 100000 (find-edge-site *sites* "WWW.DeepReed.COM:443"))
  (bench "apex-redirect-target" 50000 (apex-redirect-target *sites* "www.deepreed.com" "/a/b?q=1"))
  (bench "body-length-allowed-p" 100000 (body-length-allowed-p "123456" (* 64 1024 1024)))
  (bench "tls-transcript-hash/2K" 500 (hunchen3::tls-transcript-hash (list *msgs* *msgs*)))
  (bench "tls-x25519-shared" 200
    (hunchen3::tls-x25519-shared (hunchen3::tls-keypair-private *kp1*)
                                 (hunchen3::tls-keypair-public *kp2*)))
  (bench "base64url-decode/settings" 20000 (hunchen3::base64url-decode *b64-settings*))
  (bench "parse-h1-head" 20000 (hunchen3::parse-h1-head *h1-head*))
  (bench "h3-encode+split/200B" 20000
    (hunchen3::h3-split-frames (hunchen3::h3-encode-frame 1 *h3-payload*)))
  (bench "ws-frame-encode/1K" 20000
    (hunchen3::ws-encode-frame 2 *ws-1k* :mask t))
  (bench "ws-frame-decode/1K" 20000
    (hunchen3::ws-read-frame (flexi-streams:make-in-memory-input-stream *ws-frame-masked*) t))
  (bench "ws-frame-decode/1K-unmasked" 20000
    (hunchen3::ws-read-frame (flexi-streams:make-in-memory-input-stream *ws-frame-plain*) nil))
  (bench "ws-base64-encode/64B" 20000
    (hunchen3::ws-base64-encode (subseq *ws-1k* 0 64)))
  (bench "ws-accept-key" 20000
    (hunchen3::ws-accept-key *ws-key*))
  (bench "qf-encode+decode-ack" 10000
    (let ((enc (hunchen3::qf-encode-ack '((100 . 95) (80 . 70)) 25)))
      (hunchen3::qf-decode-ack enc 0 (length enc))))
  (format t "~&=== done ===~%"))

(run-all)
