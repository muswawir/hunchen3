;;; hunchen3.asd — HTTP/2 + HTTP/3 plugin for Hunchentoot.
;;; Hunchentoot-only: no app code, no deepreed imports.
(asdf:defsystem #:hunchen3
  :description "HTTP/2 and HTTP/3 (QUIC) support for Hunchentoot."
  :author "hunchen3"
  :license "MIT"
  :version "0.1.0"
  :depends-on (#:hunchentoot
               #:bordeaux-threads
               #:flexi-streams
               #:chunga
               #:cl-ppcre
               #:trivial-gray-streams
               #:cl-base64
               #:ironclad
               #:usocket
               #:salza2)
  :serial t
  :components ((:module "src"
                :components ((:file "package")
                             (:file "bytes")
                             (:file "frame")
                             (:file "huffman-table")
                             (:file "hpack")
                             (:file "h2-connection")
                             (:file "chunked")
                             ;; streaming h2 responses (Hunchentoot writes into
                             ;; a sink; the sink emits HEADERS/DATA as it goes)
                             (:file "h2-stream")
                             (:file "edge")
                             ;; live edge config: validate-then-swap on SIGHUP
                             (:file "edge-config")
                             ;; static files from disk (etag/range/conditional)
                             (:file "static")
                             (:file "h2c-upgrade")
                             ;; server-side ALPN (SSL_CTX_set_alpn_select_cb):
                             ;; without it no browser will speak h2 over TLS
                             (:file "alpn")
                             ;; server-side SNI (servername callback):
                             ;; several certificates on one port
                             (:file "sni")
                             ;; TLS policy: HSTS + cipher/version knobs on the
                             ;; shared cl+ssl context (before h2-acceptor and
                             ;; server, which both build on it)
                             (:file "tls-policy")
                             (:file "h2-acceptor")
                             (:file "cert-rotate")
                             (:file "qpack-table")
                             (:file "quic")
                             (:file "tls13")
                             (:file "quic-frames")
                             (:file "quic-conn")
                             (:file "quic-hshake")
                             (:file "qpack")
                             (:file "h3")
                             ;; streaming h3 responses (same sink shape as
                             ;; h2-stream, but emitting H3 frames; after h3
                             ;; for its frame helpers and error condition)
                             (:file "h3-stream")
                             (:file "udp-transport")
                             (:file "ws-transport")
                             (:file "http3")
                             (:file "quic-h3")
                             ;; Slow/hostile traffic: gate, deadlines and
                             ;; admission caps — nginx-free edge behaviour.
                             (:file "limits")
                             ;; gzip response compression (nginx `gzip on`)
                             (:file "compress")
                             (:file "server")))))
