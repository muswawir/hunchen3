;;; package.lisp — hunchen3 package definition.
(defpackage #:hunchen3
  (:use #:cl)
  (:export
   ;; acceptor (the public seam into Hunchentoot)
   #:h2-acceptor-mixin
   #:h2c-acceptor
   #:h2c-upgrade-acceptor
   #:h2-ssl-acceptor
   #:h2-enabled-p
   #:advertise-alt-svc
   #:socket-handoff-mixin
   #:inherited-socket-fd
   #:systemd-listen-fds
   ;; standalone server & swank
   #:hunchen3-server-acceptor
   ;; process lifecycle: drain in-flight requests on SIGTERM
   #:wait-for-thread-exit
   #:drain-and-exit
   #:start-drain-thread
   #:request-shutdown
   #:server-worker-count
   #:*drain-timeout*
   #:*shutdown-requested*
   ;; live edge config (SIGHUP reload)
   #:*edge-sites*
   #:*edge-generation*
   #:edge-config-load
   #:edge-config-reload
   #:edge-config-init
   #:read-edge-config-file
   #:request-edge-reload
   #:enable-reload-signal
   #:start-reload-thread
   #:stop-reload-thread
   #:edge-status-line
   #:start-hunchen3-server
   #:start-swank-server
   #:toplevel
   ;; frame codec (RFC 9113 §6)
   #:read-frame #:write-frame
   #:frame-type #:frame-flags #:frame-stream-id #:frame-payload
   #:+frame-data+ #:+frame-headers+ #:+frame-priority+
   #:+frame-rst-stream+ #:+frame-settings+ #:+frame-push-promise+
   #:+frame-ping+ #:+frame-goaway+ #:+frame-window-update+
   #:+frame-continuation+
   ;; HPACK (RFC 7541)
   #:hpack-encode #:hpack-decode #:hpack-decode-block
   #:hpack-encode-block #:huffman-encode
   #:make-hpack-context #:hpack-context
   #:make-hpack-encoder #:hpack-encoder
   #:static-table-entry
   ;; connection
   #:serve-h2-connection
   #:h2-preface-p
   ;; bounded chunked -> Content-Length (RFC 9110 §7.1)
   #:chunked-normalizing-mixin
   #:normalize-chunked-p #:max-normalized-body
   #:dechunk-stream #:chunk-error #:body-too-large
   #:chunk-error-message #:body-too-large-limit
   #:chunked-request-p #:maybe-normalize-chunked-body
   ;; in-process edge (vhosts, redirects, ACME, headers; nginx-h.txt)
   #:edge-site #:make-edge-site #:edge-site-p
   #:edge-site-hostname #:edge-site-apex #:edge-site-server-header
   #:edge-site-max-body-bytes #:edge-site-security-headers
   #:edge-site-proxy-read-timeout #:edge-site-backend-port
   #:edge-site-acme-root #:acme-request-token
   #:edge-site-https-only #:alpn-supported-p #:make-tls-server-stream
   #:edge-site-h3-enabled #:edge-site-h3-port
   #:edge-site-h3-cert-file #:edge-site-h3-key-file
   #:alt-svc-for-host #:*h3-alt-svc-ma*
   #:edge-h3-start #:edge-h3-stop #:*edge-h3-listeners*
   ;; server-side SNI: several certificates on one port (sni.lisp)
   #:install-server-sni #:sni-context-for #:sni-clear-context-cache
   #:sni-ensure-mapping #:sni-mapping-from-sites #:sni-normalize-name
   #:edge-site-ssl-certificate-file #:edge-site-ssl-privatekey-file
   #:edge-site-ssl-privatekey-password
   #:edge-site-static-root #:edge-site-static-enabled
   #:edge-site-static-cache-control
   ;; static files from disk (etag, ranges, conditional GET)
   #:static-apply-request #:static-resolve-path #:static-parse-range
   #:static-content-type #:static-etag #:parse-http-date
   #:if-none-match-matches-p #:static-site-configured-p
   #:*static-chunk-bytes* #:*static-url-prefix*
   #:normalize-host #:find-edge-site #:canonical-host-p
   #:apex-redirect-target #:site-max-body-for-host
   #:server-header-for-host #:security-headers-for-host
   #:body-length-allowed-p #:validate-edge-config
   #:acme-token-valid-p #:acme-challenge-file #:read-acme-challenge
   #:apply-edge-headers
   ;; the whole edge decision for one request (:served / :pass)
   #:edge-apply-request
   #:edge-write-refusal
   #:http/1-p
   #:acme-request-token
   ;; gzip response compression (nginx `gzip on`)
   #:maybe-gzip
   #:accept-gzip-p
   #:gzip-type-eligible-p
   #:gzip-octets
   #:*gzip-min-bytes*
   ;; hot TLS rotation (validated atomic swap; per-handshake reads)
   #:rotate-ssl-files #:validate-pem-pair
   #:cert-error #:cert-error-message #:*openssl-binary*
   ;; QPACK (RFC 9204; static + dynamic decode, static encode)
   #:qpack-encode-block #:qpack-decode-block
   #:make-qpack-context #:qpack-context
   #:qpack-process-encoder-stream
   ;; QUIC packet protection (RFC 9001; ironclad, vector-verified)
   #:run-quic-vector-tests
   #:read-der-or-pem-file #:pem-bytes-to-der
   #:quic-build-initial #:quic-unprotect-initial
   #:tls-error
   #:quic-client-initial-keys #:quic-server-initial-keys
   ;; QUIC session (RFC 9000/9001 over UDP; PTO-only, no Retry/0-RTT)
   #:quic-conn-error
   #:quic-listen #:quic-listener-close #:quic-accept
   #:quic-connect #:quic-close
   #:quic-open-stream #:quic-send-stream
   #:quic-read-stream #:quic-accept-stream
   ;; HTTP/3 over the QUIC session
   #:quic-h3-transport #:serve-h3-quic #:h3-quic-get
   ;; HTTP/3 (RFC 9114; abstract transport + pipe for tests)
   #:pipe-transport
   #:transport-open-stream #:transport-send
   #:transport-accept #:transport-recv
   #:h3-serve-transport #:h3-client-get #:serve-h3
   #:udp-transport #:make-udp-server #:make-udp-client
   #:udp-transport-close
   ;; HTTP/3 over WebSockets (RFC 9114 framing carried by RFC 6455)
   #:ws-transport #:ws-error #:ws-error-message
   #:ws-listen #:ws-listener #:ws-listener-close
   #:ws-listener-port #:ws-listener-host
   #:ws-accept #:ws-connect #:ws-transport-close
   #:serve-h3-ws #:h3-ws-get
   #:ws-acceptor-mixin #:ws-host #:ws-port
   #:http3-acceptor-mixin
   #:http3-unavailable
   #:quic-transport-required))
