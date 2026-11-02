;;; hunchen3-tests.asd — regression tests for hunchen3 (Hunchentoot HTTP/2+3).
(asdf:defsystem #:hunchen3-tests
  :description "Regression tests for hunchen3."
  :author "hunchen3"
  :license "MIT"
  :depends-on (#:hunchen3 #:fiveam #:bordeaux-threads #:chipz)
  :components ((:module "tests"
                :components ((:file "quic-pto-test")
                             (:file "quic-routing-test")
                             (:file "chunked-test")
                             (:file "edge-test")
                             (:file "ws-test")
                             (:file "ws-chat-test")
                             (:file "cert-rotate-test")
                             (:file "cert-stress-test")
                             (:file "limits-test")
                             (:file "body-deadline-test")
                             (:file "h3-listener-test")
                             (:file "sni-test")
                             (:file "tls-wire-test")
                             (:file "tls-chain-test")
                             (:file "tls-close-test")
                             (:file "rate-test")
                             (:file "shutdown-test")
                             (:file "upgrade-test")
                             (:file "edge-reload-test")
                             (:file "edge-apply-test")
                             (:file "static-test")
                             (:file "compress-test")
                             (:file "h2-stream-test")
                             (:file "h3-stream-test")
                             (:file "tls-policy-test")))))
