;;; edge-test.lisp — tests for the in-process nginx edge behaviour.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-edge
    :description "Per-site edge config: vhosts, redirects, ACME, headers.")

(fiveam:in-suite :hunchen3-edge)

(defun %sites ()
  (list (make-edge-site :hostname "deepreed.com"
                        :apex "deepreed.com"
                        :server-header "Deepreed v0.0.24"
                        :max-body-bytes (* 64 1024 1024)
                        :backend-port 4242)
        (make-edge-site :hostname "ninx.xyz"
                        :apex "ninx.xyz"
                        :server-header "Ninx Server"
                        :max-body-bytes (* 1 1024 1024)
                        :security-headers '(("X-Frame-Options" . "DENY")
                                            ("X-Content-Type-Options" . "nosniff")
                                            ("Referrer-Policy" . "no-referrer"))
                        :backend-port 4243)))

(fiveam:test lookup-is-case-and-port-insensitive
  (let ((sites (%sites)))
    (fiveam:is (eq (find-edge-site sites "deepreed.com") (first sites)))
    (fiveam:is (eq (find-edge-site sites "Deepreed.COM:443") (first sites)))
    (fiveam:is (eq (find-edge-site sites "ninx.xyz") (second sites)))
    (fiveam:is-false (find-edge-site sites "unknown.example"))))

(fiveam:test www-resolves-to-apex-site
  (let ((sites (%sites)))
    (fiveam:is (eq (find-edge-site sites "www.deepreed.com") (first sites)))
    (fiveam:is-false (canonical-host-p sites "www.deepreed.com"))
    (fiveam:is-true (canonical-host-p sites "deepreed.com"))
    (fiveam:is-false (canonical-host-p sites "unknown.example"))))

(fiveam:test apex-redirect-is-one-hop
  (let ((sites (%sites)))
    (fiveam:is (equal (apex-redirect-target sites "www.deepreed.com" "/a/b?q=1")
                      "https://deepreed.com/a/b?q=1"))
    (fiveam:is (equal (apex-redirect-target sites "www.ninx.xyz" "/")
                      "https://ninx.xyz/"))
    ;; Already canonical: serve it, no redirect.
    (fiveam:is-false (apex-redirect-target sites "deepreed.com" "/"))
    ;; Unknown host: no site claims it.
    (fiveam:is-false (apex-redirect-target sites "evil.example" "/"))))

(fiveam:test per-site-body-ceilings
  (let ((sites (%sites)))
    (fiveam:is (= (site-max-body-for-host sites "deepreed.com")
                  (* 64 1024 1024)))
    (fiveam:is (= (site-max-body-for-host sites "www.ninx.xyz")
                  (* 1 1024 1024)))
    (fiveam:is (= (site-max-body-for-host sites "unknown.example" 7) 7))))

(fiveam:test per-host-server-branding
  (let ((sites (%sites)))
    (fiveam:is (equal (server-header-for-host sites "deepreed.com")
                      "Deepreed v0.0.24"))
    (fiveam:is (equal (server-header-for-host sites "www.ninx.xyz")
                      "Ninx Server"))
    (fiveam:is (equal (server-header-for-host sites "unknown.example")
                      "Hunchentoot"))))

(fiveam:test body-length-precheck
  (fiveam:is-true (body-length-allowed-p "100" 100))
  (fiveam:is-false (body-length-allowed-p "101" 100))
  ;; Unknown length cannot be pre-checked; the chunked path caps it.
  (fiveam:is-true (body-length-allowed-p nil 100))
  (fiveam:is-true (body-length-allowed-p "garbage" 100)))

(fiveam:test security-headers-only-on-company-site
  (let ((sites (%sites)))
    (fiveam:is-false (security-headers-for-host sites "deepreed.com"))
    (fiveam:is (equal (assoc "X-Frame-Options"
                             (security-headers-for-host sites "ninx.xyz")
                             :test #'string=)
                      '("X-Frame-Options" . "DENY")))))

(fiveam:test validate-accepts-good-config
  (fiveam:is-false (validate-edge-config (%sites))))

(fiveam:test validate-rejects-broken-config
  (fiveam:is-true (validate-edge-config "not-a-list"))
  (fiveam:is-true (validate-edge-config (list 42)))
  (fiveam:is-true (validate-edge-config
                   (list (make-edge-site :apex ""))))
  (fiveam:is-true (validate-edge-config
                   (list (make-edge-site :hostname "a.com" :apex "a.com")
                         (make-edge-site :hostname "a.com" :apex "a.com"))))
  (fiveam:is-true (validate-edge-config
                   (list (make-edge-site :hostname "a.com" :apex "a.com"
                                                   :max-body-bytes -1)))))

(fiveam:test acme-token-validation
  (fiveam:is-true (acme-token-valid-p "rSoT7n4QJ8pXzABC_12-34"))
  (fiveam:is-false (acme-token-valid-p ""))
  (fiveam:is-false (acme-token-valid-p "../etc/passwd"))
  (fiveam:is-false (acme-token-valid-p "tok/en"))
  (fiveam:is-false (acme-token-valid-p "tok.en"))
  (fiveam:is-false (acme-token-valid-p "white space")))

(fiveam:test acme-challenge-roundtrip
  (let ((dir (merge-pathnames (format nil "hunchen3-acme-~a/" (random 100000000))
                              (uiop:temporary-directory))))
    (ensure-directories-exist
     (merge-pathnames ".well-known/acme-challenge/" dir))
    (unwind-protect
         (progn
           (let ((path (merge-pathnames ".well-known/acme-challenge/tok_1-2" dir)))
             (with-open-file (out path :direction :output
                                       :element-type '(unsigned-byte 8)
                                       :if-exists :supersede)
               (write-sequence #(1 2 3 9) out)))
           (fiveam:is (equalp (read-acme-challenge dir "tok_1-2")
                              #(1 2 3 9)))
           ;; Missing file -> nil (serve 404).
           (fiveam:is-false (read-acme-challenge dir "absent-token"))
           ;; Unsafe token -> nil, never touches the filesystem.
           (fiveam:is-false (read-acme-challenge dir "../etc/passwd")))
      (ignore-errors (uiop:delete-directory-tree dir :validate t)))))

(defun run-edge-tests ()
  "Run the edge suite. Returns T when all tests pass."
  (fiveam:run! :hunchen3-edge))
