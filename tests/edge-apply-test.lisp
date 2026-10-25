;;; edge-apply-test.lisp — the live edge config actually reaching requests.
;;;
;;; A config that nothing consults is worse than no config: it looks like
;;; virtual hosting while every request gets the same branding and ceiling.
;;; This suite drives a real hunchen3 acceptor through that path:
;;;
;;;   * per-host Server + security headers (1.7, 2.6);
;;;   * www -> apex as ONE 301 (1.10);
;;;   * the per-site body ceiling as a 413 decided from Content-Length, before
;;;     the handler (2.3) — and the handler must NOT run;
;;;   * an unclaimed Host falling back to the first site (nginx default_server);
;;;   * no config at all: byte-for-byte the old behaviour (no header replaced,
;;;     no redirect, no 413);
;;;   * after a reload on SIGHUP the SAME running acceptor serves the new
;;;     branding — that is what "no restart" has to mean.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-edge-apply
    :description "Live edge config applied to real requests.")

(fiveam:in-suite :hunchen3-edge-apply)

(defparameter *edge-apply-port* nil
  "This test's port, assigned by the OS. A fixed port is a trap: two acceptors
   in one image cannot both bind it, and a soft stop does not always release
   it fast enough for the next test — measured as ADDRESS-IN-USE on every test
   after the first in a single-process run.")
(defvar *edge-apply-handler-ran* nil)

(hunchentoot:define-easy-handler (edge-apply-root :uri "/") ()
  (setf (hunchentoot:content-type*) "text/plain")
  (setf *edge-apply-handler-ran* t)
  "fine")

(hunchentoot:define-easy-handler (edge-apply-echo :uri "/echo") ()
  (setf (hunchentoot:content-type*) "text/plain")
  (setf *edge-apply-handler-ran* t)
  "echo")

(defun %edge-apply-request (raw &key (timeout 5))
  "Send RAW (a whole request) and return the raw response text."
  (let* ((sock (usocket:socket-connect "127.0.0.1" *edge-apply-port*
                                       :element-type '(unsigned-byte 8)))
         (out (make-string-output-stream)))
    (unwind-protect
         (handler-case
             (progn
               (write-sequence (flexi-streams:string-to-octets raw :external-format :ascii)
                               (usocket:socket-stream sock))
               (finish-output (usocket:socket-stream sock))
               (let ((deadline (+ (get-internal-real-time)
                                  (* timeout internal-time-units-per-second))))
                 (loop
                   (when (>= (get-internal-real-time) deadline) (return))
                   (when (usocket:wait-for-input sock :ready-only t :timeout 0.1)
                     (let ((b (read-byte (usocket:socket-stream sock) nil :eof)))
                       (when (eq b :eof) (return))
                       (write-char (code-char b) out)))))
               (get-output-stream-string out))
           (error (e) (format nil "ERROR ~a" e)))
      (ignore-errors (usocket:socket-close sock)))))

(defun %req (method path &key host content-length (body "") (connection "close"))
  "Build a request with real CRLFs. A Lisp string literal cannot carry them:
   \"\\r\\n\" is the two characters r and n, which is a malformed request."
  (with-output-to-string (s)
    (dolist (line (append (list (format nil "~a ~a HTTP/1.1" method path)
                                (format nil "Host: ~a" host))
                          (when content-length
                            (list (format nil "Content-Length: ~a" content-length)))
                          (when connection
                            (list (format nil "Connection: ~a" connection)))))
      (write-string line s)
      (write-char #\Return s)
      (write-char #\Newline s))
    (write-char #\Return s)
    (write-char #\Newline s)
    (write-string body s)))

(defun %status-line (raw)
  (subseq raw 0 (min (length raw) (or (position #\Return raw) (length raw)))))

(defun %header-value (raw name)
  "Value of header NAME in the raw response, trimmed; NIL when absent.
   Scans the whole header block (up to the first blank line), not just the
   status line."
  (let ((needle (concatenate 'string name ":")))
    (loop with head-end = (or (search (format nil "~C~C~C~C" #\Return #\Newline
                                             #\Return #\Newline)
                                      raw)
                              (length raw))
          for start = 0 then (1+ nl)
          for nl = (position #\Newline raw :start start)
          while (and nl (< start head-end))
          for line = (string-trim '(#\Return #\Space)
                                  (subseq raw start (min nl head-end)))
          when (and (>= (length line) (length needle))
                    (string-equal needle (subseq line 0 (length needle))))
            return (string-trim '(#\Space) (subseq line (1+ (length needle)))))))

(defmacro %with-edge-acceptor ((acc) &body body)
  `(let ((,acc (make-instance 'hunchen3-server-acceptor :port 0)))
     (limits-configure :enabled t :max-connections 100 :max-per-ip 0
                       :loopback-exempt t :first-byte-timeout 5 :head-timeout 10)
     (limits-reset)
     (hunchentoot:start ,acc)
     (setf *edge-apply-port* (hunchentoot:acceptor-port ,acc))
     (unwind-protect (progn ,@body)
       ;; hard stop: a soft one leaves the listen socket for the next test
       (ignore-errors (hunchentoot:stop ,acc)))))

(defun %edge-sites (&rest plists)
  (mapcar #'edge-plist->site plists))

(defmacro %with-config ((sites) &body body)
  "Run BODY with SITES as the SERVED config.

   SETF, not LET: the request is served by a worker thread, which has its own
   dynamic environment. A LET here would leave the server looking at the global
   default (NIL) and every assertion below would test nothing."
  `(let ((old-sites *edge-sites*)
         (old-generation *edge-generation*)
         (old-last *edge-last-reload*)
         (old-path *edge-config-path*))
     (unwind-protect
          (progn
            (setf *edge-sites* ,sites
                  *edge-generation* 0
                  *edge-last-reload* :never
                  *edge-config-path* nil)
            ,@body)
       (setf *edge-sites* old-sites
             *edge-generation* old-generation
             *edge-last-reload* old-last
             *edge-config-path* old-path))))

;;; ---- the request path ------------------------------------------------

(fiveam:test edge-apply-no-config-changes-nothing
  "Without a config the server must behave exactly as before this feature."
  (%with-config (nil)
    (%with-edge-acceptor (acc)
      (let ((raw (%edge-apply-request (%req "GET" "/" :host "whatever.example"))))
        (fiveam:is (search "200" (%status-line raw)))
        (fiveam:is (search "fine" raw))
        (fiveam:is (null (%header-value raw "Location")) "no redirect")))))

(fiveam:test edge-apply-per-host-branding
  "Two hosts, two Server headers, two security-header sets."
  (%with-config ((%edge-sites
                  (list :hostname "deepreed.com" :apex "deepreed.com"
                        :server-header "Deepreed v0.0.24")
                  (list :hostname "ninx.xyz" :apex "ninx.xyz"
                        :server-header "Ninx Server"
                        :security-headers '(("X-Content-Type-Options" . "nosniff")))))
    (%with-edge-acceptor (acc)
      (let ((one (%edge-apply-request (%req "GET" "/" :host "deepreed.com")))
            (two (%edge-apply-request (%req "GET" "/echo" :host "ninx.xyz"))))
        (fiveam:is (string= "Deepreed v0.0.24" (%header-value one "Server")))
        (fiveam:is (string= "Ninx Server" (%header-value two "Server")))
        (fiveam:is (null (%header-value one "X-Content-Type-Options"))
                   "the editor site carries no company-site header")
        (fiveam:is (string= "nosniff" (%header-value two "X-Content-Type-Options")))))))

(fiveam:test edge-apply-www-redirects-to-apex-in-one-hop
  "www -> apex is a single 301 with the path preserved, on the scheme the
   client actually used. This acceptor is plain HTTP, so the target is http://:
   answering https:// would send the client to a port nobody opened."
  (%with-config ((%edge-sites
                  (list :hostname "deepreed.com" :apex "deepreed.com"
                        :server-header "Deepreed v0.0.24")))
    (%with-edge-acceptor (acc)
      (setf *edge-apply-handler-ran* nil)
      (let ((raw (%edge-apply-request
                  (%req "GET" "/echo?x=1" :host "www.deepreed.com"))))
        (fiveam:is (search "301" (%status-line raw)))
        (fiveam:is (string= "http://deepreed.com/echo?x=1"
                            (%header-value raw "Location")))
        (fiveam:is (null *edge-apply-handler-ran*)
                   "a redirect must not run the handler")
        ;; the same function, asked for the TLS scheme, still promotes
        (fiveam:is (string= "https://deepreed.com/echo?x=1"
                            (apex-redirect-target *edge-sites* "www.deepreed.com"
                                                  "/echo?x=1" :https t))
                   "behind a TLS acceptor the same redirect is https")))))

(fiveam:test edge-apply-body-ceiling-rejects-before-the-handler
  "An announced Content-Length over the site's ceiling is a 413, not a read."
  (%with-config ((%edge-sites
                  (list :hostname "ninx.xyz" :apex "ninx.xyz"
                        :server-header "Ninx Server"
                        :max-body-bytes 1024)))
    (%with-edge-acceptor (acc)
      ;; The flag is global because a WORKER thread sets it; reset it here or a
      ;; previous test's handler run would look like this one's.
      (setf *edge-apply-handler-ran* nil)
      (let ((raw (%edge-apply-request
                  (%req "POST" "/echo" :host "ninx.xyz" :content-length 2048))))
        (fiveam:is (search "413" (%status-line raw)))
        (fiveam:is (null *edge-apply-handler-ran*)
                   "the handler must not see a body the site forbids")
        (fiveam:is (search "Request entity too large" raw))
        (fiveam:is (search "413" (%status-line raw))
                   "the refusal is answered, not waited out")
        (fiveam:is (string= "close" (%header-value raw "Connection")))))))

(fiveam:test edge-apply-body-within-the-ceiling-is-served
  "The ceiling is a ceiling, not a block."
  (%with-config ((%edge-sites
                  (list :hostname "ninx.xyz" :apex "ninx.xyz"
                        :server-header "Ninx Server" :max-body-bytes 4096)))
    (%with-edge-acceptor (acc)
      (let ((raw (%edge-apply-request
                  (%req "POST" "/echo" :host "ninx.xyz" :content-length 4 :body "body"))))
        (fiveam:is (search "200" (%status-line raw)))
        (fiveam:is (search "echo" raw)
                   "the handler ran and the body was read")))))

(fiveam:test edge-apply-unclaimed-host-gets-the-default-site
  "nginx's default_server: a Host no site claims is served by the first site."
  (%with-config ((%edge-sites
                  (list :hostname "deepreed.com" :apex "deepreed.com"
                        :server-header "Default Branding")))
    (%with-edge-acceptor (acc)
      (let ((raw (%edge-apply-request (%req "GET" "/" :host "stranger.example"))))
        (fiveam:is (search "200" (%status-line raw)))
        (fiveam:is (string= "Default Branding" (%header-value raw "Server")))))))

(fiveam:test edge-apply-a-reload-changes-what-is-served
  "The running acceptor serves the new branding after a SIGHUP reload: no
   restart, no reconnect."
  (%with-config (nil)
    (%with-edge-acceptor (acc)
      (let* ((dir (uiop:ensure-directory-pathname
                   (string-trim '(#\Space #\Newline)
                                (uiop:run-program "mktemp -d /tmp/hunchen3-edge-apply.XXXXXX"
                                                  :output '(:string :stripped t)))))
             (path (merge-pathnames "edge.conf" dir)))
        (unwind-protect
             (progn
               (with-open-file (out path :direction :output :if-exists :supersede)
                 (write-string "((:hostname \"deepreed.com\" :apex \"deepreed.com\"
                                 :server-header \"Before Reload\"))" out))
               (fiveam:is (not (null (edge-config-load path :quiet t))))
               (let ((before (%edge-apply-request
                              (%req "GET" "/" :host "deepreed.com"))))
                 (fiveam:is (string= "Before Reload" (%header-value before "Server"))))
               (with-open-file (out path :direction :output :if-exists :supersede)
                 (write-string "((:hostname \"deepreed.com\" :apex \"deepreed.com\"
                                 :server-header \"After Reload\"))" out))
               (start-reload-thread)
               (enable-reload-signal)
               (let ((gen *edge-generation*))
                 (sb-posix:kill (sb-posix:getpid) sb-posix:sighup)
                 (let ((deadline (+ (get-internal-real-time)
                                    (* 5 internal-time-units-per-second))))
                   (loop
                     (when (> *edge-generation* gen) (return))
                     (when (> (get-internal-real-time) deadline) (return))
                     (sleep 0.05))))
               (let ((after (%edge-apply-request
                             (%req "GET" "/" :host "deepreed.com"))))
                 (fiveam:is (string= "After Reload" (%header-value after "Server"))
                            "the same listener serves the reloaded branding")))
          (stop-reload-thread)
          (ignore-errors (hunchentoot:stop acc :soft t))
          (ignore-errors
           (uiop:run-program (list "rm" "-rf" (namestring dir)))))))))

;;; ---- 1.8 ACME http-01 (nginx's `location ^~ /.well-known/acme-challenge/`) --

(defparameter *acme-test-root*
  (merge-pathnames "acme-test/"
                   (uiop:temporary-directory)))

(fiveam:test edge-apply-acme-token-served-from-webroot
  "A challenge token is answered from the site's webroot, before any redirect,
   so a renewal works over plain :80 while the certificate is the expired one."
  (let ((path (merge-pathnames ".well-known/acme-challenge/tok-abc_123"
                               *acme-test-root*)))
    (ensure-directories-exist path)
    (with-open-file (out path :direction :output
                              :if-exists :supersede
                              :element-type '(unsigned-byte 8))
      (write-sequence (map 'vector #'char-code "tok-abc_123.sig") out))
    (unwind-protect
         (%with-config ((%edge-sites (list :hostname "a.test" :apex "a.test"
                                           :server-header "A"
                                           :acme-root (namestring *acme-test-root*))))
           (%with-edge-acceptor (acc)
             (let ((raw (%edge-apply-request (%req "GET" "/.well-known/acme-challenge/tok-abc_123"
                                                   :host "a.test"))))
               (fiveam:is (search " 200 " (%status-line raw)))
               (fiveam:is (search "tok-abc_123.sig" raw)
                          "the challenge body is the file's contents"))))
      (ignore-errors (delete-file path)))))

(fiveam:test edge-apply-acme-missing-token-is-404-not-redirect
  (%with-config ((%edge-sites (list :hostname "a.test" :apex "a.test"
                                    :acme-root (namestring *acme-test-root*))))
    (%with-edge-acceptor (acc)
      (let ((raw (%edge-apply-request (%req "GET" "/.well-known/acme-challenge/nope"
                                            :host "a.test"))))
        (fiveam:is (search " 404 " (%status-line raw)))
        (fiveam:is (not (search "301" (%status-line raw))))))))

(fiveam:test edge-apply-acme-before-www-redirect
  "www must still answer the challenge: a redirect to https is fine for
   visitors and fatal for renewal on a box whose certificate is the one being
   replaced."
  (%with-config ((%edge-sites (list :hostname "a.test" :apex "a.test"
                                    :acme-root (namestring *acme-test-root*))
                              (list :hostname "www.a.test" :apex "a.test"
                                    :acme-root (namestring *acme-test-root*))))
    (%with-edge-acceptor (acc)
      (let ((raw (%edge-apply-request (%req "GET" "/.well-known/acme-challenge/nope"
                                            :host "www.a.test"))))
        (fiveam:is (search " 404 " (%status-line raw))
                   "the challenge path wins over the www -> apex redirect"))))
)
