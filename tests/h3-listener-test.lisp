;;;; h3-listener-test.lisp — opt-in edge HTTP/3 (todo.txt item 5).
;;;;
;;;; The listener itself is older code (http3.lisp, quic-conn.lisp); what is
;;;; new is ENABLEMENT: per-site knobs, Alt-Svc discovery, and a lifecycle
;;;; whose failure mode must never touch the h1/h2 edge. That lifecycle is
;;;; the risk surface, so it is what this suite pins:
;;;;
;;;;   * default OFF means no header, no bind, no thread — byte-for-byte
;;;;     the old behaviour;
;;;;   * a misconfigured H3 site fails LOUDLY at start yet leaves the
;;;;     plain-HTTP edge serving (misconfiguration may not take the box down);
;;;;   * Alt-Svc is never advertised over plaintext.
;;;;
;;;; NOT ACHIEVED here: a full QUIC handshake from the client side. Driving
;;;; one needs the TLS 1.3 client path in tls13.lisp against a live UDP
;;;; listener; that is a client project of its own. The listener being
;;;; bound, its port registered and its thread started is verified; the
;;;; handshake on top of it is not. Wire check for a human with certs:
;;;;
;;;;   curl --http3-only -sv https://host:4433/ 2>&1 | grep -i "alt-svc\|HTTP/3"

(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-h3-listener
    :description "Opt-in HTTP/3: knobs, Alt-Svc gating, loud-but-safe start.")

(fiveam:in-suite :hunchen3-h3-listener)

;;; ---- fixtures ---------------------------------------------------------

(defparameter *h3-fixtures*
  (merge-pathnames "tests/fixtures/"
                   (asdf:system-source-directory :hunchen3)))

(defun %h3-fixture (name)
  (namestring (merge-pathnames name *h3-fixtures*)))

(defun %h3-free-udp-port ()
  ;; usocket has no socket-bind here; the repo idiom (udp-transport.lisp)
  ;; binds a datagram socket with LOCAL-HOST/LOCAL-PORT on socket-connect.
  (let ((s (usocket:socket-connect nil nil :protocol :datagram
                                   :element-type '(unsigned-byte 8)
                                   :local-host "127.0.0.1" :local-port 0)))
    (unwind-protect (usocket:get-local-port s)
      (usocket:socket-close s))))

(defun %h3-site (&key (hostname "h3.test") (enabled t) (port 4433)
                      (cert (%h3-fixture "rot-a-cert.pem"))
                      (key (%h3-fixture "rot-a-key.pem")))
  "An edge site with the H3 knobs set. Defaults to a fully valid config."
  (make-edge-site :hostname hostname
                  :h3-enabled enabled
                  :h3-port port
                  :h3-cert-file cert
                  :h3-key-file key))

(defmacro %h3-reset (&body body)
  "Run BODY with no live H3 listener and no edge config, restoring both."
  `(let ((*edge-sites* nil)
         (*edge-h3-listeners* nil))
     (unwind-protect (progn ,@body)
       (ignore-errors (edge-h3-stop))
       (setf *edge-h3-listeners* nil))))

;;; ---- unit: Alt-Svc value ----------------------------------------------

(fiveam:test h3-alt-svc-disabled-is-nil
  "H3 off (the default): no Alt-Svc value at all."
  (%h3-reset
    (let ((sites (list (%h3-site :enabled nil))))
      (fiveam:is (null (alt-svc-for-host sites "h3.test"))))))

(fiveam:test h3-alt-svc-enabled-names-the-udp-port
  "H3 on: the value carries the port and a max-age."
  (%h3-reset
    (let* ((site (%h3-site :enabled t :port 4433))
           (val (alt-svc-for-host (list site) "h3.test")))
      (fiveam:is (stringp val))
      (fiveam:is (search "h3=\":4433\"" val))
      (fiveam:is (search "ma=" val)))))

(fiveam:test h3-alt-svc-needs-a-port
  "ENABLED without a PORT advertises nothing: there is nowhere to send them."
  (%h3-reset
    (let ((site (%h3-site :enabled t :port nil)))
      (fiveam:is (null (alt-svc-for-host (list site) "h3.test"))))))

(fiveam:test h3-alt-svc-is-per-host
  "Only the host that enabled H3 is advertised; others resolve to the
   default site and must not inherit the header."
  (%h3-reset
    (let ((sites (list (%h3-site :hostname "h3.test" :enabled t)
                       (%h3-site :hostname "plain.test" :enabled nil))))
      (fiveam:is (stringp (alt-svc-for-host sites "h3.test")))
      (fiveam:is (null (alt-svc-for-host sites "plain.test"))))))

;;; ---- unit: config validation ------------------------------------------

(fiveam:test h3-validator-demands-port-cert-and-key
  "An enabled site with none of the three names all three problems: a
   half-configured listener is a config error, not a silent no-op."
  (%h3-reset
    (let ((problems (h3-site-problems (%h3-site :port nil :cert "" :key "")
                                      "h3.test")))
      (fiveam:is (= 3 (length problems)))
      (fiveam:is (some (lambda (m) (search "h3-port" m)) problems))
      (fiveam:is (some (lambda (m) (search "h3-cert-file" m)) problems))
      (fiveam:is (some (lambda (m) (search "h3-key-file" m)) problems)))))

(fiveam:test h3-validator-accepts-a-complete-site
  "A complete config yields no problems."
  (%h3-reset
    (fiveam:is (null (h3-site-problems (%h3-site) "h3.test")))))

(fiveam:test h3-validator-ignores-knobs-without-enabled
  "Cert and port without ENABLED are inert: no problem, no advertisement."
  (%h3-reset
    (let ((site (%h3-site :enabled nil)))
      (fiveam:is (null (h3-site-problems site "h3.test")))
      (fiveam:is (null (alt-svc-for-host (list site) "h3.test"))))))

;;; ---- lifecycle: default off, loud failure, clean stop ------------------

(fiveam:test h3-start-with-no-enabled-site-does-nothing
  "No enabled site: no listener, no port, no thread."
  (%h3-reset
    (let ((threads (length (sb-thread:list-all-threads))))
      (fiveam:is (null (edge-h3-start :sites (list (%h3-site :enabled nil))
                                      :acceptor nil
                                      :host "127.0.0.1")))
      (fiveam:is (null (edge-h3-active-ports)))
      (fiveam:is (= threads (length (sb-thread:list-all-threads)))))))

(fiveam:test h3-start-binds-and-stops
  "A valid site binds its UDP port, registers it, and stop releases it."
  (%h3-reset
    (let* ((port (%h3-free-udp-port))
           (site (%h3-site :enabled t :port port)))
      (unwind-protect
           (progn
             (edge-h3-start :sites (list site) :acceptor nil :host "127.0.0.1")
             (fiveam:is (member port (edge-h3-active-ports))
                        "the listener's UDP port is registered")
             (fiveam:is (= 1 (length *edge-h3-listeners*))))
        (fiveam:is (= 1 (edge-h3-stop)) "stop closes the one listener"))
      (fiveam:is (null (edge-h3-active-ports)) "and forgets it")
      ;; The port is free again, so a second start on the same number works.
      (unwind-protect
           (progn
             (edge-h3-start :sites (list site) :acceptor nil :host "127.0.0.1")
             (fiveam:is (member port (edge-h3-active-ports))))
        (edge-h3-stop)))))

(fiveam:test h3-start-fails-loud-on-a-bad-cert
  "A missing cert signals out of EDGE-H3-START and leaves no half-started
   listener behind."
  (%h3-reset
    (let ((site (%h3-site :port (%h3-free-udp-port)
                          :cert "/nonexistent/cert.pem")))
      (fiveam:signals error
        (edge-h3-start :sites (list site) :acceptor nil :host "127.0.0.1")
        "start signals")
      (fiveam:is (null (edge-h3-active-ports))
                 "and cleaned up: no half-started set"))))

(fiveam:test h3-start-fails-loud-on-garbage-cert
  "An unparseable cert fails at START, not on the first client handshake."
  (%h3-reset
    (let ((site (%h3-site :port (%h3-free-udp-port)
                          :cert (%h3-fixture "garbage.pem"))))
      (fiveam:signals error
        (edge-h3-start :sites (list site) :acceptor nil :host "127.0.0.1"))
      (fiveam:is (null (edge-h3-active-ports))))))

;;; ---- live: Alt-Svc is never advertised over plaintext ------------------

(defclass h3-test-acceptor (hunchentoot:easy-acceptor) ())

(defmethod hunchentoot:acceptor-dispatch-request
    ((acceptor h3-test-acceptor) request)
  "Run the real edge seam, then fall through to a handler."
  (multiple-value-bind (verdict body) (edge-apply-request request)
    (if (eq verdict :served)
        body
        "hello")))

(fiveam:test h3-no-alt-svc-over-plaintext
  "A plain-HTTP request must not be told to upgrade to h3 on the TLS port.
   The Server header proves the edge seam actually ran, so the missing
   Alt-Svc is the gate working rather than the seam never being reached."
  (%h3-reset
    (let* ((site (%h3-site :enabled t :port 4433))
           (*edge-sites* (list site))
           (port (let ((s (usocket:socket-listen "127.0.0.1" 0
                                                 :reuse-address t)))
                   (unwind-protect (usocket:get-local-port s)
                     (usocket:socket-close s))))
           (acc (make-instance 'h3-test-acceptor :port port
                                                :address "127.0.0.1")))
      ;; The config WOULD advertise h3: only the plaintext gate suppresses it.
      (fiveam:is (stringp (alt-svc-for-host (list site) "h3.test")))
      (hunchentoot:start acc)
      (unwind-protect
           (let* ((sock (usocket:socket-connect "127.0.0.1" port
                                                :element-type '(unsigned-byte 8)
                                                :timeout 10))
                  (raw (format nil "GET / HTTP/1.1~C~CHost: h3.test~C~CConnection: close~C~C~C~C"
                               #\Return #\Newline #\Return #\Newline
                               #\Return #\Newline #\Return #\Newline)))
             (unwind-protect
                  (progn
                    (write-sequence (flexi-streams:string-to-octets raw)
                                    (usocket:socket-stream sock))
                    (finish-output (usocket:socket-stream sock))
                    (let* ((all (make-array 0 :element-type '(unsigned-byte 8)
                                              :adjustable t :fill-pointer 0)))
                      (handler-case
                          (loop for b = (read-byte (usocket:socket-stream sock)
                                                   nil :eof)
                                until (eq b :eof)
                                do (vector-push-extend b all))
                        (error () nil))
                      (let* ((sep (search #(13 10 13 10) all))
                             (head (map 'string #'code-char
                                        (if sep (subseq all 0 sep) all)))
                             (lower (string-downcase head)))
                        (fiveam:is (search "200" head) "the request succeeded")
                        (fiveam:is (search "server:" lower)
                                   "the edge seam ran (branding header)")
                        (fiveam:is (not (search "alt-svc" lower))
                                   "and still no Alt-Svc over plaintext: ~a"
                                   head))))
               (ignore-errors (usocket:socket-close sock))))
        (hunchentoot:stop acc)))))

;;; ---- live: the serve loop outlives an idle accept timeout --------------

(defun %h3-free-tcp-port ()
  "A currently-free TCP port on loopback, for acceptor instances that
   are never started (no bind happens until HUNCHENTOOT:START)."
  (let ((s (usocket:socket-listen "127.0.0.1" 0 :reuse-address t)))
    (unwind-protect (usocket:get-local-port s)
      (usocket:socket-close s))))

(fiveam:test h3-serve-loop-survives-idle-accept-timeout
  "QUIC-ACCEPT gives up after 5 s with no completed handshake; the serve
   loop must treat that as 'keep waiting', not as death. After sleeping
   past the deadline the serve thread is still alive, and a real client
   handshake + H3 GET still succeeds. On the unfixed code the thread is
   gone by second 6 and the GET has nobody to answer."
  (%h3-reset
    (let* ((port (%h3-free-udp-port))
           (cert (%h3-fixture "rot-a-cert.pem"))
           (site (%h3-site :enabled t :port port))
           (acc (make-instance 'h3-test-acceptor
                                :port (%h3-free-tcp-port)
                                :address "127.0.0.1")))
      (edge-h3-start :sites (list site) :acceptor acc :host "127.0.0.1")
      (unwind-protect
           (let ((thread (third (first *edge-h3-listeners*))))
             (fiveam:is (bt:thread-alive-p thread) "serve thread starts")
             ;; Longer than QUIC-ACCEPT's 5 s timeout, with zero clients.
             (sleep 7)
             (fiveam:is (bt:thread-alive-p thread)
                        "serve thread still alive after the accept timeout")
             (let ((conn (quic-connect "127.0.0.1" port
                                       :server-cert-der (read-der-or-pem-file
                                                         cert))))
               (unwind-protect
                    (multiple-value-bind (status headers body)
                        (h3-quic-get conn "h3.test" "/")
                      (declare (ignore headers))
                      (fiveam:is (equal status "200")
                                 "handshake + GET after the idle wait succeeds")
                      (fiveam:is (plusp (length body))
                                 "the handler's body arrives"))
                 (ignore-errors (quic-close conn)))))
        (edge-h3-stop)))))

(fiveam:test h3-stop-ends-idle-serve-thread-promptly
  "EDGE-H3-STOP still ends the serve thread promptly: close notifies the
   condition variable, so the blocked accept wakes and sees the closed
   flag instead of sleeping out its timeout."
  (%h3-reset
    (let* ((port (%h3-free-udp-port))
           (site (%h3-site :enabled t :port port)))
      (edge-h3-start :sites (list site) :acceptor nil :host "127.0.0.1")
      (let ((thread (third (first *edge-h3-listeners*))))
        (fiveam:is (= 1 (edge-h3-stop)) "stop closes the one listener")
        (loop repeat 100
              until (not (bt:thread-alive-p thread))
              do (sleep 0.05))
        (fiveam:is (not (bt:thread-alive-p thread))
                   "serve thread exits promptly after stop")))))
