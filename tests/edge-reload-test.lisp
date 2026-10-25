;;; edge-reload-test.lisp — the live edge config must behave like `nginx -t`
;;; followed by `nginx -s reload`: a valid file is swapped in without a restart,
;;; an invalid one is refused while the old config keeps serving.
;;;
;;; The suite covers the file format (including that `#.` in a config file is an
;;; error and not code execution), validate-then-swap, the generation counter,
;;; and one end-to-end path through a real SIGHUP delivered to this process.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-edge-reload
    :description "Live edge config: validate, swap, reload on SIGHUP.")

(fiveam:in-suite :hunchen3-edge-reload)

(defvar *edge-test-dir* nil)

(defun edge-test-file (&optional (name "edge.conf"))
  (merge-pathnames name (or *edge-test-dir*
                            (setf *edge-test-dir*
                                  (uiop:ensure-directory-pathname
                                   (string-trim '(#\Space #\Newline)
                                                (uiop:run-program "mktemp -d /tmp/hunchen3-edge-test.XXXXXX"
                                                                  :output '(:string :stripped t))))))))

(defun write-edge-config (text &key (name "edge.conf"))
  (let ((path (edge-test-file name)))
    (with-open-file (out path :direction :output :if-exists :supersede)
      (write-string text out))
    path))

(defun reset-edge-state ()
  "Each test starts from 'nothing configured', with its own generation base."
  (setf *edge-sites* nil
        *edge-config-path* nil
        *edge-last-reload* :never
        *edge-reload-requested* nil))

(defparameter +two-sites+
  "((:hostname \"deepreed.com\" :apex \"deepreed.com\"
     :server-header \"Deepreed v0.0.24\" :max-body-bytes 67108864)
    (:hostname \"ninx.xyz\" :apex \"ninx.xyz\"
     :server-header \"Ninx Server\" :max-body-bytes 1048576))")

;;; ---- the file format --------------------------------------------------

(fiveam:test edge-reload-valid-file-is-served
  "A valid file becomes the served site list, with a generation."
  (reset-edge-state)
  (let ((path (write-edge-config +two-sites+)))
    (multiple-value-bind (ok sites reason) (edge-config-load path :quiet t)
      (fiveam:is (not (null ok)) (format nil "load failed: ~a" reason))
      (fiveam:is (= 2 (length sites)))
      (fiveam:is (= 1 *edge-generation*))
      (fiveam:is (string= "deepreed.com"
                          (edge-site-apex (find-edge-site sites "deepreed.com"))))
      (fiveam:is (string= "Deepreed v0.0.24"
                          (server-header-for-host sites "deepreed.com")))
      (fiveam:is (= 1048576
                    (site-max-body-for-host sites "www.ninx.xyz")))
      (fiveam:is (eq t (getf *edge-last-reload* :ok))))))

(fiveam:test edge-reload-rejects-executable-config
  "`#.` in a config file must be an error, not a way to run code as the server."
  (reset-edge-state)
  (let* ((canary (format nil "~a/canary" (uiop:pathname-directory-pathname (edge-test-file))))
         (path (write-edge-config
                (format nil "((:hostname #.(progn (with-open-file (f \"~a\" :direction :output ~
                                     :if-exists :supersede) (write-line \"ran\" f)) \"x\") ~
                                     :apex \"x\"))" canary))))
    (multiple-value-bind (ok sites reason) (edge-config-load path :quiet t)
      (fiveam:is (not ok) "a config file may not evaluate code")
      (fiveam:is (null sites))
      (fiveam:is (search "read" (string-downcase reason)))
      (fiveam:is (not (probe-file canary)) "the #. form must not have run"))))

(fiveam:test edge-reload-rejects-a-typo-in-a-key
  "An unknown key fails the reload: a typo must not fall back to a default."
  (reset-edge-state)
  (let ((path (write-edge-config
               "((:hostname \"deepreed.com\" :apex \"deepreed.com\" :max-body-byte 10))")))
    (multiple-value-bind (ok sites reason) (edge-config-load path :quiet t)
      (fiveam:is (not ok))
      (fiveam:is (null sites))
      (fiveam:is (search ":MAX-BODY-BYTE" (string-upcase reason))))))

(fiveam:test edge-reload-rejects-duplicate-hosts
  "The `nginx -t` check that matters most: two sites for one apex."
  (reset-edge-state)
  (let ((path (write-edge-config
               "((:hostname \"a.example\" :apex \"a.example\")
                 (:hostname \"a.example\" :apex \"a.example\"))")))
    (multiple-value-bind (ok sites reason) (edge-config-load path :quiet t)
      (fiveam:is (not ok))
      (fiveam:is (null sites))
      (fiveam:is (search "duplicate apex" (string-downcase reason))))))

;;; ---- validate-then-swap ----------------------------------------------

(fiveam:test edge-reload-swaps-and-keeps-generation-honest
  "A good reload replaces the list and bumps the generation; a bad one does
   neither and says why."
  (reset-edge-state)
  (let ((path (write-edge-config +two-sites+)))
    (edge-config-load path :quiet t)
    (let ((gen *edge-generation*)
          (sites *edge-sites*))
      ;; a broken edit must not take the edge down
      (write-edge-config "((:hostname \"only.example\" :apex \"only.example\" :bogus 1))")
      (multiple-value-bind (ok now reason) (edge-config-load path :quiet t)
        (fiveam:is (not ok))
        (fiveam:is (eq sites now) "the serving list is the SAME object")
        (fiveam:is (= gen *edge-generation*) "the generation did not move")
        (fiveam:is (search "bogus" (string-downcase reason)))
        (fiveam:is (string= "deepreed.com"
                            (edge-site-apex (find-edge-site now "deepreed.com")))
                   "the old sites are still served")
        (fiveam:is (eq nil (getf *edge-last-reload* :ok)))
        (fiveam:is (search "EDGE-RELOAD=rejected" (edge-status-line))))
      ;; a good edit is served immediately, no restart
      (write-edge-config "((:hostname \"new.example\" :apex \"new.example\" :server-header \"New\"))")
      (multiple-value-bind (ok now reason) (edge-config-load path :quiet t)
        (fiveam:is (not (null ok)) (format nil "reload failed: ~a" reason))
        (fiveam:is (= (1+ gen) *edge-generation*))
        (fiveam:is (string= "new.example" (edge-site-apex (find-edge-site now "new.example"))))
        (fiveam:is (null (find-edge-site now "deepreed.com")) "the old site is gone")
        (fiveam:is (search "EDGE-RELOAD=ok" (edge-status-line)))))))

(fiveam:test edge-reload-without-a-path-says-so
  "No config path: the reload is refused with a reason, not a crash."
  (reset-edge-state)
  (multiple-value-bind (ok sites reason) (edge-config-reload)
    (fiveam:is (not ok))
    (fiveam:is (null sites))
    (fiveam:is (search "no config path" reason))))

(fiveam:test edge-reload-init-is-fatal-on-a-bad-supplied-file
  "An operator-supplied config that will not load must stop the boot, not be
   silently ignored."
  (reset-edge-state)
  (let ((path (write-edge-config "((:hostname \"x\" :apex \"\"))")))
    ;; HANDLER-CASE, not HANDLER-BIND + IGNORE-ERRORS: the inner handler-case
    ;; unwinds first, so an outer handler-bind never runs.
    (let ((signalled nil))
      (handler-case (edge-config-init (namestring path))
        (error () (setf signalled t)))
      (fiveam:is (eq t signalled) "a supplied config that will not load stops the boot"))))

(fiveam:test edge-reload-init-without-a-file-is-normal
  "No HUNCHEN3_EDGE_CONF is the default deployment: no error, no sites."
  (reset-edge-state)
  (sb-posix:unsetenv "HUNCHEN3_EDGE_CONF")
  (multiple-value-bind (ok sites reason) (edge-config-init)
    (declare (ignore reason))
    (fiveam:is (not (null ok)))
    (fiveam:is (null sites))))

;;; ---- end to end: a real SIGHUP --------------------------------------

(fiveam:test edge-reload-happens-on-a-real-sighup
  "Deliver SIGHUP to this process and watch the served config change, with the
   reload thread — the signal handler itself only raises a flag."
  (reset-edge-state)
  (let ((path (write-edge-config +two-sites+)))
    (edge-config-load path :quiet t)
    (let ((gen *edge-generation*))
      (unwind-protect
           (progn
             (start-reload-thread)
             (write-edge-config
              "((:hostname \"sighup.example\" :apex \"sighup.example\" :server-header \"HUP\"))")
             (enable-reload-signal)
             (sb-posix:kill (sb-posix:getpid) sb-posix:sighup)
             (let ((deadline (+ (get-internal-real-time)
                                (* 5 internal-time-units-per-second))))
               (loop
                 (when (> *edge-generation* gen) (return))
                 (when (> (get-internal-real-time) deadline) (return))
                 (sleep 0.05)))
             (fiveam:is (= (1+ gen) *edge-generation*)
                        "one SIGHUP reloaded the config exactly once")
             (fiveam:is (string= "HUP"
                                 (server-header-for-host *edge-sites* "sighup.example"))))
        (stop-reload-thread)))))      ; its own flag, not the drain's
