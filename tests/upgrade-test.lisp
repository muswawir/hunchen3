;;; upgrade-test.lisp — bin/hunchen3-upgrade must never hand a bad image to the
;;; live service, and must put the old one back if it does.
;;;
;;; The script is bash, so this suite drives the real script with two stubs:
;;; a `systemctl` on PATH that records what it was asked to do, and images that
;;; are small scripts standing in for hunchen3-server (one that serves, one that
;;; dies, one that hangs). The "live service" whose health is gated is a real
;;; Hunchentoot acceptor on loopback whose answer this suite switches.
;;;
;;; What is pinned:
;;;   * a good image: pre-flight passes, checksum verified, symlink moved,
;;;     restart issued, health gate passed, exit 0;
;;;   * an image that dies: refused at pre-flight, symlink untouched, the live
;;;     service never restarted, exit 1;
;;;   * an image that never answers: refused at pre-flight after the timeout,
;;;     symlink untouched;
;;;   * a live health gate that fails after the swap: the symlink is restored to
;;;     the previous release and the script exits 1 (it must not leave `current`
;;;     pointing at an image that does not serve);
;;;   * the pre-flight runs on its own port, not the live one;
;;;   * exactly two images are kept — the live one and the one it replaced — and
;;;     the predecessor survives pruning even though it is the older file;
;;;   * --previous redeploys that predecessor (the downgrade path).
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-upgrade
    :description "Deployment script: pre-flight, health gate, rollback.")

(fiveam:in-suite :hunchen3-upgrade)

(defparameter *live-health-port* nil
  "The stub live service's port, chosen by the OS for each fixture.

   It used to be the fixed 4390, and the SECOND fixture in a run died with
   ADDRESS-IN-USE: closing a usocket server socket while another thread is
   blocked in SOCKET-ACCEPT on it does not release the port in time. A fresh
   ephemeral port per fixture is also honest — the number is not part of what
   the script has to get right.")
(defvar *live-health-state* "ok"
  "What the stub live service answers: ok -> 200, down -> 500.")

(defvar *live-health-listener* nil)
(defvar *live-health-thread* nil)

(defun %start-live-health-stub (port)
  "The stub live service the script health-gates: 200 while *LIVE-HEALTH-STATE*
   is ok, 500 when the suite wants a failing gate.

   A raw socket responder, deliberately NOT an easy handler. DEFINE-EASY-HANDLER
   registers its URI in Hunchentoot's process-wide *DISPATCH-TABLE*, so a stub
   for /hunchen3/status shadows the REAL status handler of every other acceptor
   in this image — which showed up as the limits suite reading a fake body
   (PID=1, no GATE-TIMEOUTS) the moment the two suites shared a process."
  (let* ((listener (usocket:socket-listen "127.0.0.1" port :reuse-address t))
         (port (usocket:get-local-port listener))
         (worker
           (sb-thread:make-thread
            (lambda ()
              (loop while *live-health-listener*
                    do (let ((client (handler-case
                                         (usocket:socket-accept
                                          listener :element-type '(unsigned-byte 8))
                                       (error () nil))))
                         (when client
                           (unwind-protect
                                (progn
                                  ;; read the request head, then answer
                                  (ignore-errors
                                   (loop repeat 20
                                         for line = (read-line (usocket:socket-stream client)
                                                               nil nil)
                                         while (and line (plusp (length line)))))
                                  (let* ((ok (string= *live-health-state* "ok"))
                                         (body (if ok "PID=1 WORKERS=0 LIVE=0 SHED=0"
                                                   "down"))
                                         (stream (usocket:socket-stream client)))
                                    (write-sequence
                                     (flexi-streams:string-to-octets
                                      (format nil "HTTP/1.1 ~d ~a~c~cContent-Type: text/plain~c~cContent-Length: ~d~c~cConnection: close~c~c~c~c"
                                              (if ok 200 500)
                                              (if ok "OK" "Internal Server Error")
                                              #\Return #\Newline #\Return #\Newline
                                              (length body) #\Return #\Newline
                                              #\Return #\Newline #\Return #\Newline)
                                      :external-format :latin-1)
                                     stream)
                                    (write-sequence
                                     (flexi-streams:string-to-octets body) stream)
                                    (finish-output stream)))
                             (ignore-errors (usocket:socket-close client)))))))
            :name "upgrade-live-health-stub")))
    (setf *live-health-listener* listener
          *live-health-thread* worker
          *live-health-port* port)
    port))

(defun %stop-live-health-stub ()
  (when *live-health-listener*
    (ignore-errors (usocket:socket-close *live-health-listener*))
    (setf *live-health-listener* nil))
  (when *live-health-thread*
    (wait-for-thread-exit *live-health-thread* 3)
    (setf *live-health-thread* nil)))

(defun %sh (script)
  "Run a shell snippet; returns (values output exit-code).
   ASDF merges the two streams when :ERROR-OUTPUT is :OUTPUT — a list such as
   (stream :string) would be splatted as keywords, hence the plain form."
  (multiple-value-bind (out stderr code)
      (uiop:run-program (list "bash" "-c" script)
                        :output '(:string :stripped t)
                        :error-output :output
                        :ignore-error-status t)
    (declare (ignore stderr))
    (values out code)))

(defun %script-path ()
  (merge-pathnames "bin/hunchen3-upgrade" (asdf:system-source-directory :hunchen3)))

(defmacro %with-deploy-fixture ((dir) &body body)
  "A deploy root, a stub systemctl and a stub live service around BODY.
   DIR is bound to the temporary directory (a string, no trailing slash)."
  `(let* ((dir (string-trim '(#\Space #\Newline)
                            (uiop:run-program "mktemp -d /tmp/hunchen3-upgrade-test.XXXXXX"
                                              :output '(:string :stripped t))))
          (stub (format nil "~a/stub" dir))
          (releases (format nil "~a/releases" dir))
          (current (format nil "~a/current" dir))
          (live (%start-live-health-stub 0)))
     (declare (ignorable current))
     (unwind-protect
          (progn
            (uiop:run-program (list "mkdir" "-p" releases))
            (uiop:run-program (list "mkdir" "-p" stub))
            ;; stub systemctl: active, one MainPID, a ListenStream, records calls
            (with-open-file (f (format nil "~a/systemctl" stub) :direction :output
                               :if-exists :supersede)
              (format f "#!/usr/bin/env bash~%")
              (format f "echo \"$*\" >> ~a/systemctl.log~%" dir)
              (format f "case \"$1\" in~%")
              (format f "  is-active) exit 0 ;;~%")
              (format f "  show) echo 4242 ;;~%")
              (format f "  cat)  echo 'ListenStream=~a' ;;~%" *live-health-port*)
              (format f "  list-unit-files) exit 0 ;;~%")
              (format f "  *) exit 0 ;;~%")
              (format f "esac~%"))
            (uiop:run-program (list "chmod" "+x" (format nil "~a/systemctl" stub)))
            (let ((,dir dir))
              (declare (ignorable ,dir))
              ,@body))
       (declare (ignore live))
       (%stop-live-health-stub)
       (ignore-errors (%sh (format nil "rm -rf '~a'" dir))))))

(defun %image-that-serves (dir)
  "An image that answers /hunchen3/status with 200 on its own HUNCHEN3_PORT and
   records the port it was given."
  (let ((path (format nil "~a/good-image-~a" dir (random 100000))))
    (with-open-file (f path :direction :output :if-exists :supersede)
      (format f "#!/usr/bin/env bash~%")
      (format f "echo \"$HUNCHEN3_PORT\" > ~a/image-port~%" dir)
      (format f "exec python3 -c '~a' \"$HUNCHEN3_PORT\"~%"
              "import sys,http.server as h
class H(h.BaseHTTPRequestHandler):
 def do_GET(s):
  s.send_response(200); s.send_header(\"Content-Type\",\"text/plain\"); s.end_headers()
  s.wfile.write(b\"PID=1 WORKERS=0\")
 def log_message(*a): pass
h.HTTPServer((\"127.0.0.1\",int(sys.argv[1])),H).serve_forever()"))
    (uiop:run-program (list "chmod" "+x" path))
    path))

(defun %image-that-dies (dir)
  (let ((path (format nil "~a/dead-image-~a" dir (random 100000))))
    (with-open-file (f path :direction :output :if-exists :supersede)
      (format f "#!/usr/bin/env bash~%")
      (format f "echo 'cannot start: missing shared lib' >&2~%")
      (format f "exit 1~%"))
    (uiop:run-program (list "chmod" "+x" path))
    path))

(defun %image-that-hangs (dir)
  (let ((path (format nil "~a/silent-image-~a" dir (random 100000))))
    (with-open-file (f path :direction :output :if-exists :supersede)
      (format f "#!/usr/bin/env bash~%")
      (format f "exec sleep 60~%"))
    (uiop:run-program (list "chmod" "+x" path))
    path))

(defun %install-previous-release (dir &key (count 1))
  "A believable previous deploy: releases/hunchen3-server-<n> + current symlink."
  (let ((target nil))
    (dotimes (i count)
      (setf target (format nil "~a/releases/hunchen3-server-2020010~a_00000~a" dir i i))
      (with-open-file (f target :direction :output :if-exists :supersede)
        (format f "#!/usr/bin/env bash~%echo old release~%"))
      (uiop:run-program (list "chmod" "+x" target)))
    (uiop:run-program (list "ln" "-sfn" target (format nil "~a/current" dir)))
    target))

(defun %upgrade (dir image &key (health-timeout 5) (preflight-timeout nil)
                              (keep nil) (preflight nil))
  "Run the real script against the fixture. Returns (values output exit-code)."
  (%sh (format nil "cd '~a' && env PATH='~a/stub:'\"$PATH\" ~
                     HUNCHEN3_DEPLOY_DIR='~a' ~
                     HUNCHEN3_HEALTH_URL='http://127.0.0.1:~a/hunchen3/status' ~
                     HUNCHEN3_HEALTH_TIMEOUT='~a' ~@[HUNCHEN3_PREFLIGHT='~a' ~]~@[HUNCHEN3_KEEP_RELEASES='~a' ~]~
                     bash '~a' '~a' 2>&1"
                   dir dir
                   dir *live-health-port*
                   (or preflight-timeout health-timeout)
                   preflight keep
                   (%script-path) image)))

(defun %run-script (dir &rest args)
  "Run the real script in DIR with the fixture's environment, ARGS verbatim
   (--list, --previous, a path). Used where the argument is not an image."
  (%sh (format nil "cd '~a' && env PATH='~a/stub:'\"$PATH\" ~
                     HUNCHEN3_DEPLOY_DIR='~a' ~
                     HUNCHEN3_HEALTH_URL='http://127.0.0.1:~a/hunchen3/status' ~
                     HUNCHEN3_HEALTH_TIMEOUT='5' ~
                     bash '~a' ~{~a~^ ~} 2>&1"
                   dir dir dir *live-health-port* (%script-path) args)))

(defun %sha (path)
  "Just the digest: `sha256sum` prints the path too, and two identical images
   at different paths are the same image."
  (string-trim '(#\Space #\Newline)
               (uiop:run-program (list "bash" "-c"
                                       (format nil "sha256sum '~a' | cut -d' ' -f1" path))
                                 :output '(:string :stripped t))))

(defun %current-target (dir)
  (string-trim '(#\Space #\Newline)
               (multiple-value-bind (out code)
                   (%sh (format nil "readlink -f '~a/current' 2>/dev/null || true" dir))
                 (if (= code 0) out ""))))

(defun %systemctl-calls (dir)
  (let ((path (format nil "~a/systemctl.log" dir)))
    (if (probe-file path)
        (uiop:read-file-string path)
        "")))

;;; ---- the cases -------------------------------------------------------

(fiveam:test upgrade-good-image-goes-all-the-way
  "Pre-flight, checksum, swap, restart, health gate — and only then success."
  (%with-deploy-fixture (dir)
    (%install-previous-release dir)
    (let ((image (%image-that-serves dir)))
      (multiple-value-bind (out code) (%upgrade dir image)
        (fiveam:is (= 0 code) (format nil "exit 0 expected; output:~%~a" out))
        (fiveam:is (search "Checksum verified" out))
        (fiveam:is (search "Pre-flight passed" out))
        (fiveam:is (search "Health gate passed" out))
        (fiveam:is (search "completed and verified" out))
        (fiveam:is (search "restart hunchen3.service" (%systemctl-calls dir))
                   "the service was restarted, not just the symlink moved")
        (let ((target (%current-target dir)))
          (fiveam:is (search "hunchen3-server-" target) "current points at a release")
          (fiveam:is (not (search "2020010" target)) "and at the NEW one"))))))

(fiveam:test upgrade-refuses-an-image-that-dies
  "The live service keeps serving the old image; nothing is swapped."
  (%with-deploy-fixture (dir)
    (let ((previous (%install-previous-release dir))
          (image (%image-that-dies dir)))
      (multiple-value-bind (out code) (%upgrade dir image)
        (fiveam:is (/= 0 code) "a dead image is a failed deploy")
        (fiveam:is (search "exited during pre-flight" out))
        (fiveam:is (search "live service was not restarted" out))
        (fiveam:is (string= previous (%current-target dir))
                   "current still points at the previous release")
        (fiveam:is (not (search "restart hunchen3.service" (%systemctl-calls dir)))
                   "no restart was ever issued")))))

(fiveam:test upgrade-refuses-an-image-that-never-answers
  "Silent image: the pre-flight timeout stops the deploy, not the operator."
  (%with-deploy-fixture (dir)
    (let ((previous (%install-previous-release dir))
          (image (%image-that-hangs dir)))
      (multiple-value-bind (out code) (%upgrade dir image :health-timeout 2)
        (fiveam:is (/= 0 code))
        (fiveam:is (search "did not answer /hunchen3/status" out))
        (fiveam:is (string= previous (%current-target dir)))
        (fiveam:is (not (search "restart hunchen3.service" (%systemctl-calls dir))))))))

(fiveam:test upgrade-prefight-runs-on-its-own-port
  "The trial instance must not fight the live one for the port or Swank."
  (%with-deploy-fixture (dir)
    (%install-previous-release dir)
    (let ((image (%image-that-serves dir)))
      (multiple-value-bind (out code) (%upgrade dir image)
        (fiveam:is (= 0 code) out)
        (let ((port (string-trim '(#\Space #\Newline)
                                 (uiop:read-file-string (format nil "~a/image-port" dir)))))
          (fiveam:is (plusp (length port)))
          (fiveam:is (/= (parse-integer port) *live-health-port*)
                     "the pre-flight image listened on its own port")
          (fiveam:is (search "HUNCHEN3_SWANK=0" out) "and was told not to bind Swank"))))))

(fiveam:test upgrade-rolls-back-when-the-live-gate-fails
  "A swap whose health gate fails must restore the previous release."
  (%with-deploy-fixture (dir)
    (let ((previous (%install-previous-release dir))
          (image (%image-that-serves dir)))
      (setf *live-health-state* "down")
      (unwind-protect
           (multiple-value-bind (out code) (%upgrade dir image :health-timeout 2)
             (fiveam:is (/= 0 code) "an unhealthy live service fails the deploy")
             (fiveam:is (search "health gate FAILED" out))
             (fiveam:is (search "rolling back" out))
             (fiveam:is (string= previous (%current-target dir))
                        "current was restored to the previous release")
             (fiveam:is (search "Restored" out)))
        (setf *live-health-state* "ok")))))

(fiveam:test upgrade-prunes-old-releases
  "Releases do not accumulate: two images survive, everything older is gone."
  (%with-deploy-fixture (dir)
    (%install-previous-release dir :count 4)
    (let ((image (%image-that-serves dir)))
      (multiple-value-bind (out code) (%upgrade dir image)
        (fiveam:is (= 0 code) out)
        (multiple-value-bind (listing listing-code)
            (%sh (format nil "ls -1 '~a/releases' | wc -l" dir))
          (fiveam:is (= 0 listing-code))
          (fiveam:is (= 2 (parse-integer listing :junk-allowed t))
                     "exactly the live image and its predecessor"))
        (fiveam:is (probe-file (format nil "~a/releases/hunchen3-server-20200103_000003" dir))
                   "and it is the predecessor that survives, not just any survivor")
        (fiveam:is (search "Pruned:" out) "what was deleted is named")))))

(fiveam:test upgrade-keeps-two-even-when-asked-for-one
  "Asking for fewer than two must not delete the image a rollback needs."
  (%with-deploy-fixture (dir)
    (%install-previous-release dir :count 3)
    (let ((image (%image-that-serves dir)))
      (multiple-value-bind (out code) (%upgrade dir image :keep 1)
        (fiveam:is (= 0 code) out)
        (multiple-value-bind (listing listing-code)
            (%sh (format nil "ls -1 '~a/releases' | wc -l" dir))
          (fiveam:is (= 0 listing-code))
          (fiveam:is (= 2 (parse-integer listing :junk-allowed t))
                     "2 is the floor: live + rollback target"))
        (let ((current (%current-target dir)))
          (fiveam:is (plusp (length current)))
          (fiveam:is (probe-file current) "the live image is on disk"))))))

(fiveam:test upgrade-previous-redeploys-the-kept-release
  "Downgrade is a first-class operation: --previous pre-flights and gates the
   predecessor exactly like any other deploy."
  (%with-deploy-fixture (dir)
    (let* ((serving (%image-that-serves dir))
           (old (format nil "~a/releases/hunchen3-server-20200101_000001" dir)))
      ;; Seed a SERVING predecessor: --previous pre-flights what it finds. It is
      ;; a DIFFERENT build (one trailing comment) from the image we deploy, so
      ;; "back on the predecessor" is distinguishable from "still on the new one".
      (%sh (format nil "cp '~a' '~a' && printf '# predecessor build\\n' >> '~a' && chmod +x '~a'"
                   serving old old old))
      (uiop:run-program (list "ln" "-sfn" old (format nil "~a/current" dir)))
      (let ((old-sha (%sha old)))
        (multiple-value-bind (out code) (%upgrade dir serving)
          (fiveam:is (= 0 code) out))
        (let ((new-sha (%sha (%current-target dir))))
          (multiple-value-bind (out code) (%run-script dir "--previous")
            (declare (ignorable out))
            (fiveam:is (= 0 code) (format nil "downgrade failed; output:~%~a" out))
            (fiveam:is (search "Downgrading to the kept predecessor" out))
            (fiveam:is (search "Health gate passed" out))
            (fiveam:is (string= old-sha (%sha (%current-target dir)))
                       "current serves the predecessor's image again")
            (fiveam:is (not (string= new-sha (%sha (%current-target dir)))))))))))

(fiveam:test upgrade-list-reports-live-and-predecessor
  "--list answers the only two questions before a downgrade."
  (%with-deploy-fixture (dir)
    (%install-previous-release dir :count 2)
    (let ((image (%image-that-serves dir)))
      (multiple-value-bind (out code) (%upgrade dir image)
        (fiveam:is (= 0 code) out))
      (multiple-value-bind (out code) (%run-script dir "--list")
        (fiveam:is (= 0 code) out)
        (fiveam:is (search "live:        /" out) "the live release, by path")
        (fiveam:is (search "predecessor: /" out) "and the one kept for a downgrade")
        (fiveam:is (search "releases/hunchen3-server-" out))))))

(fiveam:test upgrade-image-glob-follows-the-product-name
  "A host that embeds the edge names its images after itself. Retention and
   --previous are the same policy there, so the glob has to follow the names:
   deepreed-server-* under /usr/lib/deepreed/releases, not hunchen3-server-*."
  (%with-deploy-fixture (dir)
    (let* ((rel (format nil "~a/releases" dir))
           (old (format nil "~a/deepreed-server-0.0.24-1" rel))
           (new (format nil "~a/deepreed-server-0.0.25-1" rel)))
      (dolist (f (list old new))
        (with-open-file (out f :direction :output :if-exists :supersede)
          (format out "#!/usr/bin/env bash~%echo image~%"))
        (uiop:run-program (list "chmod" "+x" f)))
      (uiop:run-program (list "ln" "-sfn" new (format nil "~a/current" dir)))
      (flet ((listing (glob)
               ;; PATH spelled out: the stub only has to win for systemctl.
               (%sh (format nil "cd '~a' && env HUNCHEN3_IMAGE_GLOB='~a' HUNCHEN3_DEPLOY_DIR='~a' PATH='~a/stub:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin' bash '~a' --list 2>&1"
                            dir glob dir dir (%script-path)))))
        (multiple-value-bind (out code) (listing "deepreed-server-*")
          (fiveam:is (= 0 code) (format nil "~a" out))
          (fiveam:is (search (format nil "live:        ~a" new) out) (format nil "~a" out))
          (fiveam:is (search (format nil "predecessor: ~a" old) out)
                     (format nil "the glob must find the predecessor by the host's name:~%~a" out)))
        ;; The default glob is hunchen3's own, and in this layout it matches
        ;; nothing: that is the blindness the knob exists to fix.
        (multiple-value-bind (out code) (listing "hunchen3-server-*")
          (fiveam:is (= 0 code) (format nil "~a" out))
          (fiveam:is (search "predecessor: <none>" out) (format nil "~a" out)))))))
