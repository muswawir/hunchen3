;;; edge-config.lisp — the live edge configuration and its reload (nginx gap 1.9).
;;;
;;; `nginx -t` then `nginx -s reload` is two properties, and both are here:
;;;
;;;   VALIDATE-THEN-SWAP   a reload either replaces the served site list with a
;;;                        fully validated one, or leaves the serving config
;;;                        exactly as it was and records why. There is no state
;;;                        in which a half-parsed site list is being served.
;;;   NO CLEAN EXIT        reload happens on SIGHUP while requests are served:
;;;                        readers take the current list once per request, so
;;;                        nothing restarts, no connection is dropped and an
;;;                        in-flight request finishes on the config it started
;;;                        with.
;;;
;;; The config file is a Lisp data file (one list of plists), read with
;;; *READ-EVAL* NIL: a config file is data, and `#.` in it must not be a way to
;;; run code inside the server. Unknown keys are rejected rather than ignored,
;;; so a typo (`:max-body-byte`) fails the reload instead of silently serving
;;; the default.
;;;
;;; The default certificate is deliberately not part of this file: cl+ssl
;;; re-reads the certificate and key on every handshake (see
;;; cert-rotate.lisp), so a renewed default certificate needs no reload at
;;; all. Per-site :ssl-certificate-file / :ssl-privatekey-file paths ARE
;;; accepted here, but only as SNI selectors (sni.lisp): they name which
;;; hostname gets which certificate on the shared TLS port. SNI contexts
;;; are built once and cached, so a rotated SNI file needs
;;; SNI-CLEAR-CONTEXT-CACHE before new handshakes pick it up.
(in-package #:hunchen3)

(defvar *edge-sites* nil
  "The site list the edge is serving right now. Treated as immutable: a reload
   builds a new list and swaps this binding once.")

(defvar *edge-generation* 0
  "Bumped every time a reload is ACCEPTED. A rejected reload leaves it alone —
   the generation is what an operator (and /hunchen3/status) can trust.")

(defvar *edge-config-path* nil
  "File the edge config is read from (HUNCHEN3_EDGE_CONF), or NIL.")

(defvar *edge-last-reload* :never
  "Plists describing the last reload: (:ok t|nil :generation n :sites n
   :reason \"...\").")

;; Forward declaration of a special that server.lisp binds: the reload thread
;; stops when the process is going down. DEFVAR does not re-initialise an
;; already-bound special, so the definition in server.lisp is the real one.
(defvar *shutdown-requested* nil)

(defvar *edge-reload-requested* nil
  "Set by the SIGHUP handler. The handler does nothing else: no file I/O, no
   allocation-heavy work, no locks — same discipline as the SIGTERM handler.")

(defparameter *edge-site-keys*
  '(:hostname :apex :server-header :max-body-bytes :security-headers
    :proxy-read-timeout :backend-port :acme-root :https-only
    :ssl-certificate-file :ssl-privatekey-file :ssl-privatekey-password
    :static-root :static-enabled :static-cache-control
    :h3-enabled :h3-port :h3-cert-file :h3-key-file
    :hsts-max-age :hsts-include-subdomains :hsts-preload)
  "Every key a site plist may carry. Anything else fails validation.")

(defun edge-plist->site (plist)
  "Turn one plist into an EDGE-SITE. Signals EDGE-CONFIG-ERROR on a bad shape.
   Strict on purpose: an unknown key is a typo, and a typo must not become
   'the default was fine'."
  (unless (and (listp plist) (evenp (length plist)))
    (error "site entry is not a plist: ~s" plist))
  (loop for (key value) on plist by #'cddr
        unless (member key *edge-site-keys*)
          do (error "unknown site key ~s (known: ~{~s~^ ~})"
                    key *edge-site-keys*))
  (let* ((get (lambda (k default) (let ((cell (member k plist))) (if cell (second cell) default))))
         (host (funcall get :hostname nil))
         (max-body (funcall get :max-body-bytes nil))
         (static-root (funcall get :static-root nil))
         (static-cache (funcall get :static-cache-control nil))
         (sni-cert (funcall get :ssl-certificate-file nil))
         (sni-key (funcall get :ssl-privatekey-file nil))
         (sni-password (funcall get :ssl-privatekey-password nil))
         (h3-port (funcall get :h3-port nil))
         (h3-cert (funcall get :h3-cert-file nil))
         (h3-key (funcall get :h3-key-file nil)))
    (unless (and (stringp host) (plusp (length host)))
      (error "site has no :hostname string"))
    (unless (or (null max-body) (and (integerp max-body) (not (minusp max-body))))
      (error "site ~a: :max-body-bytes must be a non-negative integer" host))
    (let ((hsts-max-age (funcall get :hsts-max-age nil)))
      (unless (or (null hsts-max-age)
                  (and (integerp hsts-max-age) (not (minusp hsts-max-age))))
        (error "site ~a: :hsts-max-age must be a non-negative integer or NIL (off)" host)))
    (unless (or (null static-root) (stringp static-root))
      (error "site ~a: :static-root must be a string or omitted" host))
    (unless (or (null static-cache) (stringp static-cache))
      (error "site ~a: :static-cache-control must be a string or omitted" host))
    (unless (or (null sni-cert) (stringp sni-cert))
      (error "site ~a: :ssl-certificate-file must be a string or omitted" host))
    (unless (or (null sni-key) (stringp sni-key))
      (error "site ~a: :ssl-privatekey-file must be a string or omitted" host))
    (unless (or (null sni-password) (stringp sni-password))
      (error "site ~a: :ssl-privatekey-password must be a string or omitted" host))
    (unless (or (null h3-port) (integerp h3-port))
      (error "site ~a: :h3-port must be an integer or omitted" host))
    (unless (or (null h3-cert) (stringp h3-cert))
      (error "site ~a: :h3-cert-file must be a string or omitted" host))
    (unless (or (null h3-key) (stringp h3-key))
      (error "site ~a: :h3-key-file must be a string or omitted" host))
    (make-edge-site
     :hostname (funcall get :hostname "")
     :apex (funcall get :apex (funcall get :hostname ""))
     :server-header (funcall get :server-header "Hunchentoot")
     :max-body-bytes (or (funcall get :max-body-bytes nil) (* 64 1024 1024))
     :security-headers (funcall get :security-headers nil)
     :proxy-read-timeout (or (funcall get :proxy-read-timeout nil) 300)
     :backend-port (funcall get :backend-port nil)
     :acme-root (funcall get :acme-root nil)
     :https-only (funcall get :https-only nil)
     :ssl-certificate-file sni-cert
     :ssl-privatekey-file sni-key
     :ssl-privatekey-password sni-password
     :static-root static-root
     :static-enabled (funcall get :static-enabled nil)
     :static-cache-control static-cache
     :h3-enabled (funcall get :h3-enabled nil)
     :h3-port h3-port
     :h3-cert-file h3-cert
     :h3-key-file h3-key
     :hsts-max-age (funcall get :hsts-max-age nil)
     :hsts-include-subdomains (funcall get :hsts-include-subdomains nil)
     :hsts-preload (funcall get :hsts-preload nil))))

(defun edge-sites-from-form (form)
  "FORM is the whole config file: a list of site plists. Returns a site list.
   Signals on anything else."
  (unless (listp form)
    (error "config is not a list of sites: ~s" (type-of form)))
  (let ((sites (mapcar #'edge-plist->site form))
        (errors nil))
    ;; the same checks `nginx -t` makes: duplicate hosts, empty apex, ...
    (setf errors (validate-edge-config sites))
    (when errors
      (error "invalid edge config: ~{~a~^; ~}" errors))
    sites))

(defun read-edge-config-file (path)
  "Read PATH as Lisp DATA and return a validated site list.
   *READ-EVAL* is NIL: `#.` in a config file is an error, not code execution."
  (with-open-file (in path :direction :input :if-does-not-exist :error)
    (let ((*read-eval* nil)
          (*package* (find-package :keyword)))
      (let ((form (read in nil :eof)))
        (when (eq form :eof)
          (error "config file is empty: ~a" path))
        (edge-sites-from-form form)))))

(defun edge-config-load (path &key (quiet nil))
  "Read and validate PATH, then swap it in. Returns (values OK SITES REASON).

   Never signals: a bad config file must not take the edge down. On failure the
   previously served list is untouched and REASON says why."
  (handler-case
      (let ((sites (read-edge-config-file path)))
        (setf *edge-sites* sites
              *edge-config-path* path
              *edge-generation* (1+ *edge-generation*)
              *edge-last-reload* (list :ok t :generation *edge-generation*
                                       :sites (length sites) :path (namestring path)))
        (unless quiet
          (format *error-output* "~&[edge] config loaded: generation ~a, ~a site~:p from ~a~%"
                  *edge-generation* (length sites) path))
        (values t sites nil))
    (error (e)
      (let ((reason (format nil "~a" e)))
        (setf *edge-last-reload* (list :ok nil :generation *edge-generation*
                                       :sites (length *edge-sites*) :reason reason))
        (unless quiet
          (format *error-output*
                  "~&[edge] config REJECTED, still serving generation ~a (~a site~:p): ~a~%"
                  *edge-generation* (length *edge-sites*) reason))
        (values nil *edge-sites* reason)))))

(defun edge-config-reload ()
  "Re-read *EDGE-CONFIG-PATH*. No path configured: say so and keep serving."
  (cond
    ((null *edge-config-path*)
     (setf *edge-last-reload* (list :ok nil :generation *edge-generation*
                                    :reason "no config path configured"))
     (values nil *edge-sites* "no config path configured"))
    (t (edge-config-load *edge-config-path*))))

(defun edge-config-init (&optional path)
  "Boot-time load. A configured path that will not load is fatal on purpose:
   starting with an empty edge after an operator supplied a config would serve
   the wrong behaviour silently. No path configured is normal."
  (let ((p (or path (uiop:getenv "HUNCHEN3_EDGE_CONF"))))
    (cond
      ((null p) (values t nil nil))
      ((zerop (length p)) (values t nil nil))
      (t
       (setf *edge-config-path* p)
       (multiple-value-bind (ok sites reason) (edge-config-load p)
         (unless ok
           (error "HUNCHEN3_EDGE_CONF=~a could not be loaded: ~a" p reason))
         (values ok sites reason))))))

(defun request-edge-reload ()
  "Ask the reload thread to re-read the config. Safe from a signal handler."
  (setf *edge-reload-requested* t))

(defun enable-reload-signal ()
  "SIGHUP = reload the edge config. The handler only raises the flag."
  (sb-sys:enable-interrupt
   sb-unix:sighup
   (lambda (sig code scp)
     (declare (ignore sig code scp))
     (setf *edge-reload-requested* t))))

(defvar *edge-reload-thread* nil
  "The one thread that turns SIGHUP into a reload.")

(defvar *edge-reload-stop* nil
  "Set to stop the reload thread. Its own flag, not *SHUTDOWN-REQUESTED*:
   a reload thread is not the drain, and a test or an embedder must be able
   to stop this watcher without asking the server to shut down.")

(defun start-reload-thread (&key (exit nil))
  "Start the reload watcher, or return the one already running.

   Idempotent on purpose. TWO watchers reading the same flag means one SIGHUP
   loads the file TWICE: the generation jumps by two, and every caller that
   says `(1+ generation)` is wrong. Measured when a second test suite installed
   a watcher next to the first suite's."
  (declare (ignore exit))
  (when (and *edge-reload-thread* (bt:thread-alive-p *edge-reload-thread*))
    (return-from start-reload-thread *edge-reload-thread*))
  (setf *edge-reload-stop* nil)
  (setf *edge-reload-thread*
        (bt:make-thread
         (lambda ()
           (loop
             ;; Only its own flag. Tying this to *SHUTDOWN-REQUESTED* meant a
             ;; suite that left the drain flag raised silently disarmed every
             ;; later reload watcher — a SIGHUP then did nothing at all.
             (when *edge-reload-stop* (return))
             (when *edge-reload-requested*
               (setf *edge-reload-requested* nil)
               (handler-case (edge-config-reload)
                 (error (e) (format *error-output* "~&[edge] reload failed: ~a~%" e))))
             (sleep 0.2)))
         :name "hunchen3-edge-reload")))

(defun stop-reload-thread (&key (seconds 3))
  "Stop the watcher and forget it, so a later START-RELOAD-THREAD starts fresh."
  (setf *edge-reload-stop* t)
  (let ((thread *edge-reload-thread*))
    (setf *edge-reload-thread* nil)
    (when (and thread (bt:thread-alive-p thread))
      (wait-for-thread-exit thread seconds))
    (values)))

(defun edge-status-line ()
  "The edge fields /hunchen3/status appends: generation, site count, and the
   last reload's verdict — a rejected reload must be visible, not silent."
  (let ((last *edge-last-reload*))
    (format nil "EDGE-GEN=~a EDGE-SITES=~a EDGE-RELOAD=~a"
            *edge-generation*
            (length *edge-sites*)
            (cond ((and (listp last) (eq (getf last :ok) t)) "ok")
                  ((eq last :never) "never")
                  (t "rejected")))))
