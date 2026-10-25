;;; static.lisp — static file serving at the edge (todo.txt item 5).
;;;
;;; What this closes: one fixture image was served with
;;; HUNCHENTOOT:HANDLE-STATIC-FILE (no ETag, no Range, no conditional GET).
;;; This responder adds, per site and default-OFF:
;;;   * bounded streaming from disk (64 KB chunks, never slurped);
;;;   * strong ETag from mtime+size, Last-Modified, If-None-Match /
;;;     If-Modified-Since -> 304 with If-None-Match winning (RFC 9110 §13.1.3);
;;;   * Accept-Ranges: bytes, single Range (open-ended and suffix forms),
;;;     unsatisfiable -> 416 + "Content-Range: bytes */SIZE";
;;;   * HEAD sends headers only, never a body;
;;;   * traversal-safe resolution (lexical ".." rejection, truename compared
;;;     against the root, symlinks escaping the root refused, non-regular
;;;     files never opened);
;;;   * Content-Type from a small extension table, application/octet-stream
;;;     fallback, and a per-site Cache-Control knob (no header by default —
;;;     a long max-age for everything is not a default we set for anyone).
;;;
;;; Deliberate non-goals, stated so nobody assumes them:
;;;
;;;   NO SENDFILE(2). A real sendfile needs the raw socket fd, but the
;;;   reply goes through Hunchentoot's buffered flexi/chunked streams; a
;;;   sendfile issued on the fd underneath them would race whatever those
;;;   streams still hold. The accepted bar is a bounded read/write loop,
;;;   which is what this file does (one 64 KB buffer, reused).
;;;
;;;   NO MULTIPART/BYTERANGES. A request with several ranges is answered
;;;   with the FIRST range as a single 206 (Content-Range names exactly
;;;   the bytes sent). A broken multipart/byteranges body is not served.
;;;
;;;   NO IF-RANGE. Range is evaluated after the validators: a matching
;;;   If-None-Match / fresh If-Modified-Since yields 304 first, otherwise
;;;   the range is served. A stale range is never revalidated.
;;;
;;;   NO GZIP OF STATIC BODIES — and that is load-bearing, not laziness.
;;;   The :SERVED path in ACCEPTOR-DISPATCH-REQUEST bypasses MAYBE-GZIP
;;;   entirely, and the streamed body the handler writes is NIL as far as
;;;   the dispatcher is concerned, so a compressor in the path can neither
;;;   double-encode nor corrupt a 206: there is no second pass to corrupt
;;;   it. The price is that compressible static files are not compressed
;;;   either (a future Content-Encoding pass would have to be range-aware).
;;;   As defence in depth, MAYBE-GZIP additionally refuses any reply that
;;;   already carries Content-Range (see compress.lisp).
;;;
;;;   TIMING / TOCTOU. The truename check and the open are not atomic: a
;;;   file swapped between the two is served as opened, not as checked.
;;;   The check still bars every stable symlink/junction escape, which is
;;;   the threat that matters here; a same-instant swapper already owns
;;;   the docroot.
;;;
;;; Routing: a site serves static files only when BOTH knobs are set —
;;; :STATIC-ENABLED T and :STATIC-ROOT <dir> (edge.lisp / edge-config.lisp).
;;; Requests must be GET or HEAD under *STATIC-URL-PREFIX* ("/static/").
;;; Anything else — including a missing file or a directory — is :PASS, so
;;; enabling the feature never shadows a handler that currently works; an
;;; enabled prefix WITH a handler under it does shadow that handler, which
;;; is the operator's explicit choice. Traversal and symlink escapes are
;;; answered 403 authoritatively (never passed on: a refusal must not
;;; depend on what the dispatch table happens to hold).
(in-package #:hunchen3)

(defparameter *static-chunk-bytes* 65536
  "Streaming quantum for static bodies. One buffer of this size is reused
   for the whole response; the file is never read whole.")

(defparameter *static-url-prefix* "/static/"
  "URL prefix mapped onto a site's :STATIC-ROOT. Fixed, not per-site: one
   spelling per edge keeps the dispatch decision reviewable.")

(defparameter *static-content-types*
  '(("html" . "text/html")
    ("htm" . "text/html")
    ("css" . "text/css")
    ("js" . "application/javascript")
    ("mjs" . "application/javascript")
    ("json" . "application/json")
    ("map" . "application/json")
    ("xml" . "application/xml")
    ("txt" . "text/plain")
    ("text" . "text/plain")
    ("csv" . "text/csv")
    ("svg" . "image/svg+xml")
    ("png" . "image/png")
    ("jpg" . "image/jpeg")
    ("jpeg" . "image/jpeg")
    ("gif" . "image/gif")
    ("webp" . "image/webp")
    ("avif" . "image/avif")
    ("ico" . "image/vnd.microsoft.icon")
    ("pdf" . "application/pdf")
    ("wasm" . "application/wasm")
    ("woff" . "font/woff")
    ("woff2" . "font/woff2")
    ("ttf" . "font/ttf")
    ("otf" . "font/otf")
    ("mp3" . "audio/mpeg")
    ("mp4" . "video/mp4")
    ("webm" . "video/webm"))
  "Extension -> Content-Type. Small on purpose; everything else is
   application/octet-stream. No charset is appended: the bytes are sent
   as they lie and we do not know their encoding.")

(defun static-content-type (name)
  "Content-Type for file NAME (string or pathname) by extension.
   Case-insensitive; unknown or missing extension falls back to
   application/octet-stream."
  (let* ((s (if (pathnamep name) (namestring name) name))
         (dot (and (stringp s) (position #\. s :from-end t)))
         (ext (and dot (< (1+ dot) (length s))
                   (string-downcase (subseq s (1+ dot))))))
    (or (and ext (cdr (assoc ext *static-content-types* :test #'string=)))
        "application/octet-stream")))

(defun static-etag (mtime size)
  "Strong ETag for a file variant: quoted hex mtime and size.
   Mtime has 1-second granularity (FILE-WRITE-DATE), so two writes in
   the same second with the same size share an ETag — the documented
   price of not hashing the body on every request."
  (format nil "\"~x-~x\"" mtime size))

(defun static-site-configured-p (site)
  "True when SITE opts into static serving: enabled AND a root to serve.
   Everything else is :PASS — the feature is default-OFF."
  (and site
       (edge-site-static-enabled site)
       (let ((root (edge-site-static-root site)))
         (and (stringp root) (plusp (length root)) root))))

;;; ---- HTTP dates ------------------------------------------------------

(defparameter *http-month-numbers*
  '(("jan" . 1) ("feb" . 2) ("mar" . 3) ("apr" . 4)
    ("may" . 5) ("jun" . 6) ("jul" . 7) ("aug" . 8)
    ("sep" . 9) ("oct" . 10) ("nov" . 11) ("dec" . 12))
  "Lowercase month abbreviations for the three HTTP date formats.")

(defun %http-month (name)
  (cdr (assoc (string-downcase name) *http-month-numbers* :test #'string=)))

(defun parse-http-date (string)
  "Parse an HTTP date (IMF-fixdate, RFC 850 or asctime) to universal time.
   NIL when unparsable — a garbage If-Modified-Since is ignored, never
   a 400. Only dates that ENCODE-UNIVERSAL-TIME accepts survive."
  (when (and (stringp string) (plusp (length string)))
    (let ((s (string-trim '(#\Space #\Tab) string)))
      (handler-case
          (or (cl-ppcre:register-groups-bind (day mon year hh mm ss)
                  ("^[A-Za-z]{3},\\s+(\\d{2})\\s+([A-Za-z]{3})\\s+(\\d{4})\\s+(\\d{2}):(\\d{2}):(\\d{2})\\s+GMT$" s)
                (let ((month (%http-month mon)))
                  (when month
                    (encode-universal-time (parse-integer ss) (parse-integer mm)
                                           (parse-integer hh) (parse-integer day)
                                           month (parse-integer year) 0))))
              (cl-ppcre:register-groups-bind (day mon year hh mm ss)
                  ("^[A-Za-z]+,\\s+(\\d{2})-([A-Za-z]{3})-(\\d{2})\\s+(\\d{2}):(\\d{2}):(\\d{2})\\s+GMT$" s)
                (let ((month (%http-month mon)))
                  (when month
                    (let ((yy (parse-integer year)))
                      (encode-universal-time (parse-integer ss) (parse-integer mm)
                                             (parse-integer hh) (parse-integer day)
                                             month (+ (if (< yy 70) 2000 1900) yy) 0)))))
              (cl-ppcre:register-groups-bind (mon day hh mm ss year)
                  ("^[A-Za-z]{3}\\s+([A-Za-z]{3})\\s+(\\d{1,2})\\s+(\\d{2}):(\\d{2}):(\\d{2})\\s+(\\d{4})$" s)
                (let ((month (%http-month mon)))
                  (when month
                    (encode-universal-time (parse-integer ss) (parse-integer mm)
                                           (parse-integer hh) (parse-integer day)
                                           month (parse-integer year) 0)))))
        (error () nil)))))

;;; ---- validators ------------------------------------------------------

(defun if-none-match-matches-p (header etag)
  "True when the If-None-Match HEADER matches ETAG under the weak
   comparison RFC 9110 §13.1.2 requires here: \"*\" matches, and any
   listed tag matches after stripping an optional W/ prefix. Our own
   ETags are always strong, so stripping only the client's side is
   the whole of weak comparison for this responder."
  (let ((h (string-trim '(#\Space #\Tab #\Return #\Newline) header)))
    (or (string= h "*")
        (loop for part in (uiop:split-string h :separator ",")
              for token = (string-trim '(#\Space #\Tab) part)
              for bare = (if (and (> (length token) 2)
                                  (char= (char token 0) #\W)
                                  (char= (char token 1) #\/))
                             (string-trim '(#\Space #\Tab) (subseq token 2))
                             token)
              thereis (string= bare etag)))))

;;; ---- ranges ----------------------------------------------------------

(defun static-parse-range (header size)
  "Parse an HTTP Range HEADER against a body of SIZE bytes.

   Returns (VALUES status start end) where status is:
     :IGNORE         header absent, wrong unit, or syntactically invalid —
                     serve 200 whole (RFC 9110 §14.2: ignore it);
     :UNSATISFIABLE  valid form, no byte selected — answer 416;
     :OK             START..END (inclusive, clamped) selected — answer 206.
   Multi-range (a comma) is answered with the FIRST spec only — a broken
   multipart/byteranges is never served (see the file header)."
  (declare (type integer size))
  (if (or (null header) (not (stringp header)) (zerop (length header)))
      (values :ignore nil nil)
      (let ((h (string-trim '(#\Space #\Tab) header)))
        (let ((eq (position #\= h)))
          (if (or (null eq)
                  (not (string-equal "bytes" (string-trim '(#\Space #\Tab)
                                                          (subseq h 0 eq)))))
              (values :ignore nil nil)
              (let* ((specs (uiop:split-string (subseq h (1+ eq)) :separator ","))
                     (spec (string-trim '(#\Space #\Tab) (first specs))))
                ;; SCAN-TO-STRINGS, not (or (register-groups-bind ...) ...):
                ;; SBCL's OR keeps only the PRIMARY value, so wrapping the match
                ;; in OR silently dropped START and END and the :OK branch was
                ;; handed NILs. A bare sequence was the earlier bug in the other
                ;; direction: the fallback form became the let*'s value
                ;; unconditionally, so every Range request was ignored.
                (let ((groups (nth-value 1 (cl-ppcre:scan-to-strings
                                            "^(\\d*)-(\\d*)$" spec))))
                  (if (null groups)
                      ;; no regex match: syntactically invalid — ignore it.
                      (values :ignore nil nil)
                      (let ((a (aref groups 0))
                            (b (aref groups 1)))
                        (cond
                          ((and (zerop (length a)) (zerop (length b)))
                           ;; "bytes=-": valid unit, empty spec — invalid.
                           (values :ignore nil nil))
                          ((zerop (length a))
                           ;; suffix: last N bytes.
                           (let ((n (parse-integer b)))
                             (if (or (zerop n) (zerop size))
                                 (values :unsatisfiable nil nil)
                                 (values :ok (max 0 (- size n)) (1- size)))))
                          ((zerop (length b))
                           ;; open-ended: byte A to the end.
                           (let ((start (parse-integer a)))
                             (if (>= start size)
                                 (values :unsatisfiable nil nil)
                                 (values :ok start (1- size)))))
                          (t
                           (let ((start (parse-integer a))
                                 (end (parse-integer b)))
                             (if (or (> start end) (>= start size))
                                 (values :unsatisfiable nil nil)
                                 (values :ok start (min end (1- size))))))))))))))))

;;; ---- path safety -----------------------------------------------------

(defun static-resolve-path (root script-name)
  "Map SCRIPT-NAME (already %-decoded once by Hunchentoot — never decode
   again here, or %25 encodings become traversals) onto ROOT.

   Returns (VALUES target status): target is the truename to serve when
   status is :OK, else NIL. Statuses:
     :PASS        not under the prefix, empty remainder, missing file, or
                 a directory — let dispatch (and its 404) handle it;
     :FORBIDDEN   a \"..\" segment or a symlink/junction escaping ROOT —
                 refused authoritatively, never passed on;
     :BAD-REQUEST a NUL byte or a wildcard segment — unmappable, refused."
  ;; MISMATCH returns NIL when SCRIPT-NAME is exactly the prefix (or a
  ;; truncated prefix that never diverges), and (/= NIL ...) is a type
  ;; error: a bare GET /static/ answered 500 instead of falling through to
  ;; the 404. Treat NIL as "this is the prefix, keep going" — the empty
  ;; remainder is handled as :PASS below.
  (if (or (null script-name)
          (not (stringp script-name))
          (let ((m (mismatch *static-url-prefix* script-name)))
            (and m (/= m (length *static-url-prefix*)))))
      (values nil :pass)
      (let ((rel (subseq script-name (length *static-url-prefix*))))
        (cond
          ((zerop (length rel)) (values nil :pass))
          (t
           (let ((segments (uiop:split-string rel :separator "/")))
             (cond
               ((member ".." segments :test #'string=) (values nil :forbidden))
               ((some (lambda (seg) (find #\Nul seg)) segments)
                (values nil :bad-request))
               ((some (lambda (seg) (or (find #\* seg) (find #\? seg))) segments)
                (values nil :bad-request))
               (t
                (let* ((root-dir (ignore-errors
                                   (truename (uiop:ensure-directory-pathname root)))))
                  (if (null root-dir)
                      ;; Misconfigured root: nothing to serve. Fall through
                      ;; to dispatch (a 404) rather than inventing a refusal.
                      (values nil :pass)
                      (let* ((root-namestring (namestring root-dir))
                             (root-prefix (if (and (plusp (length root-namestring))
                                                   (char= (char root-namestring
                                                                (1- (length root-namestring)))
                                                          #\/))
                                              root-namestring
                                              (concatenate 'string root-namestring "/")))
                             (candidate (merge-pathnames rel root-dir)))
                        (let ((probe (ignore-errors (probe-file candidate))))
                          (cond
                            ((null probe) (values nil :pass))
                            ((ignore-errors (uiop:directory-exists-p probe))
                             ;; No directory listings, no index files: pass.
                             (values nil :pass))
                            (t
                             (let ((tru (ignore-errors (truename probe))))
                               (cond
                                 ((null tru) (values nil :pass))
                                 ;; The barrier: the resolved file must live
                                 ;; under the resolved root. A symlink (or a
                                 ;; ".." that survived lexically, belt and
                                 ;; braces) pointing out fails here.
                                 ((not (and (> (length (namestring tru))
                                                (length root-prefix))
                                            (string= root-prefix
                                                     (namestring tru)
                                                     :end2 (length root-prefix))))
                                  (values nil :forbidden))
                                 ;; Never open a fifo, socket or device: a
                                 ;; blocking open would park the worker.
                                 ((not (eql (logand (sb-posix:stat-mode
                                                      (sb-posix:stat tru))
                                                     sb-posix:s-ifmt)
                                             sb-posix:s-ifreg))
                                  (values nil :pass))
                                 (t (values tru :ok))))))))))))))))))

;;; ---- serving ---------------------------------------------------------

(defun %static-error (code text)
  "Answer CODE with a short plain-text body through normal dispatch
   (Content-Length is computed from it). Used for 403/404-direct/416 —
   never for the streamed 200/206/304, which go out via SEND-HEADERS."
  (setf (hunchentoot:return-code*) code
        (hunchentoot:content-type*) "text/plain; charset=utf-8")
  (values :served text))

(defun %stream-file-range (truename start end)
  "Send the bytes START..END (inclusive) of TRUENAME on the reply stream
   in *STATIC-CHUNK-BYTES* pieces. Headers (status, lengths, validators)
   must already be set: SEND-HEADERS flushes them, then the body flows.
   For a HEAD request SEND-HEADERS throws before returning, so the loop
   below never runs and no byte is written — headers only, by construction."
  (let ((out (hunchentoot:send-headers))
        (buf (make-array *static-chunk-bytes* :element-type '(unsigned-byte 8))))
    (with-open-file (in truename :direction :input :element-type '(unsigned-byte 8))
      (file-position in start)
      (loop with remaining of-type fixnum = (1+ (- end start))
            while (plusp remaining)
            for want = (min (length buf) remaining)
            for got = (read-sequence buf in :end want)
            while (plusp got)
            do (write-sequence buf out :end got)
               (decf remaining got)))
    (finish-output out))
  (values :served nil))

(defun static-apply-request (site request)
  "Serve GET/HEAD under *STATIC-URL-PREFIX* from SITE's static root.
   Returns (VALUES :SERVED body) when answered, (VALUES :PASS NIL) when
   the request is not ours (disabled, wrong method/prefix, missing file
   or directory — dispatch handles those exactly as before)."
  (let ((root (static-site-configured-p site)))
    (if (or (null root)
            (not (member (hunchentoot:request-method request) '(:get :head))))
        (values :pass nil)
        (multiple-value-bind (target status)
            (static-resolve-path root (hunchentoot:script-name request))
          (ecase status
            (:pass (values :pass nil))
            (:forbidden
             (%static-error hunchentoot:+http-forbidden+ "forbidden"))
            (:bad-request
             (%static-error hunchentoot:+http-bad-request+ "bad request"))
            (:ok
             (handler-case
                 (let* ((mtime (file-write-date target))
                        (size (with-open-file (in target :direction :input
                                                       :element-type '(unsigned-byte 8))
                                (file-length in)))
                        (etag (static-etag mtime size))
                        (lastmod (hunchentoot:rfc-1123-date mtime))
                        (cache (edge-site-static-cache-control site))
                        (inm (hunchentoot:header-in* :if-none-match request)))
                   ;; RFC 9110 §13.1.3: If-None-Match wins. Present and
                   ;; matching -> 304; present and NOT matching -> serve,
                   ;; with If-Modified-Since ignored entirely.
                   (cond
                     ((and inm (plusp (length (string-trim '(#\Space #\Tab) inm))))
                      (when (if-none-match-matches-p inm etag)
                        (setf (hunchentoot:return-code*)
                              hunchentoot:+http-not-modified+
                              (hunchentoot:header-out :etag) etag
                              (hunchentoot:header-out :last-modified) lastmod
                              (hunchentoot:header-out :accept-ranges) "bytes")
                        (when (and (stringp cache) (plusp (length cache)))
                          (setf (hunchentoot:header-out :cache-control) cache))
                        ;; No SEND-HEADERS here: it would open a chunked body
                        ;; and Hunchentoot would append its 5-byte terminator,
                        ;; giving a 304 a body it must not have. Returning NIL
                        ;; with the code and headers set sends them as-is.
                        (return-from static-apply-request (values :served nil))))
                     (t
                      (let* ((ims (hunchentoot:header-in* :if-modified-since request))
                             (tt (and ims (parse-http-date ims))))
                        (when (and tt (>= tt mtime))
                          (setf (hunchentoot:return-code*)
                                hunchentoot:+http-not-modified+
                                (hunchentoot:header-out :etag) etag
                                (hunchentoot:header-out :last-modified) lastmod
                                (hunchentoot:header-out :accept-ranges) "bytes")
                          (when (and (stringp cache) (plusp (length cache)))
                            (setf (hunchentoot:header-out :cache-control) cache))
                          (return-from static-apply-request (values :served nil))))))
                   ;; Validators passed: full body or one range.
                   (multiple-value-bind (rstatus start end)
                       (static-parse-range (hunchentoot:header-in* :range request) size)
                     (ecase rstatus
                       (:ignore
                        (setf (hunchentoot:return-code*) hunchentoot:+http-ok+
                              (hunchentoot:content-type*)
                              (static-content-type (namestring target))
                              (hunchentoot:content-length*) size
                              (hunchentoot:header-out :etag) etag
                              (hunchentoot:header-out :last-modified) lastmod
                              (hunchentoot:header-out :accept-ranges) "bytes")
                        (when (and (stringp cache) (plusp (length cache)))
                          (setf (hunchentoot:header-out :cache-control) cache))
                        (%stream-file-range target 0 (1- size)))
                       (:unsatisfiable
                        (setf (hunchentoot:header-out :content-range)
                              (format nil "bytes */~d" size)
                              (hunchentoot:header-out :accept-ranges) "bytes"
                              (hunchentoot:header-out :etag) etag)
                        (%static-error
                         hunchentoot:+http-requested-range-not-satisfiable+
                         (format nil "invalid range (size ~d)" size)))
                       (:ok
                        (setf (hunchentoot:return-code*)
                              hunchentoot:+http-partial-content+
                              (hunchentoot:content-type*)
                              (static-content-type (namestring target))
                              (hunchentoot:content-length*) (1+ (- end start))
                              (hunchentoot:header-out :content-range)
                              (format nil "bytes ~d-~d/~d" start end size)
                              (hunchentoot:header-out :etag) etag
                              (hunchentoot:header-out :last-modified) lastmod
                              (hunchentoot:header-out :accept-ranges) "bytes")
                        (when (and (stringp cache) (plusp (length cache)))
                          (setf (hunchentoot:header-out :cache-control) cache))
                        (%stream-file-range target start end)))))
               (error ()
                 ;; The file vanished or became unreadable mid-flight.
                 ;; 403, not 500: existence was established, readability
                 ;; was not, and no stack trace belongs on the wire.
                 (%static-error hunchentoot:+http-forbidden+ "forbidden")))))))))
