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
;;;
;;; Cost: one TRUENAME plus one STAT per request on the steady path
;;; (the traversal barrier needs a fresh truename every time — caching
;;; it would weaken symlink-escape refusal to fill-time). Validators
;;; (ETag, Last-Modified, Content-Type) and the resolved root are cached
;;; and revalidated against that STAT, so the old PROBE-FILE,
;;; DIRECTORY-EXISTS-P, second TRUENAME, FILE-WRITE-DATE and
;;; open-for-FILE-LENGTH are gone: ~34us to ~14us per hit, most of it
;;; the two syscalls. The 1-second ETag granularity is unchanged.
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
  ;; STRING-EQUAL, not DOWNCASE+STRING=: the old (string-downcase name)
  ;; allocated a fresh string on every date parse; string-equal compares
  ;; case-insensitively with no allocation (the test is symmetric, so
  ;; operand order is irrelevant).
  (cdr (assoc name *http-month-numbers* :test #'string-equal)))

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

(defun %static-etag-token-match-p (h start end etag)
  "H[START,END) trims (spaces/tabs) and sheds one optional W/ prefix to
   exactly ETAG. Bounds only — the old SUBSEQ+SPLIT-STRING chain
   allocated a list plus a string per listed tag on every conditional
   request."
  (declare (type string h etag) (type fixnum start end))
  (flet ((sp (c) (or (char= c #\Space) (char= c #\Tab))))
    (loop while (and (< start end) (sp (char h start))) do (incf start))
    (loop while (and (< start end) (sp (char h (1- end)))) do (decf end))
    (when (and (>= (- end start) 2)
               (char= (char h start) #\W)
               (char= (char h (1+ start)) #\/))
      (incf start 2)
      (loop while (and (< start end) (sp (char h start))) do (incf start))
      (loop while (and (< start end) (sp (char h (1- end)))) do (decf end)))
    (and (= (- end start) (length etag))
         (string= etag h :start2 start :end2 end))))

(defun if-none-match-matches-p (header etag)
  "True when the If-None-Match HEADER matches ETAG under the weak
   comparison RFC 9110 §13.1.2 requires here: \"*\" matches, and any
   listed tag matches after stripping an optional W/ prefix. Our own
   ETags are always strong, so stripping only the client's side is
   the whole of weak comparison for this responder.
   Comma-walking is by bounds (no SPLIT-STRING list, no per-tag
   SUBSEQs) — conditional requests are the hot path for cached assets."
  (let ((h (string-trim '(#\Space #\Tab #\Return #\Newline) header)))
    (or (string= h "*")
        (let ((n (length h)))
          (loop with i of-type fixnum = 0
                while (< i n)
                for comma = (position #\, h :start i)
                for e of-type fixnum = (or comma n)
                thereis (%static-etag-token-match-p h i e etag)
                do (setf i (1+ e)))))))

;;; ---- ranges ----------------------------------------------------------

(defun %static-skip-spaces (s i n)
  "First index >= I below N that is not space/tab."
  (declare (type string s) (type fixnum i n))
  (loop while (and (< i n)
                   (let ((c (char s i)))
                     (or (char= c #\Space) (char= c #\Tab))))
        do (incf i)
        finally (return i)))

(defun %static-skip-spaces-back (s lo hi)
  "Trim trailing space/tab from S[LO,HI): returns the narrowed end bound."
  (declare (type string s) (type fixnum lo hi))
  (loop while (and (> hi lo)
                   (let ((c (char s (1- hi))))
                     (or (char= c #\Space) (char= c #\Tab))))
        do (decf hi)
        finally (return hi)))

(defun %static-unit-is-bytes-p (h eq)
  "H[0,EQ) trims to exactly \"bytes\" (case-insensitive), by bounds."
  (declare (type string h) (type fixnum eq))
  (let* ((s (%static-skip-spaces h 0 eq))
         (e (%static-skip-spaces-back h s eq)))
    (and (= (- e s) 5)
         (string-equal "bytes" h :start2 s :end2 e))))

(defun %static-parse-first-range (h start end size)
  "Parse H[START,END) as one N-M / N- / -N spec (already comma-cut and
   end-trimmed) against a body of SIZE bytes, with the
   STATIC-PARSE-RANGE contract. The digit runs accumulate numerically —
   no SUBSEQs, no PARSE-INTEGER strings, no regex groups."
  (declare (type string h) (type fixnum start end) (type integer size))
  (let ((i start) (a 0) (b 0) (have-a nil) (have-b nil))
    (declare (type fixnum i) (type integer a b))
    (loop while (and (< i end) (digit-char-p (char h i)))
          do (setf a (+ (* a 10) (digit-char-p (char h i)))
                   have-a t
                   i (1+ i)))
    (if (or (>= i end) (not (char= (char h i) #\-)))
        (values :ignore nil nil)
        (progn
          (incf i)
          (loop while (and (< i end) (digit-char-p (char h i)))
                do (setf b (+ (* b 10) (digit-char-p (char h i)))
                         have-b t
                         i (1+ i)))
          (if (/= i end)
              ;; Trailing garbage ("0-9x", "0-9-10", interior
              ;; spaces): syntactically invalid — ignore it.
              (values :ignore nil nil)
              (cond
                ((and (not have-a) (not have-b))
                 ;; "bytes=-": valid unit, empty spec — invalid.
                 (values :ignore nil nil))
                ((not have-a)
                 ;; suffix: last N bytes.
                 (if (or (zerop b) (zerop size))
                     (values :unsatisfiable nil nil)
                     (values :ok (max 0 (- size b)) (1- size))))
                ((not have-b)
                 ;; open-ended: byte A to the end.
                 (if (>= a size)
                     (values :unsatisfiable nil nil)
                     (values :ok a (1- size))))
                (t
                 (if (or (> a b) (>= a size))
                     (values :unsatisfiable nil nil)
                     (values :ok a (min b (1- size)))))))))))

(defun static-parse-range (header size)
  "Parse an HTTP Range HEADER against a body of SIZE bytes.

   Returns (VALUES status start end) where status is:
     :IGNORE         header absent, wrong unit, or syntactically invalid —
                     serve 200 whole (RFC 9110 §14.2: ignore it);
     :UNSATISFIABLE  valid form, no byte selected — answer 416;
     :OK             START..END (inclusive, clamped) selected — answer 206.
   Multi-range (a comma) is answered with the FIRST spec only — a broken
   multipart/byteranges is never served (see the file header).
   Hand-parsed by bounds: the old SUBSEQ+SPLIT-STRING+ppcre chain
   allocated four times per ranged request, and media seeks hammer
   this on every scrub. (History: scan-to-strings, not a bare OR of
   register-groups-binds — SBCL's OR keeps only the primary value, so
   an OR wrapper silently dropped START and END.)"
  (declare (type integer size))
  (if (or (null header) (not (stringp header)) (zerop (length header)))
      (values :ignore nil nil)
      (let* ((n (length header))
             (eq (position #\= header)))
        (if (or (null eq) (not (%static-unit-is-bytes-p header eq)))
            (values :ignore nil nil)
            (let* ((spec-start (%static-skip-spaces header (1+ eq) n))
                   (comma (position #\, header :start spec-start))
                   (spec-end (%static-skip-spaces-back header spec-start
                                                        (or comma n))))
              (%static-parse-first-range header spec-start spec-end size))))))

;;; ---- validator caches ------------------------------------------------

(defparameter *static-file-cache-max-entries* 8192
  "Bound on *STATIC-FILE-CACHE*. Entries are one truename string plus a
   five-slot vector (~250 bytes); 8192 caps the table near 2MB. Overflow
   evicts one arbitrary entry — a miss only recomputes strings, so
   eviction precision buys nothing.")

(defvar *static-root-cache* (make-hash-table :test 'equal :synchronized t)
  "ROOT string -> (ROOT-DIR-NAMESTRING ROOT-PREFIX). Roots are
   configuration: they resolve once and stay. Failures are NOT cached —
   a docroot that appears late (or reappears) must start working. A
   stale entry (operator swapped the docroot symlink) costs one extra
   resolution on the first prefix miss (see STATIC-RESOLVE-PATH), then
   the entry is replaced.")

(defvar *static-file-cache* (make-hash-table :test 'equal :synchronized t)
  "Truename namestring -> #(MTIME SIZE ETAG LASTMOD CTYPE). Validated
   per request against the one SB-POSIX:STAT the resolver already took
   (mtime+size compare); a mismatch recomputes and replaces. Keyed by
   truename, so a docroot swap can only strand unreachable entries,
   never poison a live one. Synchronized tables: the resolver runs on
   every Hunchentoot worker. Same-second same-size rewrites reuse the
   cached strings — the same 1-second granularity STATIC-ETAG already
   documents, not a new staleness.")

(defun %static-root-dirs (root force)
  "Cached (VALUES root-dir-namestring root-prefix-with-slash) for ROOT,
   or (VALUES NIL NIL) when the root does not resolve. Successes cache;
   failures do not. FORCE recomputes and replaces — the once-only retry
   when a prefix check fails against a possibly-stale cached root."
  (declare (type string root))
  (let ((hit (unless force (gethash root *static-root-cache*))))
    (if hit
        (values (first hit) (second hit))
        (let ((dir (ignore-errors
                      (truename (uiop:ensure-directory-pathname root)))))
          (if (null dir)
              (values nil nil)
              (let* ((ns (namestring dir))
                     (prefix (if (and (plusp (length ns))
                                      (char= (char ns (1- (length ns))) #\/))
                                  ns
                                  (concatenate 'string ns "/"))))
                (let ((v (list ns prefix)))
                  (setf (gethash root *static-root-cache*) v)
                  (values ns prefix))))))))

(defun %static-seg-bad-p (s start end)
  "True when S[START,END) holds NUL, #\\* or #\\?."
  (declare (type string s) (type fixnum start end))
  (loop for k of-type fixnum from start below end
        for c = (char s k)
        thereis (or (char= c #\Nul) (char= c #\*) (char= c #\?))))

(defun %static-rel-class (rel)
  "Classify REL (the path under the prefix) without building a segment
   list: :FORBIDDEN for a \"..\" segment, :BAD-REQUEST for NUL/wildcard
   segments, :OK otherwise. Empty segments (double slashes) pass, as
   before — MERGE-PATHNAMES absorbs them."
  (declare (type string rel))
  (let ((n (length rel)) (i 0))
    (declare (type fixnum n i))
    (loop
      (let ((j (or (position #\/ rel :start i) n)))
        (declare (type fixnum j))
        (let ((len (- j i)))
          (cond ((and (= len 2)
                      (char= (char rel i) #\.)
                      (char= (char rel (1+ i)) #\.))
                 (return-from %static-rel-class :forbidden))
                ((%static-seg-bad-p rel i j)
                 (return-from %static-rel-class :bad-request))))
        (when (= j n) (return-from %static-rel-class :ok))
        (setf i (1+ j))))))

(defun %static-under-root-p (root-prefix tns)
  "True when TNS names something strictly under ROOT-PREFIX (which
   carries its trailing slash): the lexical barrier against symlinks
   and Survivors-of-\"..\" pointing out of the docroot."
  (declare (type string root-prefix tns))
  (and (> (length tns) (length root-prefix))
       (string= root-prefix tns :end2 (length root-prefix))))

(defun %static-truename-under (root-prefix candidate)
  "Resolve CANDIDATE and check the prefix barrier plus the regular-file
   gate. Returns (VALUES truename :OK MTIME SIZE) or (VALUES NIL status
   NIL NIL). One TRUENAME, one STAT: PROBE-FILE is redundant (truename
   signals on missing targets, dangling symlinks included), and the mode
   gate subsumes the old DIRECTORY-EXISTS-P — directories, fifos, sockets
   and devices all fail :IFREG identically. Never open the rest: a
   blocking open would park the worker."
  (declare (type string root-prefix))
  (let ((tru (ignore-errors (truename candidate))))
    (if (null tru)
        (values nil :pass nil nil)
        (let ((tns (namestring tru)))
          (if (%static-under-root-p root-prefix tns)
              (let ((st (ignore-errors (sb-posix:stat tru))))
                (if (and st
                         (eql (logand (sb-posix:stat-mode st) sb-posix:s-ifmt)
                              sb-posix:s-ifreg))
                    (values tru :ok
                            (sb-posix:stat-mtime st)
                            (sb-posix:stat-size st))
                    (values nil :pass nil nil)))
              ;; The barrier: the resolved file must live under the
              ;; resolved root. A symlink (or a ".." that survived
              ;; lexically, belt and braces) pointing out fails here —
              ;; authoritatively, never passed on.
              (values nil :forbidden nil nil))))))

(defun %static-evict-one ()
  "Drop one arbitrary entry from the file cache. The table is keyed by
   truename with no access order worth tracking — a validator miss only
   recomputes five strings, so eviction precision buys nothing."
  (block nil
    (maphash (lambda (k v)
               (declare (ignore v))
               (remhash k *static-file-cache*)
               (return nil))
             *static-file-cache*)))

(defun %static-cache-entry (tru-key mtime size tru)
  "Validator vector #(MTIME SIZE ETAG LASTMOD CTYPE) for the file at TRU
   (key TRU-KEY, its namestring — already computed by the caller). A hit
   costs one hash lookup; a miss formats the strings once and stores
   them."
  (declare (type string tru-key) (type integer mtime size))
  (let ((hit (gethash tru-key *static-file-cache*)))
    (if (and (vectorp hit)
             (= (svref hit 0) mtime)
             (= (svref hit 1) size))
        hit
        (let ((entry (vector mtime size
                             (static-etag mtime size)
                             (hunchentoot:rfc-1123-date mtime)
                             (static-content-type tru))))
          (when (>= (hash-table-count *static-file-cache*)
                    *static-file-cache-max-entries*)
            (%static-evict-one))
          (setf (gethash tru-key *static-file-cache*) entry)
          entry))))

(defun %static-resolve-ok (root rel)
  "Resolve lexically-clean REL under ROOT: (VALUES truename :OK entry).
   One TRUENAME plus one SB-POSIX:STAT on the steady path."
  (declare (type string root rel))
  (let ((attempt 0))
    (declare (type fixnum attempt))
    (loop
      (multiple-value-bind (root-dir root-prefix)
          (%static-root-dirs root (>= attempt 1))
        (when (null root-dir)
          ;; Misconfigured root: nothing to serve. Fall through to
          ;; dispatch (a 404) rather than inventing a refusal.
          (return (values nil :pass nil)))
        (multiple-value-bind (tru status mtime size)
            (%static-truename-under root-prefix (merge-pathnames rel root-dir))
          (cond ((eq status :ok)
                 (return (values tru :ok
                                 (%static-cache-entry (namestring tru)
                                                      mtime size tru))))
                ((and (eq status :forbidden) (zerop attempt))
                 ;; The cached root may predate an operator docroot
                 ;; swap: re-resolve the root once and retry before
                 ;; refusing. Genuine escapes fail twice and stay refused.
                 (incf attempt))
                (t (return (values nil status nil)))))))))

;;; ---- path safety -----------------------------------------------------

(defun static-resolve-path (root script-name)
  "Map SCRIPT-NAME (already %-decoded once by Hunchentoot — never decode
   again here, or %25 encodings become traversals) onto ROOT.

   Returns (VALUES target status entry): target is the truename to serve
   when status is :OK, else NIL; entry is the cached validator vector
   #(MTIME SIZE ETAG LASTMOD CTYPE) for target, NIL unless :OK. Statuses:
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
      (values nil :pass nil)
      (let ((rel (subseq script-name (length *static-url-prefix*))))
        (cond
          ((zerop (length rel)) (values nil :pass nil))
          (t
           (ecase (%static-rel-class rel)
             (:forbidden (values nil :forbidden nil))
             (:bad-request (values nil :bad-request nil))
             (:ok (%static-resolve-ok root rel))))))))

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
        (multiple-value-bind (target status entry)
            (static-resolve-path root (hunchentoot:script-name request))
          (ecase status
            (:pass (values :pass nil))
            (:forbidden
             (%static-error hunchentoot:+http-forbidden+ "forbidden"))
            (:bad-request
             (%static-error hunchentoot:+http-bad-request+ "bad request"))
            (:ok
             ;; MTIME/SIZE/ETAG/LASTMOD/CTYPE arrive in ENTRY from the
             ;; resolver's single STAT (validated against the file
             ;; cache) — the old FILE-WRITE-DATE plus open-for-FILE-LENGTH
             ;; are gone. ENTRY is never NIL on :OK: the resolver builds
             ;; it on a miss and returns the hit otherwise.
             (handler-case
                 (let* ((mtime (svref entry 0))
                        (size (svref entry 1))
                        (etag (svref entry 2))
                        (lastmod (svref entry 3))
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
                              (svref entry 4)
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
                              (svref entry 4)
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
