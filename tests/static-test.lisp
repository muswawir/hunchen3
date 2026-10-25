;;;; static-test.lisp — static file serving (todo.txt item 5).
;;;;
;;;; Two halves:
;;;;   * unit tests for the decision logic — validators, Range parsing, and
;;;;     the traversal barrier. These are the security surface; a wrong
;;;;     answer here is the whole feature's risk.
;;;;   * a LIVE exchange over a real socket against a real Hunchentoot
;;;;     acceptor, so 200/206/304/416/HEAD/403 are verified on the wire and
;;;;     not merely inferred from the helpers.
;;;;
;;;; The acceptor below is a minimal `easy-acceptor` that routes every request
;;;; through STATIC-APPLY-REQUEST. That is deliberate: driving the whole edge
;;;; would need certs and Host routing, and the thing under test is the static
;;;; responder, not the edge's site lookup.

(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-static
    :description "Static files: validators, ranges, traversal barrier, wire.")

(fiveam:in-suite :hunchen3-static)

;;; ---- fixtures ---------------------------------------------------------

(defun %s-body (string)
  (flexi-streams:string-to-octets string :external-format :utf-8))

(defun %s-sha (octets)
  (ironclad:byte-array-to-hex-string
   (ironclad:digest-sequence :sha256 octets)))

(defparameter *s-dir* nil)
(defparameter *s-site* nil)

(defun %s-write (name content)
  (let ((path (merge-pathnames name (uiop:ensure-directory-pathname *s-dir*))))
    (with-open-file (out path :direction :output :if-exists :supersede
                              :element-type '(unsigned-byte 8))
      (write-sequence (%s-body content) out))
    path))

(defmacro %s-fixture (&body body)
  "Bind *S-DIR* for the test thread and set *S-SITE* GLOBALLY: the live
   exchange runs in Hunchentoot's worker thread, which cannot see a dynamic
   binding established here."
  `(let ((*s-dir* (uiop:ensure-directory-pathname
                   (format nil "/tmp/hunchen3-static-test-~a/"
                           (random 1000000)))))
     (setf *s-site* nil)
     (ensure-directories-exist (merge-pathnames "hello.txt" *s-dir*))
     (unwind-protect
          (progn ,@body)
       (setf *s-site* nil)
       (ignore-errors (uiop:delete-directory-tree *s-dir* :validate t)))))

(defun %s-site (&key (cache "public, max-age=60"))
  (setf *s-site* (make-edge-site :hostname "static.test"
                                 :static-enabled t
                                 :static-root (namestring *s-dir*)
                                 :static-cache-control cache)))

;;; ---- live exchange ----------------------------------------------------

(defclass static-test-acceptor (hunchentoot:easy-acceptor) ())

(defmethod hunchentoot:acceptor-dispatch-request
    ((acceptor static-test-acceptor) request)
  (multiple-value-bind (verdict body)
      (static-apply-request *s-site* request)
    (if (eq verdict :served)
        body
        (call-next-method))))

(defun %s-free-port ()
  (let ((s (usocket:socket-listen "127.0.0.1" 0 :reuse-address t)))
    (unwind-protect (usocket:get-local-port s)
      (usocket:socket-close s))))

(defmacro %s-with-acceptor ((var &key (enable t)) &body body)
  "Start a static-serving acceptor on an ephemeral port; bind VAR to it."
  `(let* ((port (%s-free-port))
          (,var (make-instance 'static-test-acceptor
                               :port port :address "127.0.0.1")))
     (hunchentoot:start ,var)
     (unwind-protect (progn ,@body)
       (hunchentoot:stop ,var))))

(defun %s-exchange (acceptor raw &key (timeout 10))
  "Send RAW, return (values status header-alist body-octets)."
  (let* ((port (hunchentoot:acceptor-port acceptor))
         (sock (usocket:socket-connect "127.0.0.1" port
                                       :element-type '(unsigned-byte 8)
                                       :timeout timeout))
         (all (make-array 0 :element-type '(unsigned-byte 8)
                            :adjustable t :fill-pointer 0)))
    (unwind-protect
         (progn
           (write-sequence (%s-body raw) (usocket:socket-stream sock))
           (finish-output (usocket:socket-stream sock))
           (handler-case
               (loop for b = (read-byte (usocket:socket-stream sock) nil :eof)
                     until (eq b :eof)
                     do (vector-push-extend b all))
             (error () nil))
           (let* ((sep (search #(13 10 13 10) all))
                  (head (if sep (subseq all 0 sep) all))
                  (body (if sep (subseq all (+ sep 4)) (make-array 0
                                                                  :element-type
                                                                  '(unsigned-byte 8))))
                  (text (map 'string #'code-char head))
                  (lines (uiop:split-string text :separator
                                            (format nil "~C~C" #\Return #\Newline))))
             (values (parse-integer text :start 9 :junk-allowed t)
                     (loop for l in (rest lines)
                           for colon = (position #\: l)
                           when colon
                             collect (cons (string-downcase
                                            (string-trim '(#\Space) (subseq l 0 colon)))
                                           (string-trim '(#\Space #\Tab)
                                                        (subseq l (1+ colon)))))
                     (coerce body '(simple-array (unsigned-byte 8) (*))))))
      (ignore-errors (usocket:socket-close sock)))))

(defun %s-get (acceptor path &key headers method)
  (let ((raw (with-output-to-string (s)
               (format s "~a ~a HTTP/1.1~C~CHost: static.test~C~C"
                       (or method "GET") path #\Return #\Newline
                       #\Return #\Newline)
               (dolist (h headers)
                 (format s "~a: ~a~C~C" (car h) (cdr h) #\Return #\Newline))
               (format s "Connection: close~C~C~C~C"
                       #\Return #\Newline #\Return #\Newline))))
    (%s-exchange acceptor raw)))

(defun %s-header (alist name)
  (cdr (assoc name alist :test #'string=)))

;;; ---- unit: content type / etag ---------------------------------------

(fiveam:test static-content-types
  (fiveam:is (string= "text/html" (static-content-type "a.html")))
  (fiveam:is (string= "text/css" (static-content-type "A.CSS")))
  (fiveam:is (string= "image/svg+xml" (static-content-type #p"/x/y.svg")))
  (fiveam:is (string= "application/octet-stream" (static-content-type "noext")))
  (fiveam:is (string= "application/octet-stream" (static-content-type "a.unknown")))
  ;; no charset is appended: we do not know the encoding of the bytes
  (fiveam:is (not (search "charset" (static-content-type "a.html")))))

(fiveam:test static-etag-shape
  (let ((a (static-etag 1700000000 100)))
    (fiveam:is (char= #\" (char a 0)))
    (fiveam:is (char= #\" (char a (1- (length a)))))
    (fiveam:is (not (string= a (static-etag 1700000000 101))))
    (fiveam:is (not (string= a (static-etag 1700000001 100))))
    (fiveam:is (string= a (static-etag 1700000000 100)))))

;;; ---- unit: If-None-Match ---------------------------------------------

(fiveam:test if-none-match-semantics
  (let ((etag "\"abc-64\""))
    (fiveam:is (if-none-match-matches-p etag etag))
    (fiveam:is (if-none-match-matches-p "*" etag))
    (fiveam:is (if-none-match-matches-p (format nil "W/~a" etag) etag)
               "weak tag on the client side still matches")
    (fiveam:is (if-none-match-matches-p (format nil "\"zzz\", ~a" etag) etag))
    (fiveam:is (not (if-none-match-matches-p "\"zzz\"" etag)))
    (fiveam:is (not (if-none-match-matches-p "" etag)))))

;;; ---- unit: HTTP dates ------------------------------------------------

(fiveam:test http-date-formats
  (let ((t0 (encode-universal-time 0 0 12 25 10 2026 0)))
    (fiveam:is (= t0 (parse-http-date "Sun, 25 Oct 2026 12:00:00 GMT"))
               "IMF-fixdate")
    (fiveam:is (= t0 (parse-http-date "Sunday, 25-Oct-26 12:00:00 GMT"))
               "RFC 850")
    (fiveam:is (= t0 (parse-http-date "Sun Oct 25 12:00:00 2026"))
               "asctime")
    (fiveam:is (null (parse-http-date "not a date")))
    (fiveam:is (null (parse-http-date "Sun, 99 Xyz 2026 12:00:00 GMT")))
    (fiveam:is (null (parse-http-date nil)))))

;;; ---- unit: Range -----------------------------------------------------

(fiveam:test static-parse-range-table
  ;; absent / wrong unit / invalid syntax -> ignore (serve 200)
  (fiveam:is (equal '(:ignore nil nil) (multiple-value-list
                                       (static-parse-range nil 100))))
  (fiveam:is (eq :ignore (static-parse-range "items=0-1" 100)))
  (fiveam:is (eq :ignore (static-parse-range "bytes=abc" 100)))
  (fiveam:is (eq :ignore (static-parse-range "bytes=-" 100)))
  ;; closed, open-ended, suffix
  (fiveam:is (equal '(:ok 0 9) (multiple-value-list
                                (static-parse-range "bytes=0-9" 100))))
  (fiveam:is (equal '(:ok 90 99) (multiple-value-list
                                  (static-parse-range "bytes=90-" 100))))
  (fiveam:is (equal '(:ok 95 99) (multiple-value-list
                                  (static-parse-range "bytes=-5" 100))))
  ;; clamping and unsatisfiable
  (fiveam:is (equal '(:ok 0 99) (multiple-value-list
                                 (static-parse-range "bytes=0-999" 100))))
  (fiveam:is (eq :unsatisfiable (static-parse-range "bytes=100-" 100)))
  (fiveam:is (eq :unsatisfiable (static-parse-range "bytes=5-4" 100)))
  (fiveam:is (eq :unsatisfiable (static-parse-range "bytes=-0" 100)))
  (fiveam:is (eq :unsatisfiable (static-parse-range "bytes=0-" 0))
             "empty file has no satisfiable range")
  ;; suffix longer than the file selects the whole file
  (fiveam:is (equal '(:ok 0 99) (multiple-value-list
                                 (static-parse-range "bytes=-500" 100))))
  ;; multi-range: first spec only, never multipart/byteranges
  (fiveam:is (equal '(:ok 0 9) (multiple-value-list
                                (static-parse-range "bytes=0-9,20-29" 100)))))

;;; ---- unit: the traversal barrier -------------------------------------

(fiveam:test static-resolve-refuses-traversal
  (%s-fixture
   (%s-write "hello.txt" "hello")
   (%s-site)
   (labels ((resolve (name)
              (multiple-value-list (static-resolve-path
                                    (namestring *s-dir*) name))))
     (fiveam:is (eq :ok (second (resolve "/static/hello.txt"))))
     (fiveam:is (eq :forbidden (second (resolve "/static/../etc/passwd"))))
     (fiveam:is (eq :forbidden (second (resolve "/static/a/../../etc/passwd"))))
     (fiveam:is (eq :forbidden (second (resolve "/static/.."))))
     (fiveam:is (eq :bad-request (second (resolve "/static/a*b"))))
     (fiveam:is (eq :pass (second (resolve "/static/missing.txt"))))
     (fiveam:is (eq :pass (second (resolve "/static/"))))
     (fiveam:is (eq :pass (second (resolve "/other/hello.txt"))))
     ;; a directory is passed, never listed
     (ensure-directories-exist (merge-pathnames "sub/x" *s-dir*))
     (fiveam:is (eq :pass (second (resolve "/static/sub")))))))

(fiveam:test static-resolve-refuses-symlink-escape
  (%s-fixture
   (%s-site)
   (let ((outside (format nil "/tmp/hunchen3-static-outside-~a.txt"
                          (random 1000000)))
         (link (merge-pathnames "escape.txt" *s-dir*)))
     (with-open-file (o outside :direction :output :if-exists :supersede)
       (write-string "secret"))
     (unwind-protect
          (progn
            (sb-posix:symlink outside (namestring link))
            (fiveam:is (eq :forbidden
                           (second (multiple-value-list
                                    (static-resolve-path
                                     (namestring *s-dir*) "/static/escape.txt"))))
                       "a symlink pointing out of the root must be refused"))
       (ignore-errors (delete-file link))
       (ignore-errors (delete-file outside))))))

;;; ---- live: the wire --------------------------------------------------

(fiveam:test static-live-full-and-conditional
  (%s-fixture
   (let* ((content "hello static world\n")
          (expect (%s-body content)))
     (%s-write "hello.txt" content)
     (%s-site)
     (%s-with-acceptor (acc)
       ;; 200
       (multiple-value-bind (status headers body)
           (%s-get acc "/static/hello.txt")
         (fiveam:is (= 200 status))
         (fiveam:is (equalp expect body))
         (fiveam:is (string= "text/plain" (%s-header headers "content-type")))
         (fiveam:is (string= (format nil "~d" (length expect))
                             (%s-header headers "content-length")))
         (fiveam:is (string= "bytes" (%s-header headers "accept-ranges")))
         (fiveam:is (stringp (%s-header headers "etag")))
         (fiveam:is (stringp (%s-header headers "last-modified")))
         (fiveam:is (string= "public, max-age=60" (%s-header headers "cache-control")))
         ;; 304 via If-None-Match
         (let ((etag (%s-header headers "etag")))
           (multiple-value-bind (st hd bd)
               (%s-get acc "/static/hello.txt" :headers `(("If-None-Match" . ,etag)))
             (fiveam:is (= 304 st) "If-None-Match hit")
             (fiveam:is (zerop (length bd)))
             (fiveam:is (string= etag (%s-header hd "etag")))))
         ;; 304 via If-Modified-Since
         (multiple-value-bind (st hd bd)
             (%s-get acc "/static/hello.txt"
                     :headers `(("If-Modified-Since"
                                 . ,(%s-header headers "last-modified"))))
           (declare (ignore hd))
           (fiveam:is (= 304 st) "If-Modified-Since hit")
           (fiveam:is (zerop (length bd))))
         ;; If-None-Match wins: present but not matching -> serve, ignore IMS
         (multiple-value-bind (st hd bd)
             (%s-get acc "/static/hello.txt"
                     :headers `(("If-None-Match" . "\"nope\"")
                                ("If-Modified-Since"
                                 . ,(%s-header headers "last-modified"))))
           (declare (ignore hd))
           (fiveam:is (= 200 st) "non-matching INM overrides IMS")
           (fiveam:is (equalp expect bd))))))))

(fiveam:test static-live-ranges-and-head
  (%s-fixture
   (let ((content "0123456789abcdef"))
     (%s-write "hello.txt" content)
     (%s-site)
     (%s-with-acceptor (acc)
       (multiple-value-bind (st hd bd)
           (%s-get acc "/static/hello.txt" :headers '(("Range" . "bytes=0-3")))
         (fiveam:is (= 206 st))
         (fiveam:is (string= "0123" (map 'string #'code-char bd)))
         (fiveam:is (string= "bytes 0-3/16" (%s-header hd "content-range")))
         (fiveam:is (string= "4" (%s-header hd "content-length"))))
       (multiple-value-bind (st hd bd)
           (%s-get acc "/static/hello.txt" :headers '(("Range" . "bytes=10-")))
         (fiveam:is (= 206 st))
         (fiveam:is (string= "abcdef" (map 'string #'code-char bd)))
         (fiveam:is (string= "bytes 10-15/16" (%s-header hd "content-range"))))
       (multiple-value-bind (st hd bd)
           (%s-get acc "/static/hello.txt" :headers '(("Range" . "bytes=-4")))
         (fiveam:is (= 206 st))
         (fiveam:is (string= "cdef" (map 'string #'code-char bd)))
         (fiveam:is (string= "bytes 12-15/16" (%s-header hd "content-range"))))
       ;; unsatisfiable
       (multiple-value-bind (st hd bd)
           (%s-get acc "/static/hello.txt" :headers '(("Range" . "bytes=99-")))
         (declare (ignore bd))
         (fiveam:is (= 416 st))
         (fiveam:is (string= "bytes */16" (%s-header hd "content-range"))))
       ;; HEAD: headers, no body
       (multiple-value-bind (st hd bd)
           (%s-get acc "/static/hello.txt" :method "HEAD")
         (fiveam:is (= 200 st))
         (fiveam:is (string= "16" (%s-header hd "content-length")))
         (fiveam:is (zerop (length bd)) "HEAD must not write a body"))))))

(fiveam:test static-live-traversal-and-missing
  (%s-fixture
   (%s-write "hello.txt" "hello")
   (%s-site)
   (%s-with-acceptor (acc)
     (multiple-value-bind (st hd bd)
         (%s-get acc "/static/../hello.txt")
       (declare (ignore bd))
       (fiveam:is (= 403 st) "lexical traversal refused authoritatively")
       (fiveam:is (string= "text/plain; charset=utf-8"
                           (%s-header hd "content-type"))))
     ;; missing file passes through to dispatch (404), never a 403 and never 200
     (multiple-value-bind (st hd bd)
         (%s-get acc "/static/nope.txt")
       (declare (ignore hd bd))
       (fiveam:is (= 404 st))))))

(fiveam:test static-live-large-file-streams
  (%s-fixture
   (let* ((size (+ *static-chunk-bytes* 12345))
          (path (merge-pathnames "big.bin" *s-dir*))
          (payload (make-array size :element-type '(unsigned-byte 8))))
     (loop for i below size do (setf (aref payload i) (mod i 251)))
     (with-open-file (out path :direction :output :if-exists :supersede
                               :element-type '(unsigned-byte 8))
       (write-sequence payload out))
     (%s-site)
     (%s-with-acceptor (acc)
       (multiple-value-bind (st hd bd)
           (%s-get acc "/static/big.bin")
         (fiveam:is (= 200 st))
         (fiveam:is (= size (length bd)))
         (fiveam:is (string= "application/octet-stream"
                             (%s-header hd "content-type")))
         (fiveam:is (string= (%s-sha payload) (%s-sha bd))
                    "a body larger than one chunk arrives intact"))))))
