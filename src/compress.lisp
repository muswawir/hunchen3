;;; compress.lisp — gzip response compression at the edge (nginx gap 1.13).
;;;
;;; nginx ships `gzip on;` by default, so every byte Deepreed served through
;;; it was compressed on the way out: the landing page is 163 KB of HTML and
;;; the client bundles are larger still, and gzip takes roughly four fifths of
;;; that off the wire. An in-process edge that does not compress is a
;;; five-fold bandwidth regression on the happy path, which makes this a
;;; migration requirement rather than a nicety.
;;;
;;; The seam is one function, MAYBE-GZIP, called on the body a dispatcher is
;;; about to return. Hunchentoot sends the headers AFTER the dispatcher
;;; returns (REQUEST.LISP: PROCESS-REQUEST → START-OUTPUT), so setting
;;; Content-Encoding here is still in time, and the reply's Content-Length is
;;; computed from the body it is given — no length bookkeeping on our side.
;;;
;;; Deliberately not compressed:
;;;   * anything under *GZIP-MIN-BYTES* (the gzip header alone is ~20 bytes
;;;     and a small reply only gets slower),
;;;   * text/event-stream — compressing an SSE stream means buffering it,
;;;     which defeats the streaming (this is the one place nginx needed
;;;     `proxy_buffering off`),
;;;   * images/fonts/zip: already compressed, so gzip would grow them,
;;;   * HEAD, 1xx/204/304, and any reply that already carries
;;;     Content-Encoding,
;;;   * a body that is not a string or an octet vector (a function or a
;;;     stream is being written by the handler itself).
(in-package #:hunchen3)

(defparameter *gzip-min-bytes* 1024
  "Smallest body worth compressing. Below this the gzip wrapper costs more
   than it saves (measured: a 900-byte JSON reply grows).")

(defparameter *gzip-types*
  '("text/"
    "application/javascript"
    "application/x-javascript"
    "application/json"
    "application/xml"
    "application/xhtml+xml"
    "image/svg+xml"
    "application/wasm"
    "application/manifest+json")
  "Content types worth compressing, matched as prefixes. Anything not
   listed (images, fonts, zip) is already compressed or would grow.")

(defparameter *gzip-never-types*
  '("text/event-stream")
  "Types that must stream: compressing these would buffer the response,
   which is exactly what streaming exists to avoid.")

(defun gzip-type-eligible-p (content-type)
  "True when CONTENT-TYPE may be compressed. NIL/NONE-type text is allowed:
   Hunchentoot's default is text/html."
  (let ((ct (string-downcase (or content-type "text/html"))))
    (and (notany (lambda (never) (search never ct :test #'char-equal))
                 *gzip-never-types*)
         (some (lambda (prefix) (eql 0 (search prefix ct :test #'char-equal)))
               *gzip-types*))))

(defun accept-gzip-p (accept-encoding)
  "True when the client's Accept-Encoding admits gzip with q > 0.
   `gzip;q=0` is an explicit refusal and must be honoured; `*` alone is not
   read as a promise of gzip support (curl and browsers both name it)."
  (when (and accept-encoding (stringp accept-encoding))
    (loop for part in (uiop:split-string accept-encoding :separator ",")
          for token = (string-trim '(#\Space #\Tab #\Return #\Newline) part)
          for semi = (position #\; token)
          for name = (string-downcase (if semi (subseq token 0 semi) token))
          when (member name '("gzip" "x-gzip") :test #'string=)
            do (return
                 (let* ((params (if semi (subseq token (1+ semi)) ""))
                        (q-at (search "q=" params :test #'char-equal)))
                   (if q-at
                       (q-positive-p (subseq params (+ q-at 2)))
                       t))))))

(defun q-positive-p (q-string)
  "True when a qvalue string is above zero. Parsed by inspection rather than
   by reading a number: `q=0.5` is the common case and PARSE-INTEGER stops at
   the dot (measured: it read 0.5 as 0 and refused a client that had asked
   for gzip). Any non-zero digit means a positive qvalue, which is exactly
   what matters here."
  (and (stringp q-string)
       (some (lambda (ch) (and (digit-char-p ch) (not (eql ch #\0))))
             q-string)))

(defun gzip-octets (octets)
  "OCTETS as one gzip member (RFC 1952), via salza2."
  (declare (type (vector (unsigned-byte 8)) octets))
  (salza2:compress-data octets 'salza2:gzip-compressor))

(defun body-octets (body)
  "BODY as an octet vector when it is one of the two shapes worth
   compressing, else NIL. A string is encoded with what Hunchentoot would
   have used for it: the reply's external format, latin-1 by default —
   Deepreed already serves UTF-8 bytes through latin-1 flexi streams, and
   re-encoding here would double-encode every non-ASCII character."
  (etypecase body
    ((vector (unsigned-byte 8)) body)
    (string
     (let ((out (make-array (length body) :element-type '(unsigned-byte 8))))
       (loop for ch across body
             for i from 0
             do (setf (aref out i)
                      (let ((code (char-code ch)))
                        (if (< code 256) code (char-code #\?)))))
       out))
    (t nil)))

(defun maybe-gzip (request body)
  "Return BODY, gzip-compressed and marked as such when every condition for
   it holds; otherwise BODY untouched. BODY may be NIL (a handler that wrote
   its own output), a function, a string or an octet vector."
  (if (or (null body)
          (not (or (stringp body)
                   (typep body '(vector (unsigned-byte 8)))))
          (eq (hunchentoot:request-method request) :head)
          (not (<= 200 (hunchentoot:return-code hunchentoot:*reply*) 299))
          ;; A partial body under a Content-Range is identity bytes with
          ;; positions attached: compressing it while keeping the range
          ;; headers corrupts it. Static 206s never reach here anyway (the
          ;; :SERVED edge path bypasses this filter and streams NIL), but
          ;; any future 206 with a materialised body must not be encoded.
          (eql (hunchentoot:return-code hunchentoot:*reply*)
               hunchentoot:+http-partial-content+)
          (hunchentoot:header-out :content-range)
          (hunchentoot:header-out :content-encoding)
          (not (accept-gzip-p (hunchentoot:header-in* :accept-encoding request)))
          (not (gzip-type-eligible-p (hunchentoot:header-out :content-type))))
      body
      (let* ((raw (body-octets body))
             (len (and raw (length raw))))
        (if (or (null raw) (< len *gzip-min-bytes*))
            body
            (let ((packed (gzip-octets raw)))
              ;; Only keep it when compression actually paid for itself;
              ;; incompressible input (base64 of a zip) can grow.
              (if (>= (length packed) len)
                  body
                  (progn
                    (setf (hunchentoot:header-out :content-encoding) "gzip")
                    (setf (hunchentoot:header-out :vary) "Accept-Encoding")
                    packed)))))))
