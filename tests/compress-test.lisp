;;; compress-test.lisp — gzip at the edge, measured on the wire.
;;;
;;; nginx compiled every response (`gzip on;` is its default), so an
;;; in-process edge without compression is a bandwidth regression, not a
;;; neutral change. This suite drives a real acceptor and checks the three
;;; things that can go wrong:
;;;
;;;   * the body does not actually round-trip through gzip;
;;;   * a client that did not ask (or asked with q=0) receives gzip anyway;
;;;   * a stream (text/event-stream) is buffered by the filter, which is the
;;;     one thing compression must never do.
(in-package #:hunchen3)

(fiveam:def-suite :hunchen3-compress
    :description "gzip response compression at the edge.")

(fiveam:in-suite :hunchen3-compress)

(defparameter *compress-port* nil
  "OS-assigned port; a fixed one cannot be reused across tests in one image.")

(defparameter *compress-payload*
  (with-output-to-string (s)
    (loop repeat 400 do (write-string "<p>the quick brown fox jumps</p>" s)))
  "About 12 KB of highly compressible HTML.")

(defparameter *compress-small* "small")

(defparameter *compress-unicode-payload*
  (let ((unit (concatenate 'string
                           "caf" (string (code-char #xE9))
                           " it" (string (code-char #x2019))
                           "s done " (string (code-char #x2014))
                           " naive" (string #\Newline))))
    (with-output-to-string (s)
      (loop repeat 60 do (write-string unit s))))
  "Over 1024 bytes of JSON-shaped text with non-ASCII characters
   (U+2019, U+00E9, em dash) so a latin-1 fold would corrupt it.")

(hunchentoot:define-easy-handler (compress-big :uri "/big") ()
  (setf (hunchentoot:content-type*) "text/html; charset=utf-8")
  *compress-payload*)

(hunchentoot:define-easy-handler (compress-tiny :uri "/tiny") ()
  (setf (hunchentoot:content-type*) "text/html; charset=utf-8")
  *compress-small*)

(hunchentoot:define-easy-handler (compress-unicode :uri "/unicode") ()
  (setf (hunchentoot:content-type*) "application/json; charset=utf-8")
  *compress-unicode-payload*)

(hunchentoot:define-easy-handler (compress-stream :uri "/stream") ()
  ;; A handler that writes its own output and returns NIL — the shape every
  ;; SSE endpoint has (SEND-HEADERS then write, exactly as Deepreed's
  ;; chat stream does). *HEADERS-SENT* is true, so the filter must not touch
  ;; it: compressing a stream means buffering it.
  (setf (hunchentoot:content-type*) "text/event-stream")
  ;; The stream SEND-HEADERS returns is BINARY (a chunked IO stream), so a
  ;; frame is octets — a WRITE-STRING there signals "no applicable method"
  ;; and the response goes out empty with a 200. Deepreed writes SSE through
  ;; SESS-STREAM-BYTES for the same reason.
  (let ((bin (hunchentoot:send-headers)))
    (write-sequence (flexi-streams:string-to-octets
                     (format nil "data: one~C~C" #\Newline #\Newline)
                     :external-format :utf-8)
                    bin)
    (finish-output bin))
  nil)

(defun %c-req (path &key (accept "gzip"))
  "Whole raw request bytes for GET PATH."
  (with-output-to-string (s)
    (format s "GET ~a HTTP/1.1~C~CHost: 127.0.0.1~C~C" path #\Return #\Newline
            #\Return #\Newline)
    (when accept
      (format s "Accept-Encoding: ~a~C~C" accept #\Return #\Newline))
    (format s "Connection: close~C~C~C~C" #\Return #\Newline #\Return #\Newline)))

(defun %c-exchange (raw &key (timeout 5))
  "Send RAW; return (values header-text body-octets)."
  (let* ((sock (usocket:socket-connect "127.0.0.1" *compress-port*
                                       :element-type '(unsigned-byte 8)))
         (all (make-array 0 :element-type '(unsigned-byte 8)
                            :adjustable t :fill-pointer 0)))
    (unwind-protect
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
                   (vector-push-extend b all)))))
           (let* ((sep (search (make-array 4 :element-type '(unsigned-byte 8)
                                             :initial-contents
                                             (map 'list #'char-code
                                                  (list #\Return #\Newline
                                                        #\Return #\Newline)))
                               all))
                  (head (if sep
                            (map 'string #'code-char (subseq all 0 sep))
                            (map 'string #'code-char all)))
                  (body (if sep (subseq all (+ sep 4)) (make-array 0
                                                                  :element-type
                                                                  '(unsigned-byte 8)))))
             (values head body)))
      (ignore-errors (usocket:socket-close sock)))))

(defun %c-header (head name)
  (let ((needle (concatenate 'string name ":")))
    (loop for line in (uiop:split-string head :separator (list #\Newline))
          for trimmed = (string-trim '(#\Return #\Space) line)
          when (and (>= (length trimmed) (length needle))
                    (string-equal needle (subseq trimmed 0 (length needle))))
            return (string-trim '(#\Space) (subseq trimmed (1+ (length needle)))))))

(defmacro %with-acceptor ((acc) &body body)
  `(let ((,acc (make-instance 'hunchen3-server-acceptor :port 0)))
     (limits-configure :enabled t :max-connections 100 :max-per-ip 0
                       :loopback-exempt t :first-byte-timeout 5 :head-timeout 10)
     (limits-reset)
     (hunchentoot:start ,acc)
     (setf *compress-port* (hunchentoot:acceptor-port ,acc))
     (unwind-protect (progn ,@body)
       (ignore-errors (hunchentoot:stop ,acc)))))

;;; ---- pure decisions --------------------------------------------------

(fiveam:test compress-accept-encoding-decisions
  (fiveam:is (accept-gzip-p "gzip, deflate, br"))
  (fiveam:is (accept-gzip-p "gzip;q=0.5") "a fractional qvalue is still a yes")
  (fiveam:is (accept-gzip-p "x-gzip"))
  (fiveam:is (not (accept-gzip-p "gzip;q=0")) "an explicit refusal is honoured")
  (fiveam:is (not (accept-gzip-p "deflate, br")))
  (fiveam:is (not (accept-gzip-p nil))))

(fiveam:test compress-type-decisions
  (fiveam:is (gzip-type-eligible-p "text/html; charset=utf-8"))
  (fiveam:is (gzip-type-eligible-p "application/json"))
  (fiveam:is (gzip-type-eligible-p "image/svg+xml"))
  (fiveam:is (not (gzip-type-eligible-p "text/event-stream")))
  (fiveam:is (not (gzip-type-eligible-p "image/png")))
  (fiveam:is (not (gzip-type-eligible-p "font/woff2"))))

(fiveam:test compress-round-trip
  (let* ((raw (flexi-streams:string-to-octets *compress-payload*
                                             :external-format :utf-8))
         (packed (gzip-octets raw)))
    (fiveam:is (< (length packed) (length raw)))
    (fiveam:is (= 31 (aref packed 0)))
    (fiveam:is (= 139 (aref packed 1)))
    (fiveam:is (equalp raw (chipz:decompress nil 'chipz:gzip packed)))))

;;; ---- on the wire -----------------------------------------------------

(fiveam:test compress-body-octets-encodes-string-as-utf-8
  "A string body compresses as its UTF-8 bytes: a latin-1 fold would turn
   U+2019 into \"?\" and leave U+00E9 as a lone invalid byte."
  (let ((s (concatenate 'string "a" (string (code-char #x2019))
                         (string (code-char #xE9))
                         (string (code-char #x2014)))))
    (fiveam:is (equalp (body-octets s)
                        (flexi-streams:string-to-octets s :external-format :utf-8)))))

(fiveam:test compress-serves-gzip-when-asked
  "The body comes back compressed AND identical after inflating."
  (%with-acceptor (acc)
    (multiple-value-bind (head body) (%c-exchange (%c-req "/big"))
      (fiveam:is (string= "gzip" (%c-header head "Content-Encoding")))
      (fiveam:is (string= "Accept-Encoding" (%c-header head "Vary")))
      (fiveam:is (< (length body) (length *compress-payload*)))
      (fiveam:is (equalp (chipz:decompress nil 'chipz:gzip body)
                         (flexi-streams:string-to-octets
                          *compress-payload* :external-format :utf-8))))))

(fiveam:test compress-unicode-survives-gzip
  "Non-ASCII text comes back byte-identical after inflating: the octets
   gzip compresses are the UTF-8 encoding of the string."
  (fiveam:is (> (length (flexi-streams:string-to-octets
                          *compress-unicode-payload* :external-format :utf-8))
                 *gzip-min-bytes*))
  (%with-acceptor (acc)
    (multiple-value-bind (head body) (%c-exchange (%c-req "/unicode"))
      (fiveam:is (string= "gzip" (%c-header head "Content-Encoding")))
      (fiveam:is (equalp (chipz:decompress nil 'chipz:gzip body)
                         (flexi-streams:string-to-octets
                          *compress-unicode-payload* :external-format :utf-8))))))

(fiveam:test compress-plain-when-not-asked
  (%with-acceptor (acc)
    (multiple-value-bind (head body) (%c-exchange (%c-req "/big" :accept nil))
      (fiveam:is (null (%c-header head "Content-Encoding")))
      (fiveam:is (search "the quick brown fox" (map 'string #'code-char body))))))

(fiveam:test compress-plain-when-refused
  "q=0 is a refusal, not a preference."
  (%with-acceptor (acc)
    (multiple-value-bind (head body) (%c-exchange (%c-req "/big" :accept "gzip;q=0"))
      (fiveam:is (null (%c-header head "Content-Encoding")))
      (fiveam:is (plusp (length body))))))

(fiveam:test compress-small-body-left-alone
  "Below the threshold the wrapper costs more than it saves."
  (%with-acceptor (acc)
    (multiple-value-bind (head body) (%c-exchange (%c-req "/tiny"))
      (fiveam:is (null (%c-header head "Content-Encoding")))
      (fiveam:is (string= "small" (map 'string #'code-char body))))))

(fiveam:test compress-stream-never-buffered
  "text/event-stream is written by the handler and must not be compressed."
  (%with-acceptor (acc)
    (multiple-value-bind (head body) (%c-exchange (%c-req "/stream"))
      (fiveam:is (null (%c-header head "Content-Encoding")))
      (fiveam:is (search "data: one" (map 'string #'code-char body))))))
