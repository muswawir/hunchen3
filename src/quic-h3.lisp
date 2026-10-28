;;; quic-h3.lisp — HTTP/3 over the real QUIC session.
;;;
;;; A thin adapter: QUIC-H3-TRANSPORT implements the transport-*
;;; generic protocol from h3.lisp on top of a ready QUIC connection,
;;; so H3-SERVE-TRANSPORT and H3-CLIENT-GET run unmodified over real
;;; UDP/QUIC. Stream direction arguments are ignored: QUIC streams
;;; are natively bidirectional.
(in-package #:hunchen3)

(defclass quic-h3-transport ()
  ((conn :initarg :conn :reader qh-conn))
  (:documentation "H3 transport over one ready QUIC connection."))

(defmethod transport-open-stream ((transport quic-h3-transport))
  (quic-open-stream (qh-conn transport)))

(defmethod transport-send ((transport quic-h3-transport) stream-id bytes
                           &key end (direction :c2s))
  (declare (ignore direction))
  (quic-send-stream (qh-conn transport) stream-id bytes :end end))

(defmethod transport-accept ((transport quic-h3-transport))
  (quic-accept-stream (qh-conn transport)))

(defmethod transport-recv ((transport quic-h3-transport) stream-id
                           &key (direction :c2s))
  (declare (ignore direction))
  (quic-read-stream (qh-conn transport) stream-id))

(defun quic-addr-string (host port)
  "Normalize a usocket peer (string or octet vector) for display."
  (format nil "~a:~a"
          (if (stringp host)
              host
              (format nil "~{~a~^.~}" (coerce host 'list)))
          port))

(defun quic-addr-list (host port)
  "(host port) list for Hunchentoot's ACCEPTOR-MAKE-REQUEST, which
   does (VALUES-LIST remote). Host is a dotted string."
  (list (if (stringp host)
            host
            (format nil "~{~a~^.~}" (coerce host 'list)))
        port))

(defun serve-h3-quic (acceptor listener &key count)
  "Accept QUIC conns from LISTENER and serve H3 on each through
   ACCEPTOR's Hunchentoot pipeline. COUNT limits accepted conns
   (nil = forever). Each conn gets a serving thread. An accept timeout
   is not a conn: the loop waits again (QUIC-ACCEPT blocks on a condition
   variable QUIC-LISTENER-CLOSE wakes, so retrying neither spins nor
   delays teardown). A closed listener ends the loop quietly."
  (let ((n 0))
    (loop
      (when (and count (>= n count)) (return))
      (handler-case
          (let ((conn (quic-accept listener)))
            (incf n)
            (let ((tr (make-instance 'quic-h3-transport :conn conn)))
              (bt:make-thread
               (lambda ()
                 (h3-serve-transport
                  acceptor tr
                  :remote (quic-addr-list (quic-conn-peer-host conn)
                                            (quic-conn-peer-port conn))
                  :local (quic-addr-list (quic-listener-host listener)
                                           (quic-listener-port listener))))
               :name "hunchen3/h3-quic")))
        (quic-conn-error (e)
          (cond ((quic-listener-closed listener)
                 (return))
                ((string= (quic-conn-detail e) "accept timed out"))
                (t (error e))))))))

(defun h3-quic-get (conn authority path &key (scheme "https"))
  "One-shot H3 GET over ready QUIC CONN. Returns (status headers body)."
  (h3-client-get (make-instance 'quic-h3-transport :conn conn)
                 authority path :scheme scheme))
