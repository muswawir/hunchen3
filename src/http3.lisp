;;; http3.lisp — HTTP/3 status, discovery, and serving (RFC 9114).
;;; Two tiers:
;;;  (a) In-image H3 over abstract transports (h3.lisp): the full
;;;      HTTP/3 framing + QPACK + Hunchentoot dispatch path runs over
;;;      any TRANSPORT (pipe-transport for tests, udp-transport for
;;;      real datagrams without session semantics). Packet protection
;;;      lives in quic.lisp (ironclad, RFC 9001 vectors).
;;;  (b) Native UDP/QUIC endpoint: quic-conn.lisp/quic-hshake.lisp run
;;;      a real RFC 9000/9001 handshake + streams over UDP, and
;;;      quic-h3.lisp adapts it to the transport protocol, so
;;;      starting an acceptor with :quic-backend serves H3 for real.
;;;      Without a backend the mixin still fails fast with
;;;      QUIC-TRANSPORT-REQUIRED instead of silently serving TCP.
(in-package #:hunchen3)

(define-condition quic-transport-required (error)
  ((detail :initarg :detail :reader quic-detail))
  (:report (lambda (c s)
             (format s "HTTP/3 needs a QUIC (UDP) transport: ~a"
                     (quic-detail c)))))

(define-condition http3-unavailable (quic-transport-required) ())

(defclass http3-acceptor-mixin ()
  ((h3-port :initarg :h3-port :reader h3-port :initform 443)
   (quic-backend :initarg :quic-backend :reader quic-backend :initform nil)
   (h3-listener :initform nil :accessor h3-listener)
   (h3-serve-thread :initform nil :accessor h3-serve-thread))
  (:documentation "HTTP/3 over real UDP/QUIC. :QUIC-BACKEND is a plist
(:rsa-key-path DER :cert-path DER [:host STRING] [:port N]); when
supplied, START binds a QUIC listener and serves H3 through this
acceptor's Hunchentoot pipeline. Without it, START still fails fast
with QUIC-TRANSPORT-REQUIRED."))

(defun quic-backend-listener (backend)
  "Start a QUIC-LISTENER from a backend plist."
  (destructuring-bind (&key rsa-key-path cert-path
                            (host "127.0.0.1") (port 4433)
                       &allow-other-keys)
      backend
    (unless (and rsa-key-path cert-path)
      (error 'quic-transport-required
             :detail "backend needs :rsa-key-path and :cert-path"))
    (quic-listen :host host :port port
                 :rsa-key (load-rsa-private-key rsa-key-path)
                 :cert-der (read-der-or-pem-file cert-path))))

(defmethod hunchentoot:start ((acceptor http3-acceptor-mixin))
  (let ((backend (quic-backend acceptor)))
    (unless backend
      (error 'quic-transport-required
             :detail "no :quic-backend; usocket/TCP cannot carry QUIC"))
    (let ((listener (quic-backend-listener backend)))
      (setf (h3-listener acceptor) listener
            (h3-serve-thread acceptor)
            (bt:make-thread (lambda () (serve-h3-quic acceptor listener))
                            :name "hunchen3/h3-quic-serve"))))
  (call-next-method))

(defmethod hunchentoot:stop ((acceptor http3-acceptor-mixin) &key soft)
  (declare (ignore soft))
  (when (h3-listener acceptor)
    (quic-listener-close (h3-listener acceptor))
    (setf (h3-listener acceptor) nil
          (h3-serve-thread acceptor) nil))
  (call-next-method))

(defun serve-h3 (acceptor transport &key count)
  "Serve HTTP/3 request streams from TRANSPORT through ACCEPTOR's
   Hunchentoot pipeline. TRANSPORT today is a PIPE-TRANSPORT (tests,
   deterministic) or any object implementing the TRANSPORT-* generic
   protocol; a real UDP/QUIC backend plugs in here. COUNT limits the
   number of accepted streams (nil = forever)."
  (h3-serve-transport acceptor transport :count count))

(defun h3-alt-svc-value (h3-port)
  (format nil "h3=\":~a\"" h3-port))
