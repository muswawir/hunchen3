(in-package :hunchen3)

(defun test-h2-get (host port path)
  (let* ((sock (usocket:socket-connect host port :element-type '(unsigned-byte 8)))
         (stream (usocket:socket-stream sock)))
    (unwind-protect
         (progn
           (write-sequence +client-preface+ stream)
           (write-frame (settings-frame nil) stream)
           (finish-output stream)
           (format t "sent preface+settings~%")
           (loop for i from 1 to 2 do
             (let ((f (read-frame stream)))
               (format t "got type=~a flags=~a sid=~a len=~a~%"
                       (frame-type f) (frame-flags f)
                       (frame-stream-id f) (length (frame-payload f)))))
           (let ((block (hpack-encode
                         (list (cons ":method" "GET") (cons ":path" path)
                               (cons ":scheme" "http")
                               (cons ":authority"
                                     (format nil "~a:~a" host port))))))
             (write-frame (make-frame :type +frame-headers+
                                      :flags (logior +flag-end-headers+
                                                     +flag-end-stream+)
                                      :stream-id 1 :payload block)
                          stream)
             (finish-output stream)
             (format t "sent headers (~a bytes block)~%" (length block)))
           (loop for i from 1 to 4 do
             (let ((f (read-frame stream)))
               (format t "resp type=~a flags=~a sid=~a len=~a~%"
                       (frame-type f) (frame-flags f)
                       (frame-stream-id f) (length (frame-payload f)))
               (when (= (frame-type f) +frame-headers+)
                 (format t "  headers: ~a~%"
                         (hpack-decode (frame-payload f))))
               (when (= (frame-type f) +frame-data+)
                 (format t "  data: ~a~%"
                         (flexi-streams:octets-to-string
                          (frame-payload f) :external-format :latin-1))))))
      (ignore-errors (usocket:socket-close sock)))))
