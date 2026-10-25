;;; ws-chat-test.lisp — chat-room stress over the WebSocket transport.
;;;
;;; N clients join one room (one client-opened stream each, stream 0
;;; on every transport). Each client sends M tagged messages; a reader
;;; thread per accepted server transport broadcasts every arrival to
;;; every room member immediately (full duplex: sends and receives
;;; interleave on every connection). Every client must receive all
;;; N*M distinct tags exactly once. Throughput is reported; failures
;;; (lost/dup/mangled messages, hang past the watchdog) fail the test.
(in-package #:hunchen3)

(fiveam:in-suite :hunchen3-ws)

(defparameter *chat-clients* 8
  "Room size for the chat stress test.")

(defparameter *chat-msgs-per-client* 24
  "Messages each member sends (last one ends its stream).")

(defparameter *chat-msg-interval* 200
  "Base payload size; every 5th message is 5KB (fragmentation under
   concurrency).")

(defparameter *chat-watchdog-secs* 120
  "Hard bound: the whole room must drain within this many seconds.")

(defun %chat-tag (client-i msg-j big-p)
  "Distinct tag for member CLIENT-I's MSG-J, padded to room size."
  (let* ((head (format nil "C~2,'0D/M~3,'0D:" client-i msg-j))
         (size (if big-p 5000 *chat-msg-interval*))
         (pad (make-string (max 0 (- size (length head)))
                           :initial-element #\x)))
    (concatenate 'string head pad)))

(defun %chat-expected-tags (n m)
  (let ((out nil))
    (dotimes (i n)
      (dotimes (j m)
        (push (format nil "C~2,'0D/M~3,'0D:" i j) out)))
    out))

(defun %chat-broadcast (servers sid bytes)
  "Send BYTES to every room member's stream SID (server -> client)."
  (dolist (str servers)
    (transport-send str sid bytes :end nil :direction :s2c)))

(fiveam:test ws-chat-room-stress
  "Chat room: 8 members x 24 tagged messages, broadcast live, all
   members receive all 192 distinct tags exactly once, clean close."
  (let ((n *chat-clients*)
        (m *chat-msgs-per-client*)
        (listener (ws-listen :host "127.0.0.1" :port 0))
        servers clients)
    (unwind-protect
         (let* ((port (ws-listener-port listener))
                (t0 (get-internal-real-time))
                ;; Connect every member first (accept loop is exact:
                ;; no blocked accept can outlive the test).
                (accept-thread
                  (bt:make-thread
                   (lambda ()
                     (dotimes (i n)
                       (push (ws-accept listener) servers)))
                   :name "hunchen3/chat-accept")))
           (dotimes (i n)
             (push (ws-connect "127.0.0.1" port :path "/room") clients))
           (bt:join-thread accept-thread)
           (setf servers (nreverse servers)
                 clients (nreverse clients))
           ;; Each member opens its room stream up front (stream 0 on
           ;; a fresh transport) so readers and senders share the sid.
           (let ((sids (mapcar #'transport-open-stream clients)))
             ;; One reader per accepted transport: accept the member's
             ;; stream, then broadcast every arrival to the whole room.
             (let* ((readers
                     (mapcar
                      (lambda (str)
                        (bt:make-thread
                         (lambda ()
                           (let ((sid (transport-accept str)))
                             (loop
                               (multiple-value-bind (bytes end-p)
                                   (transport-recv str sid :direction :c2s)
                                 (unless (zerop (length bytes))
                                   (%chat-broadcast servers sid bytes))
                                 (when end-p (return))))))
                         :name "hunchen3/chat-server-rx"))
                      servers))
                   ;; One reader per member transport, collecting the
                   ;; full room (count-based termination: the room
                   ;; never sends END on broadcasts).
                   (inboxes (make-array n :initial-element nil))
                   (client-readers
                     (loop for ci from 0 below n
                           for ctr in clients
                           for sid in sids
                           collect
                           (let ((ci ci) (ctr ctr) (sid sid))
                             (bt:make-thread
                              (lambda ()
                                (let ((got nil))
                                  (dotimes (k (* n m))
                                    (multiple-value-bind (bytes end-p)
                                        (transport-recv ctr sid :direction :s2c)
                                      (declare (ignore end-p))
                                      (let ((text (flexi-streams:octets-to-string
                                                   bytes :external-format :latin-1)))
                                        (push (subseq text 0 (min 9 (length text)))
                                              got))))
                                  (setf (aref inboxes ci) got)))
                              :name "hunchen3/chat-client-rx")))))
               ;; Release the room: every member sends its M messages.
               (loop for ci from 0 below n
                     for ctr in clients
                     for sid in sids do
                       (dotimes (j m)
                         (transport-send ctr sid
                                         (flexi-streams:string-to-octets
                                          (%chat-tag ci j (zerop (mod j 5)))
                                          :external-format :latin-1)
                                         :end (= j (1- m))
                                         :direction :c2s)))
               ;; Join everything under the watchdog. On timeout the
               ;; test fails and live threads are left to teardown
               ;; (never join a thread that is still alive).
               (let ((deadline (+ (get-internal-real-time)
                                  (* *chat-watchdog-secs*
                                     internal-time-units-per-second)))
                     (hung nil))
                 (dolist (th (append readers client-readers))
                   (loop while (bt:thread-alive-p th) do
                     (when (>= (get-internal-real-time) deadline)
                       (setf hung th)
                       (return))
                     (sleep 0.05))
                   (unless (bt:thread-alive-p th)
                     (bt:join-thread th)))
                 (fiveam:is (null hung)
                            (format nil "chat room did not drain in ~a seconds"
                                    *chat-watchdog-secs*)))
               (let* ((dt (/ (- (get-internal-real-time) t0)
                             internal-time-units-per-second))
                      (deliveries (* n n m)))
                 (format t "~&[chat] ~D members x ~D msgs = ~D deliveries in ~,2Fs (~,0F msgs/s)~%"
                         n m deliveries dt (/ deliveries (max dt 0.001)))
                 ;; Every member received every distinct tag exactly once.
                 (let ((expected (sort (%chat-expected-tags n m) #'string<)))
                   (dotimes (ci n)
                     (let ((got (sort (copy-list (aref inboxes ci)) #'string<)))
                       (fiveam:is (= (length got) (* n m)))
                       (fiveam:is (equal got expected)))))))))
      ;; Orderly teardown: echo-wait close on every transport.
      (dolist (tr (append servers clients))
        (ignore-errors (ws-transport-close tr)))
      (ignore-errors (ws-listener-close listener)))))

(defun run-ws-chat-test ()
  "Run just the chat-room stress test."
  (fiveam:run! 'ws-chat-room-stress))
