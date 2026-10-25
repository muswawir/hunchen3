;;; Dump disassembly of hot paths for analysis.
(ql:quickload :hunchen3 :silent t)
(defparameter *fns*
  '(hunchen3::ws-encode-frame hunchen3::ws-read-frame
    hunchen3::ws-read-exactly hunchen3::huffman-encode
    hunchen3::huffman-decode hunchen3::hpack-encode-integer
    hunchen3::hpack-decode-integer hunchen3::quic-varint-encode
    hunchen3::quic-varint-decode hunchen3::ws-base64-encode
    hunchen3::base64url-decode hunchen3::qpack-decode-block
    hunchen3::hpack-decode-block hunchen3::qf-decode-ack))
(with-open-file (o "/home/lam/common-lisp/hunchen3/bench/disasm.txt"
                   :direction :output :if-exists :supersede)
  (dolist (f *fns*)
    (format o "~%~%===== ~A =====~%" f)
    (let ((*standard-output* o)) (disassemble f))))
(sb-ext:exit)
