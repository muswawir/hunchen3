;;; build-standalone.lisp — Build production standalone hunchen3-server binary
(require :asdf)
(push (uiop:getcwd) asdf:*central-registry*)

;; Load hunchen3 and swank upfront so swank is bundled into the standalone image
(asdf:load-system :swank)
(asdf:load-system :hunchen3)

(let ((target-binary (or (first (uiop:command-line-arguments))
                         "/tmp/hunchen3-server")))
  (format t "~&Building standalone Hunchen3 executable at ~A...~%" target-binary)
  (force-output)
  (sb-ext:save-lisp-and-die target-binary
                            :toplevel #'hunchen3:toplevel
                            :executable t
                            :compression t))
