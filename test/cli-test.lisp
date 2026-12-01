;;;; test/cli-test.lisp
;;;;
;;;; Slice-2 oracle for the buzz-compatible CLI (skep.cli):
;;;;   - parse-secret handles 64-hex and nsec1… (NIP-19 test vector).
;;;;   - parse-args splits buzz-style positionals + repeated --flags.
;;;;   - send-message signs a well-formed kind-9 that round-trips on the relay.
;;;;   - main "messages send …" drives the same path end to end.
;;;; Exit 0 iff all pass.   $LISP --script test/cli-test.lisp

(let ((here (or *load-truename* *compile-file-truename*)))
  (unless (find-package "SKEP.CLI") (load (merge-pathnames "../src/cli.lisp" here))))
(defpackage #:skep-cli-test
  (:use #:cl) (:local-nicknames (#:skep #:skep) (#:cli #:skep.cli) (#:n #:skep.nostr)))
(in-package #:skep-cli-test)

(defparameter *fails* 0)
(defmacro check (name form)
  `(handler-case (if ,form (format t "  ok   ~A~%" ,name)
                     (progn (incf *fails*) (format t "  FAIL ~A~%" ,name)))
     (error (e) (incf *fails*) (format t "  ERR  ~A: ~A~%" ,name e))))

(format t "~&== parse-secret ==~%")
;; NIP-19 test vector (from the spec): nsec ↔ hex
(let ((nsec "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe7")
      (hex  "67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa"))
  (check "nsec decodes to the spec's hex key"
         (equalp (cli:parse-secret nsec) (ironclad:hex-string-to-byte-array hex)))
  (check "64-hex parses to the same key"
         (equalp (cli:parse-secret hex) (ironclad:hex-string-to-byte-array hex)))
  (check "the parsed key is in fixed memory (never the moving heap)"
         (gossamer:fixed-p (cli:parse-secret hex))))

(format t "~&== parse-args ==~%")
(multiple-value-bind (pos flags)
    (cli:parse-args '("messages" "send" "--channel" "abc" "--text" "hello there"
                      "--mention" "p1" "--mention" "p2"))
  (check "positionals are messages/send" (equal pos '("messages" "send")))
  (check "single flag captured"          (equal "abc" (first (gethash "channel" flags))))
  (check "text with spaces captured"     (equal "hello there" (first (gethash "text" flags))))
  (check "repeated --mention collects a list"
         (equal '("p1" "p2") (gethash "mention" flags))))

(setf skep:*relay-port* 8408)
(skep:reset-store!)
(skep:start-relay skep:*relay-port*)
(sleep 0.4)
(defparameter *url* (skep:relay-url skep:*relay-port*))
(defparameter *k* (n:gen-key))
(defparameter *hex* (ironclad:byte-array-to-hex-string *k*))   ; the key as a user would pass it

(format t "~&== send-message round-trips on the relay ==~%")
(defparameter *chan* (skep:new-channel :name "cli" :members (list (n:hex-pubkey *k*))))
(let ((ev (cli:send-message :channel *chan* :text "sent via the buzz CLI"
                            :private-key *hex* :relay *url*)))
  (check "returned a kind-9 event" (skep:kind-9-p ev))
  (check "carries the channel h-tag" (equal *chan* (skep:h-tag ev)))
  (sleep 0.3)
  (let ((filt (let ((h (make-hash-table :test 'equal)))
                (setf (gethash "kinds" h) (vector 9) (gethash "#h" h) (vector *chan*)) h)))
    (let ((back (n:fetch-events (n:json filt) :secs 2 :relays (list *url*))))
      (check "message landed on the relay"
             (find (skep:id-of ev) back :key #'skep:id-of :test #'equal)))))

(format t "~&== main: `messages send …` posts a threaded reply ==~%")
(defparameter *anchor* (skep:build-message *k* *chan* "root message"))
(skep:post-message *anchor* :url *url*)
(sleep 0.2)
(let ((code (cli:main (list "messages" "send" "--channel" *chan* "--text" "a threaded reply"
                            "--reply-to" (skep:id-of *anchor*) "--mention" (n:hex-pubkey *k*)
                            "--private-key" *hex* "--relay" *url*))))
  (check "main returns exit code 0" (eql 0 code))
  (sleep 0.3)
  (let ((filt (let ((h (make-hash-table :test 'equal)))
                (setf (gethash "kinds" h) (vector 9) (gethash "#h" h) (vector *chan*)) h)))
    (let* ((evs (n:fetch-events (n:json filt) :secs 2 :relays (list *url*)))
           (reply (find-if (lambda (e) (search "threaded reply" (skep:content-of e))) evs)))
      (check "the reply is on the channel" reply)
      (check "reply threads to the anchor"
             (and reply (loop for tg across (gethash "tags" reply)
                             thereis (and (equal (aref tg 0) "e")
                                          (equal (aref tg 1) (skep:id-of *anchor*))))))
      (check "reply verifies" (and reply (n:verify-event reply))))))

(format t "~&== bin/buzz's usage and exit codes ==~%")
(flet ((call (&rest args)
         (let* ((err (make-string-output-stream)) (code nil)
                (out (with-output-to-string (*standard-output*)
                       (let ((*error-output* err)) (setf code (cli:main args))))))
           (values code out (get-output-stream-string err)))))
  (dolist (flag '("--help" "-h"))
    (multiple-value-bind (code out) (call flag)
      (check (format nil "~a: usage on stdout, exit 0" flag)
             (and (eql code 0) (search "usage: buzz" out)))))
  (multiple-value-bind (code out err) (call "channels" "delete")
    (check "an unimplemented command: usage on stderr, exit 2"
           (and (eql code 2) (string= out "") (search "usage: buzz" err))))
  (multiple-value-bind (code out err) (call "messages" "send" "--chanel" "x")
    (check "an unknown option: usage on stderr, exit 2"
           (and (eql code 2) (string= out "") (search "usage: buzz" err))))
  (check "no arguments: exit 2" (eql 2 (call))))

(skep:stop-relay)
(format t "~&~%cli-test: ~A failure~:P~%" *fails*)
;; An error, not an exit: run on its own this still exits non-zero, and in bin/test's
;; image it fails the suite.
(when (plusp *fails*) (error "cli-test: ~d failure~:p" *fails*))
