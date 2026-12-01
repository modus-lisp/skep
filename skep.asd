;;;; skep.asd — skep, a Buzz-interoperable Nostr agent workspace.
;;;;
;;;; skep's sources load themselves, in order, as load.lisp does: each file LOADs the
;;;; ones it needs, src/deps.lisp registers the modus-lisp siblings, and src/skep.lisp
;;;; and src/nostr.lisp quickload the third-party libraries.  So the system has no
;;;; compiled components; LOAD-OP loads the sources the way load.lisp always has.

(defsystem "skep"
  :description "A from-scratch, wire-interoperable reimplementation of Block's Buzz: a Nostr relay with NIP-29 channels and NIP-42 auth, an ACP agent host, and a buzz-compatible CLI."
  :author "ynniv"
  :license "MIT"
  :perform (load-op (o c)
             (dolist (f '("src/skep.lisp" "src/host.lisp" "src/acp-client.lisp" "src/cli.lisp"))
               (load (system-relative-pathname c f))))
  :in-order-to ((test-op (test-op "skep/test"))))

(defsystem "skep/test"
  :description "skep's oracles: relay, host, NIP-42 auth, the buzz CLI, the ACP client, NIP-29."
  :depends-on ("skep")
  ;; Each oracle is a script that also runs on its own (`$LISP --script test/X-test.lisp');
  ;; here they run in one image.  Each signals an error if any check failed, because
  ;; test-op ignores what PERFORM returns.
  :perform (test-op (o c)
             (dolist (f '("relay" "host" "auth" "cli" "acp-client" "nip29"))
               (format t "~&### ~a-test ###~%" f)
               (load (system-relative-pathname c (format nil "test/~a-test.lisp" f))))))
