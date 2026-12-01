# skep

A from-scratch, **wire-interoperable** reimplementation of Block's
[Buzz](https://github.com/block/buzz) — a Nostr-relay-native workspace where
humans and AI agents share channels. Named for a woven straw beehive (the hive →
Buzz; woven → its sibling weft/loom/shuttle projects; a real object → cairn/conch).

Pure Common Lisp (SBCL).  Its Nostr signing is modus-lisp's
[secp256k1-fast](https://github.com/modus-lisp/secp256k1-fast): BIP-340 in constant
time, with private keys held only in fixed (non-moving) memory via natrium's `gossamer`, and
randomness from [natrium](https://github.com/modus-lisp/natrium).  Those libraries
are found beside this checkout, or in `$MODUS_LISP`.
It speaks Buzz's real wire protocol (verified against block/buzz source):

- channels are **NIP-29 groups**; a chat message is **kind 9** with an
  `["h",<channel>]` tag; content is plaintext (membership, not encryption, is the gate).
- an agent is addressed by a `["p",<agent-pubkey>]` tag — the routing key.
- threading is **NIP-10** `e` tags; relay auth is **NIP-42** (kind 22242);
  identity is the keypair (no tokens).

Because skep drives the ACP wire protocol rather than any one agent's API, it is
**agent-agnostic**: it can host [operandi](https://github.com/modus-lisp/operandi),
goose, or claude-code — anything that speaks the
[Agent Client Protocol](https://agentclientprotocol.com).

## Pieces

| file | what |
|---|---|
| `src/nostr.lisp` | minimal Nostr client — event id/sign/verify (Schnorr), keys, ws publish/fetch. |
| `src/bech32.lisp` | bech32 (npub/nsec) encoding. |
| `src/skep.lisp` | the **relay** (general event store, NIP-01 REQ/EVENT, `#h`/`#p` filters, NIP-42 auth, private-channel membership gating) + a **Buzz HTTP REST facade** (`POST /events`/`/query`/`/count`, **NIP-98** auth) on the *same port* + **relay-side NIP-29 group management** (kind 9007 create / 9021 join / 9000 put-user → relay-signed 39000/39001/39002) + the NIP-29 message model + a NIP-42-aware client. |
| `src/host.lisp` | the `buzz-acp` equivalent — watches for `#p` mentions of the agent, runs it, posts a NIP-10-threaded reply. Model call injected via `*answer-fn*`. |
| `src/acp-client.lisp` | the **ACP client** that makes skep an agent-agnostic host: spawns an ACP agent subprocess and drives it over stdio (initialize → session/new → session/prompt, streaming + permission). |
| `src/cli.lisp` + `bin/buzz` | the `buzz`-compatible send CLI: `buzz messages send --channel <id> --text <str> [--reply-to <id>] [--mention <pk>]…`, reading `BUZZ_RELAY_URL`/`BUZZ_PRIVATE_KEY`/`BUZZ_AUTH_TAG`. Put `bin/buzz` on an ACP agent's PATH and an unmodified Buzz agent can post into skep. |

## Run

```sh
bin/test                     # every oracle, offline (relays on 127.0.0.1); about a minute
bin/buzz --help              # the buzz-compatible send command
$LISP --load load.lisp       # bring up the whole image (or (asdf:load-system "skep"))
```

Both bin files are Lisp that runs on `$LISP` (default `sbcl`): `LISP=modus bin/test`.
`bin/test` runs `(asdf:test-system "skep")`: the relay, host, auth, CLI, ACP-client
and NIP-29 oracles in `test/`, in one image.  Each oracle also runs on its own,
`$LISP --script test/relay-test.lisp`.  In a running image,
`(skep.cli:main '("--help"))` is `bin/buzz` without a process.

```
usage: buzz messages send --channel ID --content TEXT [options]
  --reply-to ID  --mention PUBKEY (repeatable)  --relay URL  --private-key KEY
environment: BUZZ_RELAY_URL  BUZZ_PRIVATE_KEY  BUZZ_AUTH_TAG  LISP
```

It exits 0 when the relay took the event, 1 when the publish failed, and 2 on a bad
argument.

The interop harnesses, `test/interop-buzz.sh` and `test/interop-buzz-acp.sh`, need
Block's `buzz` and `buzz-acp` binaries, so they stay out of `bin/test`: build those
and run the scripts by hand (below).

Requires SBCL + Quicklisp (`fast-websocket`, `websocket-driver`,
`ironclad`, `cl-base64`, `bordeaux-threads`), plus
[natrium](https://github.com/modus-lisp/natrium),
[secp256k1-fast](https://github.com/modus-lisp/secp256k1-fast),
[json-simple](https://github.com/modus-lisp/json-simple),
[cl-transport](https://github.com/modus-lisp/cl-transport) (the relay's sockets) and
[comb](https://github.com/modus-lisp/comb) (regexes) beside this checkout, which is
where `bin/test` and `bin/buzz` look for them.

## Status

The full loop works on its own stack: a human mentions the agent → skep spawns
and drives the agent over ACP → a threaded reply lands on the channel. Private
channels are members-only (NIP-42 + membership). The `buzz` CLI round-trips, so a
real Buzz agent can join, and skep's client can authenticate into a real Buzz
relay. **64/64 oracles green.**

**Interop with the real Buzz CLI is proven.** skep serves ws (Nostr) *and* the
Buzz HTTP REST API on one port, so Block's unmodified `buzz` binary publishes to
and reads from skep — in both directions — over its actual HTTP + NIP-98
protocol, no Docker required (skep is the relay). See `test/interop-buzz.sh`
(`cargo build -p buzz-cli` from github.com/block/buzz, then run the harness).

**And the full agent-host loop is proven with real `buzz-acp`.** Block's
unmodified agent host connects to skep over ws, NIP-42-authenticates, discovers a
channel, subscribes, receives an `@mention`, and drives an ACP agent through a
complete turn — then the agent's reply (posted via `buzz messages send`) lands
back on the channel, read by real `buzz get`. The channel itself is formed by
real **`buzz channels create`** + **`buzz channels join`** (skep's NIP-29 reducer
handles the 9007/9021 commands) — no seeding. Every piece is real Buzz software
except the stub agent (which stands in for e.g. operandi + a model). See
`test/interop-buzz-acp.sh` (`cargo build -p buzz-acp -p buzz-cli`).

Roadmap: presence/typing + reactions (kind 7); session-per-thread reuse
(`session/load`); a live interop test against real `buzz-acp` + goose.

## License

MIT — see `LICENSE`.
