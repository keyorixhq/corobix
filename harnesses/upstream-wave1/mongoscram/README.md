# upstream-wave1/mongoscram

**Libraries under test:** `go.mongodb.org/mongo-driver/v2` v2.9.2 (SASL
conversation loop, `x/mongo/driver/auth`), `github.com/xdg-go/scram` v1.2.0
(SCRAM client) and `github.com/xdg-go/stringprep` v1.0.4 (SASLprep). Keyorix
origin/main 87586ad0e pins, enforced by `../check-pins.sh`. Keyorix reaches them
from `internal/dynamic` when issuing MongoDB dynamic credentials, so the peer is
whatever host the operator configured.

## FuzzMongoSCRAMHostileServer

**What the stub speaks:** OP_MSG on a scripted in-process `mnet` connection (the
fake-connection pattern from `harnesses/libs/mongo_fuzz_test.go`). It decodes the
client's real `saslStart` and `saslContinue` commands to learn the client nonce
and proof, then answers.

**What is mutated:**
- server-first, structured (the nonce extends the client's or not; salt;
  iterations 4096–8191), structured plus an appended raw field, or fully raw
- server-final: honest signature, arbitrary signature bytes, `e=`, or raw
- reply flags: early `done`, mismatched `conversationId`, `code` ≠ 0, `ok:0`, an
  extra empty round

**Oracle:** `Authenticator.Auth` may succeed only if the server sent
`v=<ServerSignature>` equal to what an independent SCRAM-SHA-256 implementation
in this file computes (stdlib PBKDF2 and HMAC, no shared code with xdg-go/scram).
Any other success is a mutual-auth bypass. Plus FuzzGuard and bounded allocation.

**Calibration:** `TestHostileServerCalibration` shows an honest server
authenticating and marked proved, and five dishonest scripts rejected and marked
not proved.

**Reach (Mac, 2 workers, 30 s, `WAVE1_REACH`):** ~1.6k execs/s. 62% reach
signature verification, 5.6% authenticate (all proved), 27% fail early,
4.5% skipped.

**Reading of the code (by hand, before fuzzing):** `saslConversation.Finish`
treats the conversation as complete only once `Completed()` is true. For SCRAM,
that becomes true only when the client's third step runs, and that step
verifies the server signature first. Early `done`, an empty final message and
`e=` all end in an error. This harness is the machine check of that reading.

**Known property, not fuzzed:** xdg-go/scram enforces a minimum iteration count
(4096) but no maximum, so a hostile server can make the client run PBKDF2 with up
to 2³¹−1 iterations. Raw server-first strings with `i` > 20000 are skipped so
this does not show up as a repeated "hang". It is recorded as an observation in
the wave-1 report.

## FuzzSASLprepIdempotent

The `stringprep.SASLprep.Prepare` output must re-prepare to itself, be valid UTF-8,
and contain no control characters (Cc) and no non-ASCII spaces. Keyorix's
`golang.org/x/text` (v0.43.0, which supplies the NFKC step) is pinned: a lower
version had been resolved here before `check-pins.sh` existed.
