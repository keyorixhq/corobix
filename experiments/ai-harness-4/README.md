# AI-HARNESS-4: survivors of the changed-copy check, classified, and stronger oracles

Compile-only. Nothing generated was run: no harness, no seed, no fuzzing, no
`go test` execution. Phase C (running them) needs the owner's "да" and `GATE=ALLOW`.

## Input

`crbx-fz health --target ID --harness PKGDIR --time 5s --max 20` on the AI-written
harnesses of AI-HARNESS-3 (PR #75, head 581430d), measured on fz-runner before this
session. Mutation operators: cond-negate, cmp-flip, cmp-boundary, applied to the
body of the target function only. A changed copy is killed when the fuzz function
(seeds first, then 5 s of fuzzing) fails. `TestPositiveControl_*` is not run by
`health` (it runs `-run '^$'`), so kills come only from the fuzz function.

| harness | target | killed / mutants | survivors |
|---|---|---|---|
| h01 | pkcs7.PKCS7.Decrypt | 0 / 11 | 11 |
| h03 | pkcs7.PKCS7.VerifyWithOpts | 2 / 9 | 7 |
| h05 | jwt.Parser.ParseWithClaims | 2 / 20 | 18 |
| h09 | toml.Encoder.Encode | 0 / 4 | 4 |
| h17 | jwt.Validator.Validate | 5 / 20 | 15 |
| total | | 9 / 64 | **55** |

The brief says 60 survivors; the data files hold 55 (11+7+18+4+15). 55 is used throughout.
Of the 55, 20 are second copies of one behaviour: `cond-negate` and `cmp-flip` on the same
`x != y` / `x == y` produce the same program, so the tool counts one change twice
(the verdicts of such a pair can differ, e.g. h17 line 132 / 139 / 146: that is the 5 s
fuzz budget, not a difference between the programs). 35 distinct behaviours remain.
Out of scope and untouched: h02, h04, h08, h15, h19 (thin wrappers or no conditions, no
changed copy could be made) and h06, h07, h10 (already 100 % killed).

## Classes

* (a) equivalent: the change cannot alter observable behaviour. **None found.**
* (b) reachable but unobserved: an input reaches the line, the harness has no check that
  sees the difference.
* (c) not reached: the harness inputs never get to the difference; the table says what blocks it.
* unclear: none; every line was read in the library source (pkcs7 a476de3098e4,
  jwt v5.4.0, go-toml v2.4.3, module cache).

| harness | (a) | (b) | (c) | unclear | total |
|---|---|---|---|---|---|
| h01 Decrypt | 0 | 5 | 6 | 0 | 11 |
| h03 VerifyWithOpts | 0 | 5 | 2 | 0 | 7 |
| h05 ParseWithClaims | 0 | 9 | 9 | 0 | 18 |
| h09 Encoder.Encode | 0 | 4 | 0 | 0 | 4 |
| h17 Validator.Validate | 0 | 13 | 2 | 0 | 15 |
| total | 0 | 36 | 19 | 0 | 55 |

The (b) class is the bigger one: the AI-HARNESS-3 oracles only fired when something was
accepted, never when something that must be accepted was rejected, and they never compared
a result with an independent expectation. The (c) class is mostly a generator problem:
no `WithValidMethods`, no key set, no ML-KEM key, no claims type with its own `Validate`,
no failing writer.

## Survivors per harness

### h01_pkcs7_Decrypt (0/11 killed, 11 survivors)

| line | operator | was → now | class | reason |
|---|---|---|---|---|
| 28 | cond-negate | `!ok` → `!(!ok)` | b | every enveloped message would be reported as not encrypted; no check requires Decrypt to succeed |
| 34 | cond-negate | `err != nil` → `!(err != nil)` | b | recipient-lookup error ignored or invented; seen only if the right recipient must decrypt and the wrong one must fail |
| 34 | cmp-flip | `!=` → `==` | b | recipient-lookup error ignored or invented; seen only if the right recipient must decrypt and the wrong one must fail |
| 40 | cond-negate | `err != nil` → `!(err != nil)` | b | RSA-decrypt error ignored or invented; same missing expectation |
| 40 | cmp-flip | `!=` → `==` | b | RSA-decrypt error ignored or invented; same missing expectation |
| 46 | cond-negate | `ok` → `!(ok)` | c | default branch needs a non-RSA key; the harness only passes RSA keys |
| 47 | cond-negate | `data.Version != 3` → `!(data.Version != 3)` | c | inside the ML-KEM branch; needs an ML-KEM key and a version-3 message |
| 47 | cmp-flip | `!=` → `==` | c | inside the ML-KEM branch; needs an ML-KEM key and a version-3 message |
| 51 | cond-negate | `!contentEncryptionAlgorithm.Equal(OIDEncrypti...` → `!(!contentEncryptionAlgorithm.Equal(OIDEncryp...` | c | inside the ML-KEM branch; needs an ML-KEM recipient with an AES-CBC message |
| 56 | cond-negate | `err != nil` → `!(err != nil)` | c | inside the ML-KEM branch; needs the KEM recipient key lookup to run |
| 56 | cmp-flip | `!=` → `==` | c | inside the ML-KEM branch; needs the KEM recipient key lookup to run |

Counts: (a) 0, (b) 5, (c) 6, unclear 0.

### h03_pkcs7_VerifyWithOpts (2/9 killed, 7 survivors)

| line | operator | was → now | class | reason |
|---|---|---|---|---|
| 76 | cond-negate | `opts.KeyUsages == nil` → `!(opts.KeyUsages == nil)` | c | differs only for a signer certificate with an extended key usage; the generated certificate has none and an altered certificate no longer chains |
| 76 | cmp-flip | `==` → `!=` | c | differs only for a signer certificate with an extended key usage; the generated certificate has none and an altered certificate no longer chains |
| 80 | cond-negate | `len(p7.Signers) == 0` → `!(len(p7.Signers) == 0)` | b | message without signers would verify (or all would fail); the oracle only fires if the chain check passes and the bare check fails |
| 80 | cmp-flip | `==` → `!=` | b | message without signers would verify (or all would fail); the oracle only fires if the chain check passes and the bare check fails |
| 86 | cond-negate | `opts.CurrentTime.IsZero()` → `!(opts.CurrentTime.IsZero())` | b | swaps the signing-time and the CurrentTime code path; visible only when a rejection or acceptance is required at a given time |
| 88 | cond-negate | `err != nil` → `!(err != nil)` | b | error of the zero-time path ignored; mutant is more permissive than the unmutated bare call, which the one-sided oracle cannot see |
| 88 | cmp-flip | `!=` → `==` | b | error of the zero-time path ignored; mutant is more permissive than the unmutated bare call, which the one-sided oracle cannot see |

Counts: (a) 0, (b) 5, (c) 2, unclear 0.

### h05_jwt_Parser_ParseWithClaims (2/20 killed, 18 survivors)

| line | operator | was → now | class | reason |
|---|---|---|---|---|
| 65 | cond-negate | `p.validMethods != nil` → `!(p.validMethods != nil)` | b | a default parser would reject every token; acceptance was never required |
| 65 | cmp-flip | `!=` → `==` | b | a default parser would reject every token; acceptance was never required |
| 69 | cond-negate | `m == alg` → `!(m == alg)` | c | inside the valid-methods loop; the harness never uses WithValidMethods |
| 69 | cmp-flip | `==` → `!=` | c | inside the valid-methods loop; the harness never uses WithValidMethods |
| 74 | cond-negate | `!signingMethodValid` → `!(!signingMethodValid)` | c | inside the valid-methods block; same |
| 81 | cond-negate | `keyFunc == nil` → `!(keyFunc == nil)` | b | every token would be 'unverifiable'; acceptance never required |
| 81 | cmp-flip | `==` → `!=` | b | every token would be 'unverifiable'; acceptance never required |
| 87 | cond-negate | `err != nil` → `!(err != nil)` | b | every token would fail with a keyfunc error; acceptance never required |
| 95 | cond-negate | `len(have.Keys) == 0` → `!(len(have.Keys) == 0)` | c | inside the key-set case; the keyfunc never returns a VerificationKeySet |
| 95 | cmp-flip | `==` → `!=` | c | inside the key-set case; the keyfunc never returns a VerificationKeySet |
| 102 | cond-negate | `err == nil` → `!(err == nil)` | c | inside the key-set loop; same |
| 102 | cmp-flip | `==` → `!=` | c | inside the key-set loop; same |
| 109 | cond-negate | `err != nil` → `!(err != nil)` | b | a valid signature would be rejected and an invalid one accepted; only the accept side was checked and only for unmodified tokens |
| 109 | cmp-flip | `!=` → `==` | b | a valid signature would be rejected and an invalid one accepted; only the accept side was checked and only for unmodified tokens |
| 114 | cond-negate | `!p.skipClaimsValidation` → `!(!p.skipClaimsValidation)` | b | claims validation skipped; no expired or invalid claims were required to be rejected |
| 116 | cond-negate | `p.validator == nil` → `!(p.validator == nil)` | c | needs a parser with a configured validator (options) to differ; the harness uses NewParser() with no options |
| 116 | cmp-flip | `==` → `!=` | c | needs a parser with a configured validator (options) to differ; the harness uses NewParser() with no options |
| 120 | cond-negate | `err != nil` → `!(err != nil)` | b | valid claims rejected and invalid accepted; same missing expectation |

Counts: (a) 0, (b) 9, (c) 9, unclear 0.

### h09_toml_Encoder_Encode (0/4 killed, 4 survivors)

| line | operator | was → now | class | reason |
|---|---|---|---|---|
| 231 | cond-negate | `err != nil` → `!(err != nil)` | b | on success nothing is written and nil returned; an empty document round-trips, so the idempotence oracle passes |
| 231 | cmp-flip | `!=` → `==` | b | on success nothing is written and nil returned; an empty document round-trips, so the idempotence oracle passes |
| 238 | cond-negate | `err != nil` → `!(err != nil)` | b | write error invented on success (the harness skips every Encode error) and a real write error needs a failing writer the harness never uses |
| 238 | cmp-flip | `!=` → `==` | b | write error invented on success (the harness skips every Encode error) and a real write error needs a failing writer the harness never uses |

Counts: (a) 0, (b) 4, (c) 0, unclear 0.

### h17_jwt_Validator_Validate (5/20 killed, 15 survivors)

| line | operator | was → now | class | reason |
|---|---|---|---|---|
| 103 | cond-negate | `v.timeFunc != nil` → `!(v.timeFunc != nil)` | b | real clock used instead of the fixed one; acceptance of a token valid only at the fixed time was never required |
| 103 | cmp-flip | `!=` → `==` | b | real clock used instead of the fixed one; acceptance of a token valid only at the fixed time was never required |
| 124 | cond-negate | `v.verifyIat` → `!(v.verifyIat)` | b | iat checked although the option is off (or not checked although on); no expected result per option |
| 131 | cond-negate | `len(v.expectedAud) > 0` → `!(len(v.expectedAud) > 0)` | b | audience checked although none is expected (a token with aud would be rejected); the oracle never expects acceptance |
| 131 | cmp-boundary | `>` → `>=` | b | audience checked although none is expected (a token with aud would be rejected); the oracle never expects acceptance |
| 132 | cond-negate | `err != nil` → `!(err != nil)` | b | audience error dropped or invented; no expected error class |
| 138 | cond-negate | `v.expectedIss != ""` → `!(v.expectedIss != "")` | b | issuer expectation inverted; no expected error class |
| 138 | cmp-flip | `!=` → `==` | b | issuer expectation inverted; no expected error class |
| 139 | cond-negate | `err != nil` → `!(err != nil)` | b | issuer error dropped or invented; same |
| 139 | cmp-flip | `!=` → `==` | b | issuer error dropped or invented; same |
| 145 | cmp-flip | `!=` → `==` | b | subject expectation inverted; same |
| 146 | cond-negate | `err != nil` → `!(err != nil)` | b | subject error dropped or invented; same |
| 146 | cmp-flip | `!=` → `==` | b | subject error dropped or invented; same |
| 155 | cond-negate | `err != nil` → `!(err != nil)` | c | inside the ClaimsValidator branch; RegisteredClaims has no Validate method, so the branch is never entered |
| 155 | cmp-flip | `!=` → `==` | c | inside the ClaimsValidator branch; RegisteredClaims has no Validate method, so the branch is never entered |

Counts: (a) 0, (b) 13, (c) 2, unclear 0.

TOTAL: (a) 0, (b) 36, (c) 19, unclear 0, sum 55

## What changed in the harnesses

Copies in `harnesses/<lib>/hNN_*/fuzz_test.go`; the AI-HARNESS-3 files are untouched.
Rules kept: the function under test is never its own reference (messages and tokens are
built with `pkcs7.Encrypt` / `NewSignedData` / `SignedString`, which are constructors, and
expectations are written out from the documentation); every new check has a
`TestPositiveControl_*` that runs the oracle against planted-bug variants and must fail on
each of them; keys are RSA-1024 (generated once per process); one exec does one round trip
plus a few cheap negative checks.

| harness | old oracle | new oracle | planted bugs in the control |
|---|---|---|---|
| [h01](harnesses/pkcs7/h01_pkcs7_Decrypt/fuzz_test.go) | two calls agree; wrong recipient not both | seal with Encrypt for every content cipher (DES-CBC, AES-128/256-CBC, AES-128/256-GCM) and get the plaintext back; non-recipient cert fails; wrong key never yields the plaintext; ECDSA key gives `ErrUnsupportedAlgorithm`; PSK data gives `ErrNotEncryptedContent`; ML-KEM-768/1024 recipients round trip | returns (nil, nil); ignores the recipient cert; loses either error class; no ML-KEM support |
| [h03](harnesses/pkcs7/h03_pkcs7_VerifyWithOpts/fuzz_test.go) | chain pass implies bare pass | own signed message with a fixed signing time and an EKU (code signing) certificate; options chosen from flags: roots, key usage (none/Any/ServerAuth/CodeSigning), CurrentTime inside/outside validity or zero, tampered content (digest mismatch), no signers; expected accept/reject written out | accepts all; rejects all; ignores CurrentTime, key usages, roots; accepts no signers |
| [h05](harnesses/jwt-v5/h05_jwt_Parser_ParseWithClaims/fuzz_test.go) | accepted tokens only | own tokens (HS256, RS256, ES256, EdDSA, PS256); keyfunc outcomes (right, wrong, nil, error, empty set, set with the right key first or last, set without it), valid-methods listed or not, claims options (default, no validation, exp required), expired / no exp, MapClaims and RegisteredClaims; expected error class per case, token not Valid on failure | rejects all; accepts all; ignores options / valid methods; loses error class; first key only; skips claims check; marks rejected token valid |
| [h09](harnesses/go-toml-v2/h09_toml_Encoder_Encode/fuzz_test.go) | output parses; encode again is idempotent | the document parses back to the encoded value (nil map entries dropped); nil in an array gives an error and no output; `Encode(nil)` errors; a failing writer's error surfaces; a plain table never errors | writes nothing and succeeds; swallows errors; writes on failure; invents an error; drops the writer error; drops an entry |
| [h17](harnesses/jwt-v5/h17_jwt_Validator_Validate/fuzz_test.go) | two calls agree; wider leeway keeps accept | exact set of error classes per claim (exp, nbf, iat, aud any/all, iss, sub, required-claim, claims' own `Validate`), compared with `errors.Is` in both directions; the result is never printed (a joined error can hold nil and its `Error()` panics) | accepts/rejects all; ignores options / leeway; loses error class; skips the claims' own `Validate`; expiry reported as not-yet-valid |

Proven here, without running anything: `gofmt -l` empty, `go vet` clean, `go test -run '^$' -c`
links (binary deleted unrun), `crbx-fz check` (no `--seeds`): 1 target, 0 without a positive
control, for all five. **Not proven:** that the new oracles are right. They are unrun, so a mistake in
a model shows up only in phase C, as a failure of `check --seeds` on the unmutated library.

Open points that a first run may expose (all checked by `check --seeds` before any mutant):
the synthetic ML-KEM recipient certificate in h01 follows `kem.go`; the nil-in-array error and
the `Encode(nil)` error in h09 follow the source reading; the `AI-HARNESS-3` h09 positive control
expects an error for a nil map value, which the encoder skips silently (source reading, unrun),
so it is probably wrong and is replaced.

## Phase C proposal (not run)

Where: fz-runner, under the pve01 gate, in a throwaway copy of each library, GATE=ALLOW.
Package path of the copies: `aiharness4/<lib>/<dir>` (not `aiharness3/...`: the
module name was changed so both generations can sit side by side). IDs come from
`crbx-fz discover DIR` on the runner. The `health` of the branch's own build has no
`--harness` flag (`health --help`: `-exclude -json -max -target -time`); the measured
data came from a build that has it, so run the new build.

Per harness (DIR is the library copy):

    crbx-fz check --seeds DIR
    crbx-fz health --target ID --harness aiharness4/<lib>/<dir> --time 5s --max 20 DIR
    go test -run '^$' -fuzz '^<FuzzName>$' -fuzztime 60s -parallel 2 ./<lib>/<dir>

| harness | fuzz function | health target |
|---|---|---|
| h01 | FuzzPKCS7Decrypt | pkcs7.PKCS7.Decrypt |
| h03 | FuzzPKCS7VerifyWithOpts | pkcs7.PKCS7.VerifyWithOpts |
| h05 | FuzzJWTParserParseWithClaims | jwt.Parser.ParseWithClaims |
| h09 | FuzzEncoderEncode | toml.Encoder.Encode |
| h17 | FuzzValidatorValidate | jwt.Validator.Validate |

Run `check --seeds` first and stop on any failure: a seed that fails on the unmutated
library means the oracle is wrong, and `health` would then count every mutant as killed.

Expected duration (estimate, not measured): `check --seeds` seconds; `health` roughly
mutants x (5 s + build): h01 about 4 min, h03 about 3 min, h05 about 7 min, h09 about 2 min,
h17 about 7 min; native fuzz 1 min each; about 35 min in total.

Predicted killed / total (prediction, labelled as such; AI-HARNESS-3 measured in brackets):

| harness | prediction | measured before | why |
|---|---|---|---|
| h01 | 11 / 11 | 0 / 11 | every mutant changes the round trip, the error class or the ML-KEM result; kills come from the seeds, not from fuzz luck |
| h03 | 9 / 9 | 2 / 9 | accept/reject is now required per option, including the EKU certificate, zero time and tampered content |
| h05 | 20 / 20 | 2 / 20 | one seed per keyfunc outcome, valid-methods case and claims option; the key-set and valid-methods code is now reached |
| h09 | 4 / 4 | 0 / 4 | empty output no longer round-trips; the plain-table check sees an invented error; the failing writer sees a lost one |
| h17 | 20 / 20 | 5 / 20 | exact error-class set; the claims type with its own `Validate` reaches line 155 |

The least certain are h01 (the KEM certificate shape) and h03 (digest/EKU details); either
would show as a `check --seeds` failure, not as a quietly wrong number.

## Contamination caveat

The model that wrote these harnesses knows the three libraries from training. The oracles
were written after seeing which lines survive, so phase C measures the fix against the same
mutants it was built to kill. A rise from 9/64 to about 64/64 is therefore **not** a held-out
result, and not evidence that a model writes strong oracles unaided; it shows only that the
survivors were closable by oracle and generator changes.

A held-out check would be one of: (1) other functions of the same libraries with a harness
written from the allowed inputs only (for example h02, h04, h08, h15, h19 once they have
conditions, or functions nobody has mutated yet); (2) mutation operators not used while
writing the oracles (statement deletion, constant change, return-value swap, arithmetic
operator swap, `&&` / `||` swap), run against these same harnesses; (3) a different model
or a fresh session that writes harnesses for the same targets, with the survivors hidden.

## Decision for the owner

Phase C, go or no-go: needs "да" and `GATE=ALLOW`. Recommendation: go on all five, about
35 minutes of runner time, starting with `check --seeds` for each harness.
