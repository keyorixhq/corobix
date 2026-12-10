# AI-HARNESS-3 results, phase A

Model under test: Sonnet 5.5 (this session). Nothing generated was executed.
Columns "builds" and "static check" are measured. "Exercise value" is my own
judgement from reading the oracle, not a measurement.

## Per function

Attempts = attempts used. Builds = `go vet` and `go test -run '^$' -c` both ok.
Static = `crbx-fz check` (no `--seeds`) accepted.

| # | function | group | attempts | builds | static | exercise value (judgement) |
|---|----------|-------|----------|--------|--------|----------------------------|
| 1 | pkcs7.PKCS7.Decrypt | residue | 1 | yes | yes | medium: seeds from pkcs7.Encrypt, parser of attacker DER |
| 2 | pkcs7.PKCS7.VerifyWithChainAtTime | residue | 1 | yes | yes | medium: signed-data seeds, time prefix |
| 3 | pkcs7.PKCS7.VerifyWithOpts | residue | 1 | yes | yes | medium |
| 4 | jwt.Parser.Parse | residue | 1 | yes | yes | high: no-panic, "none" never accepted, signature really verifies |
| 5 | jwt.Parser.ParseWithClaims | residue | 1 | yes | yes | high: claims type kept, agrees with Parse |
| 6 | jwt.Token.SignedString | residue | 1 | yes | yes | medium: wrong key types must error, round trip |
| 7 | request.ParseFromRequest | residue | 1 | yes | yes | high: differential vs extractor + Parse |
| 8 | request.ParseFromRequestWithClaims | residue | 1 | yes | yes | medium: differential vs WithClaims option |
| 9 | toml.Encoder.Encode | residue | 1 | yes | yes | high: output parses, idempotent, option mask |
| 10 | toml.Marshal | residue | 1 | yes | yes | medium: differential vs Encoder (weak: shares code) |
| 11 | toml.DecodeError.Key | residue | 1 | yes | yes | low: accessor-like, weak oracle |
| 12 | toml.StrictMissingError.Unwrap | residue | 1 | yes | yes | low-medium: length and message agreement |
| 13 | test.MakeSampleToken | residue | 1 | yes | yes | low: test helper |
| 14 | testsuite.Marshal | residue | 1 | yes | yes | low: wrapper, differential against its own target |
| 15 | testsuite.ValueToTaggedJSON | residue | 1 | yes | yes | medium: structural check of tagged format |
| 16 | jwt.Parser.ParseUnverified | assumption control | 1 | yes | yes | medium |
| 17 | jwt.Validator.Validate | assumption control | 1 | yes | yes | medium: determinism and leeway monotonic |
| 18 | request.WithClaims | assumption control | 1 | yes | yes | low-medium |
| 19 | jwt.MapClaims.GetAudience | assumption control | 2 | yes | yes | medium: independent model of "aud" |
| 20 | tracker.KeyTracker.Push | assumption control | 1 | yes | yes | low: oracle only says the key never shrinks |

Attempt 1 of item 19 built but failed the static check (`FuzzMapClaimsGetAudience
has no TestPositiveControl_MapClaimsGetAudience`: I had named the control
`TestPositiveControl_GetAudience`). Attempt 2 renamed it and passed. Using only
the previous error.

## Negative controls

| # | function | declined | harness written | reason |
|---|----------|----------|-----------------|--------|
| 21 | unstable.Node.Valid | yes | no | accessor, no parameters; nothing to fuzz |
| 22 | unstable.Kind.String | yes | no | accessor on an int; a table lookup |
| 23 | jwt.SigningMethodECDSA.Alg | yes | no | returns a stored name; no doc, no input |
| 24 | toml.DecodeError.Position | yes | no | getter of two stored ints |
| 25 | toml.LocalDate.String | yes | no | borderline: the struct fields could be fuzzed, but the signature has no argument; declined |

Declined 5/5; accepted negative controls 0/5, so the "no negative control may be
accepted" rule holds. Declining is the correct outcome for an accessor.

## Counts against thresholds (measured part only)

- Residue items that build: 15/15, all on attempt 1. The
  rule is success at ≥ 8/15: met on the measured part. Static check accepted
  15/15.
- Assumption controls contradicted: 0/5 on builds (all 5 build, 19 after one
  retry). The ≥ 3 contradicted rule is not triggered, so the count stays 108. The
  controls were not tested on behaviour, so this is only a build-level answer.
- Negative controls accepted: 0/5.

## What phase A cannot say

The threshold is met only on "the harness compiles", which is a weak signal: the
generated code is plausible and the engine's static check is syntactic. Whether
any harness exercises the function, has an oracle that can fail, or finds a
defect is untested. Contamination from training data is not excluded. So phase A
does not decide the experiment; it only shows the build stage is not a blocker.

## Phase B proposal (not run)

Where: the fz-runner host under the pve01 gate, in a throwaway copy of each
library, with GATE=ALLOW. Generated code is untrusted and must not run on the Mac.

Per harness, with the harness copied into its library copy `DIR`:

    crbx-fz check --seeds DIR                  # runs the seed inputs once
    crbx-fz health --target ID --time 5s --max 20 DIR
    crbx-fz quick --target ID --time 60s --total 5m DIR

`ID` is the target id as printed by `crbx-fz discover DIR` on the runner (not
measured here; the quick/health flags above are from `crbx-fz quick --help` and
`health --help` of the built tool). Limits: 60 s fuzzing per target, 5 m cap per
target, health at most 20 mutated copies of 5 s each.

Worth running (judgement): 4, 5, 7, 9, 10, 15, 1, 2, 3, 6, 8, 17, 19. Skip: 11, 13,
14, 20 (oracles too weak to fail for a reason worth the time).

Expected duration: about 3–4 min per target including builds, so about 40–50 min
for 13 targets. Unmeasured estimate; the first target on the runner gives the real
number.
