# Pre-registration: do model-written seeds break fuzzing plateaus?

Status: **registered, not run.** No model call has been made and none is
authorised. This file fixes the design before any data exists, so the result
cannot be tuned afterwards. Private repo only.

## Question

On targets whose coverage growth has stalled, do seeds written by a model from
the uncovered-branch prompt (`prompt` tool) add more new coverage in 20 minutes
than no seeds, or than seeds written by hand?

## Targets (3 stalled)

Plateau evidence is from existing records in this repo; nothing was re-measured
by this session.

| Target | Harness | Library | Evidence of stall |
|---|---|---|---|
| `FuzzXASN1Differential` | `targets/libs/fuzz_test.go` | `github.com/go-webauthn/x/encoding/asn1` | `docs/2026-09-18-fuzzer-backlog-not-yet-implemented.md` lines 212-213: saturation growth over 10 runs = 0 (the lowest of the five targets listed). `registry/COVERAGE.md`: corpus replay covers 9.0% of lib statements with 97 corpus files. |
| `FuzzEtreeParse` | `targets/libs/fuzz_test.go` | `github.com/beevik/etree` | Same lines: growth 10 over 10 runs. `registry/COVERAGE.md`: 21.5% with 1020 corpus files, i.e. many files, little coverage. |
| `FuzzSAMLParseXMLResponse` | `targets/libs/fuzz_test.go` | `github.com/crewjam/saml` (`ParseXMLResponse`) | Same lines: growth 16 over 10 runs. `registry/COVERAGE.md`: 11.5% with 1026 corpus files. |

`FuzzWebAuthnCredentialResponse` (growth 273) is the one live target in that
record and is deliberately excluded: it is not stalled.

Caveat on the evidence: the backlog line gives the growth figures without a
unit and the `libsfuzz` job is stopped, so a fresh plateau measurement from the
isolated runner is step 0 of the run (below). A target that is no longer
stalled at step 0 is replaced by the next lowest-growth target in the same
record, and the replacement is written here before any arm runs.

## Arms

| Arm | Seeds added to the existing corpus |
|---|---|
| A. none | nothing (control) |
| B. hand | up to 20 seeds written by a person from the same prompt, in the same corpus v1 format, passed through `intake` and `keep` like arm C |
| C. model | up to 20 candidates from one model call per target using the committed prompt, passed through `intake` and `keep` |

Same harness commit, same starting corpus, same Go toolchain, same host class
for every arm. The model, its version and the prompt sha256 are recorded with
the result. One call per target, no retries on a bad answer (a bad answer is a
result).

## Metric

Per arm, per target, over a 20 minute fuzzing run, repeated 3 times
(different `-fuzz` seeds, same arm inputs):

1. **New blocks covered**: blocks of the library covered at the end of the run
   and not covered by replaying the starting corpus (go coverage profile, set
   mode, `-coverpkg` = library).
2. **New-interesting inputs**: count of inputs the fuzzer added to its cache
   during the run (Go's "new interesting" counter).

Reported as the three raw values and their median per cell; no significance
claim from 3 repeats, only a direction and the spread. The `keep` coverage delta
of the seeds alone is reported separately (seeds-only gain vs gain after
fuzzing).

## Decision rule (fixed now)

Model seeds are worth a standing place only if arm C's median new blocks exceed
arm A's on at least 2 of the 3 targets and are not below arm B's on the same two.
Otherwise the result is "no benefit shown" and the line stops. Findings (crashes)
are not part of the metric.

## Procedure and safety

0. On the isolated runner: replay the corpus under coverage, build
   `uncovered.json` from the real profile, render the prompt (the committed
   example under `examples/` is structure-only and must not be sent).
1. Prompt rendering is offline and deterministic (`prompt`).
2. The model call is made by a person or a separate, approved job, not by the
   per-exec loop and not by these tools.
3. Candidates go through `intake` (parse as data, caps, dedup, quarantine).
4. `keep` replays only quarantined, manifest-verified seeds, only on the
   isolated runner (`PLATEAU_KEEP_ISOLATED=1`, refused on darwin).
5. Arms A/B/C fuzz on the isolated runner only.

## Budget

The model-call budget is separate from this work and is **not approved**.
Nothing runs until Andrei states it explicitly as `да, <amount> €`. Expected
shape for sizing: 3 targets x 1 call, a prompt of roughly 13 KB (the committed
example) plus up to 20 short candidate files in the answer.

## Which stalled targets suit gosentry instead

The gosentry pilot (PR #165, `experiments/gosentry-pilot/`) is a rediscovery
benchmark and already includes a SAML candidate (`saml-epilogue`). Its value is
the comparison half: CMPLOG-style input-to-comparison tracking.

- `FuzzSAMLParseXMLResponse`: better served by gosentry first. Its stalled
  branches sit behind string/byte comparisons and XML structure checks, where
  a mutator that learns the compared constants (CMPLOG) can solve what a
  model-seeded structure may not reach.
- `FuzzEtreeParse`: mixed. XML well-formedness gates are structural (seeds
  help), but tag/attribute name comparisons favour gosentry. Run both.
- `FuzzXASN1Differential`: better served by seeds. Its stall is structural
  (nested TLV lengths, tag classes, integer encodings that must be mutually
  consistent), which byte flips rarely satisfy and which a model can write
  directly; there are few magic-constant comparisons to learn.

This split is reasoning from the code shape, not a measurement; the pilot's
results are what would confirm or refute it.
