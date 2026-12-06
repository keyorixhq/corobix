# Results: v0.1 against the pre-registered rule

Rule: `docs/PREREG.md` (committed before any real-library run). Machine: a
shared MacBook Air, 2 cores used, other heavy jobs of the owner running at the
same time (so execution counts are lower than on an idle machine). Date:
2026-11-06. Libraries at their latest stable tag, unmodified checkouts.

## Verdict

**The pre-registered rule is not met by the code as it was when the rule was
written.** First run, strict reading of S3: 3 of 5 libraries meet S1-S4 (needs
4). A second run after fixes that were derived from the first run meets the
rule on 4 of 5, but that run does not count: the rule was tuned on its own
test set.

`sagax selftest`: passes on the final build (all 7 planted defects caught with
the right class, all 7 controls silent, no retry needed in that run). Earlier
runs needed the built-in retry and one needed a fix; see below.

## First run (original code, counts for the rule)

| Library (tag) | init+run wall | targets | validated | findings | S1 | S2 | S3 | S4 |
|---|---|---|---|---|---|---|---|---|
| yaml.v3 (v3.0.1) | 0 s | - | - | - | - | **fail** | - | - |
| BurntSushi/toml (v1.6.0) | 110 s | 3 | 3 | 1 (true positive) | ok | ok | ok | ok |
| fxamacker/cbor/v2 (v2.10.0) | 193 s | 10 | 10 | 0 | ok | ok | ok | ok |
| yosida95/uritemplate/v3 (v3.0.2) | 110 s | 5 | 3 | 0 | ok | ok | **fail (strict)** | ok |
| tidwall/gjson (v1.20.1) | 208 s | 12 | 12 | 0 | ok | ok | ok | ok |

- **yaml.v3 (S2 fail):** `sagax init` stops: the module's `go.mod` needs
  `gopkg.in/check.v1` but its `go.sum` lacks the entry, so `go` itself refuses
  to load the packages (Go 1.27, `-mod=readonly`). The repository does not
  build as checked out. Sagax printed go's raw error. Under "no edits" this is
  a failure for the tool, not for the library.
- **uritemplate (S3 fail under the strict reading):** two of the five targets
  ended with a run result of `error`: `MustNew` (panics on purpose on a
  malformed template, so its starting input crashes) and `Values.Set` (a map
  type whose zero value is nil, so the harness's receiver panics on any write).
  Neither is a bug in the library; the second is a harness weakness (the
  constructor check did not cover map-typed receivers). The three validated
  targets ran their full budget. A lenient reading of S3 ("at least one
  validated target ran cleanly") would pass this library and give 4 of 5. The
  rule text lists "a result of `error`" as a Sagax-caused error, so the strict
  reading is the one scored.
- **toml finding (S4 ok, true positive):** the round-trip oracle reported that
  decoding the 37-byte input `0=true#0000000000000000\n10=0000-01-01`, encoding
  the result and decoding again fails. I reproduced it outside Sagax with a
  10-line test using only the public API: `Unmarshal` gives a local date in
  year 0, `Marshal` writes it as `-0001-12-31`, and `Unmarshal` rejects that.
  A genuine, low-severity Marshal/Unmarshal inconsistency. Details are kept
  privately and not reported anywhere; this repository only records that the
  oracle found a real inconsistency in a mature library.
- **Overshoot:** `--time 2m` took 163 s and 177 s on the two libraries with 10
  and 12 targets (a 10 s floor per target plus about 5 s of start-up per
  target). S1 allows 10 minutes, so it holds, but a time box that is exceeded
  by 50% is a defect.

## Second run (after fixes derived from the first; does not count)

Changes made after seeing the first run, nothing else: skip `Must*` functions
and map-typed receivers without a constructor; do not run targets whose
starting input already fails; fit the number of targets to the time box
including start-up cost (minimum 15 s each, 5 s overhead); read stack frames
from the failing goroutine only (reports for oracle failures had listed frames
of unrelated goroutines); explain a missing `go.sum` in plain language and tell
the user what to run (Sagax does not edit `go.mod`/`go.sum`).

| Library | wall | validated | findings | S1-S4 |
|---|---|---|---|---|
| yaml.v3 | 1 s | - | - | fail (go.sum; clear message now) |
| toml | 98 s | 3 of 3 | same true positive | ok |
| cbor | 135 s | 10 of 10 (6 run in the time box) | 0 | ok |
| uritemplate | 118 s | 2 of 2 | 0 | ok |
| gjson | 121 s | 12 of 12 (6 run in the time box) | 0 | ok |

The time box now holds (98-135 s for `--time 2m`), at the cost of running
fewer targets: with 2 minutes only the top 6 of 10-12 targets are fuzzed.

## Selftest

`sagax selftest` extracts an embedded module with one planted defect per
oracle and a correct twin for each, and runs the full pipeline on it.

| Check | Result |
|---|---|
| panic-index (`ParseHeader`) | caught |
| panic-nil (`Lookup`) | caught |
| stack overflow (`Unwrap`) | caught |
| unbounded allocation (`Reserve`) | caught |
| timeout (`Spin`) | caught |
| superlinear cost (`Join`) | caught |
| round-trip mismatch (`Decode`/`Encode`) | caught |
| 7 controls | no finding |

The retry exists because fuzzing is random: in three of the four selftest runs
the round-trip defect (and in one the allocation defect) was missed within
12-17 s with the machine busy, yet it was found in under 1 s in a later manual
run. A planted defect that is not hit
gets up to two more tries with a longer budget; controls are never retried.
Every retry is printed.

## Defects in Sagax found along the way (all fixed, in history)

1. Cost oracle false positive on a harmless 40-line parser: `runtime/metrics`
   allocation counters are flushed in span-sized steps, which appeared as a
   300 KiB "growth". Fixed with exact `MemStats` counters on the sampled check
   and the minimum of three measurements.
2. Reproduction mismatch: the harness handed the function a slice with spare
   capacity, so `b[1:4]` on a 1-byte input panicked in one run and not in the
   next. Fixed by clipping capacity to length.
3. A planted defect that did nothing: the allocation was never reported until
   the buffer was stored in a package variable, which suggests the compiler had
   removed the unused `make` (not confirmed by inspecting the assembly). The
   selftest exposed its own inert planted bug.
4. In the first selftest every harness was rejected by the planted-defect
   check. Resolving symlinks in the temp path (macOS `/tmp` is a symlink, and
   the overlay key must match the path the go tool sees) fixed it. The check
   failing loudly, rather than passing, is what exposed it.

5. The bounded-allocation oracle failed to reproduce its own findings: the
   fuzzer's minimizer shrinks an input to just over the limit, where a few KiB
   of unrelated allocation decides whether a replay fails. Fixed with 1 MiB of
   slack in the limit and confirmation by exact counters. This was found by the
   selftest ("saved input no longer fails") on the fourth run, after the
   real-library runs; the benchmark results above were produced before it, and
   no real-library finding was an allocation finding.

## What this does not show

- Nothing about finding rates: one true positive in five libraries in two
  minutes each is an anecdote.
- Nothing about ranking quality, larger modules (the largest here has 12
  targets), or platforms other than macOS/arm64.
- The S4 check was done by me; an independent reviewer was not involved.
- The pre-registration was tested against a rule I also wrote; a stricter
  external threshold was not used.

## Not built from the design (v0.1 scope)

Sandbox beyond screening by name and direct calls; a separate corpus store;
own input minimization (only `go test -fuzz`'s); regression-test generation
(the report tells the user how to copy the input); replay on the latest
upstream version; GitHub Action; cgo; any AI layer (interfaces only,
`internal/ai`); starting-input crashes are listed, not triaged.
