# Reproduction contract: what "reproduced" and "not reproduced" mean (draft, 2026-12-10)

Status: approved 2026-12-12. Implemented: `engine/repro` (modes, records, derived verdict, closing rule, `schema.json` with version and legacy marker), `engine/confirm.Reproduce` and `crbx-fz quick --reproduce` (cold-input x3, warm-function x1). Not implemented: starved mode (ops/, decision 2), the rig side (`fuzz-runner.sh`, `ops/fz-unverified-orch.sh`), the 300-run starved matrix, runner output of method/runs for `fz_replay` rows (they stay legacy). Registry: `registry/fz_repro.py` validates `repro.replays` entries (method, commit, date, runs, fails; legacy kept), derives the verdict and applies the closing rule (FIX-REGISTRY-VERDICT-1, the validation part). Inputs are named by record id and hash, never by bytes.

## 1. Problem

The word "reproduced" has meant three different things in the rig, the registry and the engine. Evidence from the 2026-12-10 review:

| Case | What the rig did | What was true |
|---|---|---|
| pgx RESGUARD alerts (alloc 1.44-1.67 MB vs ceilings 1.396-1.422 MB) | `reproducer_reverifies` replays the whole fuzz function warm (`go test -run '^Fn$'`): "clean" | All four reproducers fail deterministically, cold and warm. Cause (`FIX-PGX-BUDGET-1`, from the code): pgx v5.13.0 `pgproto3/data_row.go` allocates 24 bytes per claimed field from a 16-bit count before the body is checked (up to 1,572,840 bytes). The whole-function replay was "clean" only because the probe measures inputs 0, 32, 64 (`SampleEvery: 32`) and the reproducer is an off-cadence input that is never measured. A warm pool was not the cause. |
| `FuzzMySQLResponseMixing` (KFZ-2026-219 and later inputs) | single stored input, idle machine: "not reproduced" | fails only under CPU starvation: about 18 failures in 7,200 starved runs (0.25%), 0 in about 2,300 unstarved runs |
| 26 stored registry reproducers (16 functions) | n/a | 26 of 26 pass in cold, warm, 20 parallel and 20 starved modes; the same functions fail today on other inputs |

So "not reproduced" was a statement about one input and one mode, and was read as a statement about the finding.

## 2. Modes

Every replay is described by a mode. Four modes, each with what it can and cannot show:

- **warm-function**: the whole fuzz function in one process, seeds and saved inputs included. Shows logic failures that do not depend on process state. Cannot show: first-use costs, pool and cache effects, timing. Also: a budget probe that samples every Nth input (`SampleEvery`) does not measure an off-cadence reproducer, so a warm-function replay can pass for that reason alone; a replay that matters for budgets must measure the reproducer itself (a one-input run does).
- **cold-input**: a fresh process, one input (`-run '^Fn$/^input$'`). Shows deterministic failures including cold-start costs and budget breaches. Cannot show: timing and scheduling effects.
- **parallel**: N copies at once, normal priority. Shows shared-state and resource interference. Cannot show: starvation-only races.
- **starved**: N copies, `nice 19`, `-test.cpu 1`, about 2x CPU parallelism, `-test.count` K. Shows scheduling-dependent races (the MySQL case). Cost: highest; stateful backends (Postgres) need one copy at a time, so they are only partly covered.

## 3. What is recorded

For each (function, failure class, input, mode): `runs`, `fails`, tree commit, date, machine/arch. A verdict is derived, never typed:

- **deterministic**: cold-input, at least 3 runs, fails == runs.
- **transient**: fails > 0 and fails < runs in some mode; the rate is stored.
- **load-dependent**: fails only in starved (or parallel) mode.
- **not reproduced in {modes}**: fails == 0 in all listed modes; stored together with the upper bound on the failure rate.

Upper bound for zero failures in n runs at about 95%: 3/n (rule of three). Examples: 40 runs bound the rate at 7.5% (a 0.25% race shows zero failures in 40 runs with probability about 90%, so 40 clean runs prove nothing about it); 2,400 runs bound it at 0.125%.

The bare phrases "not reproducible" and "unknown-flaky" are not valid verdicts. A record may say "not reproduced in cold-input and warm-function, 3 and 1 runs, bound 100%", which makes the weakness visible.

## 4. Default matrix (proposal, costs are estimates, not measured)

- every new finding: cold-input x3 and warm-function x1 (cheap, always);
- every function in the "network protocol or timing" class: starved, at least 300 runs per function (bound 1%);
- a finding may be closed as false-positive or handled-elsewhere only with a derived verdict that names the modes it was checked in; an input that fails in any mode keeps the finding open.

## 5. Who implements what

- rig (`fuzz-runner.sh`, `ops/fz-unverified-orch.sh`): run the matrix, write the structure. `FIX-PGX-BUDGET-1` stopped before adding cold classification; when it resumes, align its names (deterministic / transient / flaky) with section 3.
- registry (`fz.py`): validate the structure; `FIX-REGISTRY-VERDICT-1` adds `method` (cold-input, warm-function, load, starved), commit, date, runs: align with section 2, keep "legacy" for old records.
- engine: `confirm` emits the same structure (a later change; starved mode may stay out of the engine and live in `ops/`).

## 6. Limits of the evidence

All replays ran on one machine and architecture (Mac arm64). Postgres-dependent targets were not starved. The MySQL case turned out to be a false positive of the oracle's own server fixture (a stalled first connection, `FIX-MYSQL-MIXING-1`, keyorix PR #5407), not a driver race; it still shows that an idle-machine replay cannot find load-dependent failures. The matrix sizes above are guesses until measured.

## 7. Decisions needed

1. Is a finding allowed to close on a verdict that does not include cold-input and starved (for protocol targets)? Proposal: no.
2. Does the engine's `confirm` get starved mode, or does it stay in `ops/`? Proposal: `ops/`.
3. Minimum starved runs per function: 300 (bound 1%) or more?

## 8. Decisions taken (2026-12-10, Andrei: "go with the recommendations")

1. A protocol or timing finding is not closed on a verdict without cold-input and starved.
2. Starved mode lives in `ops/`, not in the engine's `confirm`.
3. Minimum 300 starved runs per function (bound 1%).

## 9. Decisions taken (2026-12-12, by proposal; owner may override)

Andrei approved building this design on 2026-12-12. Section 8 records decisions 1-3 of section 7. Decisions the implementation had to take where the design is silent, each by the most reasonable reading:

1. **Bound per mode, not pooled.** The bound is 3/n per mode and the verdict shows the weakest (highest) one, capped at 100%. This is the only reading that gives the section 3 example "3 and 1 runs, bound 100%" (a pooled 3/4 would be 75%), and it keeps clean runs in one mode from vouching for another.
2. **Verdict order.** deterministic (cold-input, at least 3 runs, fails == runs) first; then not-reproduced (no failure anywhere); then load-dependent (failures only in parallel or starved); then transient (some mode with 0 < fails < runs); anything else is `failed-unsettled`, a fifth kind the design lacks (for example one cold run that failed, or a warm-only failure that failed every run). It keeps the finding open and cannot close.
3. **Closing rule.** `repro.CanClose(class, verdict)`: any failure in any mode keeps the finding open; a protocol or timing finding needs cold-input and starved runs and at least 300 starved runs (decision 3); a `legacy` record never closes a finding.
4. **Verdicts are derived per input hash**; records of different inputs are not summed.
5. **The engine emits the default matrix only when asked** (`crbx-fz quick --reproduce`), so `quick` is unchanged by default (four extra `go test` runs per finding). Making it the default is the owner's call.
6. **Machine** in a record is the OS name and **arch** the architecture (`linux`, `amd64`), not a host name.
7. **Legacy**: a document with `legacy: true` and a note and no records; it derives to no verdict.
