# Bandit + risk-prior slice scheduling (`SCHED=bandit`, `tools/fuzz-sched`)

Status: **implemented, default off, gain unmeasured on real targets.** The only
evidence is a simulator over invented targets (`fuzz-sched sim`). Nothing here claims
the bandit finds more on real code; `docs/PREREG-bandit-vs-static.md` fixes how that
will be tested.

## 1. What the runner already records, per target per slice

`fuzz-runner.sh` rotates `TARGETS` (sorted `pkg|FuzzFunc`) and runs one `go test -fuzz`
per slice. Slice length is static: `DURATION_<fn>` or `DEFAULT_FUZZTIME`, shrunk for
saturated targets only with `REWEIGHT_CONFIRM=on`.

| Data | Where | Per slice? | Notes |
|---|---|---|---|
| Go progress line: `elapsed`, `execs: N (R/sec)`, `new interesting: N (total: M)` | `$LOG_DIR/<fn>.log` (append-only) | yes, the last line is the slice result | `N` is new interesting inputs in this process; `M` is corpus size. Coverage percent is **not** printed. |
| Baseline warm-up line (`gathering baseline coverage ... now fuzzing`) | same log | yes | already used by `measured_warmup_secs` |
| Final `new interesting` per run | `$STATE_DIR/sat/<fn>`, last `SATURATION_WINDOW` (10) lines | yes | only written when `SATURATION_REPORT=on` or `REWEIGHT_CONFIRM=on`; no timestamp, seconds, execs or crash flag |
| Slice start, target, duration, crash/alert lines | `$LOG_DIR/rotation.log` | yes | `=== fuzzing <fn> (<pkg>) for <dur> ===`, with UTC timestamps |
| Exec rate | last non-zero `(K/sec)` in the log | yes | `measured_exec_rate` |
| Freeze lines | `$LOG_DIR/stalls/<fn>.stalls` | truncated per slice | `stall_summary` |
| Failing input | `testdata/fuzz/<fn>/`, copied to `$FINDINGS_DIR/<fn>`, `Failing input written to` in the log | when a crash happens | reverification result is only in `rotation.log` |
| Cores | `PARALLEL` | constant per rig | core-minutes = seconds x PARALLEL / 60 |
| Rotation position | `$STATE_DIR/rotation-pos` | | |
| Summary | `scripts/sat-summary.sh` | per rig | saturated / active / young counts from the `sat/` files |

**Not available today:** churn since last saturation, sink kind, trust boundary,
mutation survivors, coverage fraction. `scripts/fuzzing/targets.conf` (keyorix) has only
`pkg|Func|fuzztime`; the TRIAGE-CRASHER-1 `trust_boundary` column does not exist yet.
The sink kinds exist separately in keyorix `scripts/fuzzing/sinkmap/SINKS.tsv`.

The `sat/` history lacks seconds and crashes, so the scheduler keeps its own history
(`$STATE_DIR/sched/history.json`, one record per slice written by `fuzz-sched record`).

## 2. The scheduler

`tools/fuzz-sched` is a standalone Go program (stdlib only, own module).

```
fuzz-sched plan   -history H.json -targets T.txt [-meta M.json] [-config C.json] [-algo ucb1|exp3] [-seed N] [-json]
fuzz-sched record -history H.json -target FuzzX -seconds S -cores C -new-interesting N [-execs E] [-crashes K] [-corpus-total T] [-keep 5000]
fuzz-sched score  -targets T.txt [-meta M.json] [-config C.json]
fuzz-sched sim    [-seeds 20] [-hours 168] [-cores 4]
```

`plan` prints `target<TAB>seconds<TAB>reason` (`reason` is `floor`, `ucb1` or `exp3`).
It is a pure function of (history, targets, meta, config, algo, seed): same inputs, same
plan. Exit 2 with a one-line message on bad input.

**Reward** of a slice: `1 - exp(-(new_interesting / core_minutes) / scale)` plus
`crash_bonus` if the slice wrote a failing input, capped at 1. Bounded rewards are what
UCB1 and EXP3 assume; the squash stops one burst from outweighing everything else.

**Floor.** In every trailing `floor.window_seconds` of scheduled time each target is
owed `floor.seconds`. A target below its floor is served before the bandit decides
(highest prior first, slice `max(min_slice_seconds, owed)` capped at `slice_seconds`).
This is what keeps a currently quiet target alive and is why a cold start runs every
target once. `plan` refuses a configuration where `targets x floor > window`.

**UCB1** (default): index = `mean + c * sqrt(2 ln(T+1) / (n + m0))`, where
`mean = (m0 * prior_mean * prior + sum_rewards) / (m0 + n)`. The prior is `m0`
pseudo-pulls, so its weight fades as `1/n`: it sets the starting order only.
`ucb1.window > 0` keeps only the last W rewards per target (sliding window).
**EXP3**: initial weights are the prior scores; `p = (1-g) w/sum(w) + g/K`; weights are
rebuilt by replaying the history, so no state file is needed. Ties and sampling use a
PCG stream seeded by `(seed, newest seq)`.

## 3. Risk prior

`score = churn x sink x trust x survivors x uncovered`, printed per target by
`fuzz-sched score`:

| Factor | Input (`-meta` JSON, all optional) | Value |
|---|---|---|
| churn | `churn_lines`: lines changed in the package since the target's last saturation verdict | `1 + churn_weight * min(1, lines/churn_cap_lines)` |
| sink | `sink_kind` (`deserialize`, `fs-path`, `sql`, ...) | table `prior.sink_kind`, else its `default` |
| trust | `trust_boundary` (`external`, `authenticated`, `internal`, `unknown`) | table `prior.trust_boundary`; absent = `unknown` = 1.0 |
| survivors | `mutation_survivors` | `1 + survivor_weight * min(1, n/survivor_cap)` |
| uncovered | `coverage` 0..1 | `max(coverage_floor, 1 - coverage)`; absent = 0% = 1.0 |

An absent input is the neutral factor 1.0 (never a penalty), so with no meta file every
target scores 1.0 and the cold-start order is alphabetical. `trust` is a **stub** until
the TRIAGE-CRASHER-1 column exists in `targets.conf`; this PR does not read
`targets.conf` and does not generate the meta file (no churn/survivor/coverage
producer exists yet; that is follow-up work). Weights live in
`tools/fuzz-sched/weights.v1.json`; `version` must match what the binary reads, unknown
fields are rejected, `-config` selects another file (e.g. a tuned copy for an A/B).

## 4. Simulator

`fuzz-sched sim` replays synthetic targets with the real `plan` code and the same
per-pull luck for every strategy: saturating parsers, a stateful target with slow
steady finds (and a latent bug), a late-burst target (quiet, then bursts and unlocks a
bug), plus a mix and a mix with a deliberately wrong prior. It compares static
round-robin against UCB1 and EXP3 on the same budget. **It describes the invented
targets, nothing else.** Results are not stored in this repository.

## 5. Wiring (`SCHED=bandit`)

In `fuzz.conf` (all optional except `SCHED`):

```
SCHED=bandit                 # default off; any other value logs and runs the static rotation
SCHED_BIN=/path/fuzz-sched   # default: beside fuzz-runner.sh (build: cd tools/fuzz-sched && go build -o <runner dir>/fuzz-sched .)
SCHED_META=/path/meta.json   # prior inputs, optional
SCHED_CONFIG=/path/w.json    # weights, default embedded weights.v1.json
SCHED_SEED=1
```

With `SCHED` unset or `off` the runner takes the exact old path (one added
`[ "$SCHED" = bandit ]` test and one added line in `resolve_duration` that is inert
without `SCHED_SLICE_SECS`). The runner has no dry-run mode; the no-op is checked by
`tests/sched.bats` (flag off: identical `go` invocations, position file and log, no
scheduler state) and was also compared against the pre-change runner on the same fake
rig (see the PR body).

With `SCHED=bandit`, each loop iteration asks `fuzz-sched plan` for `(target, seconds)`,
runs that one target through the existing `run_target_group` (so crash handling,
reverification and `record_saturation` are unchanged), then calls `fuzz-sched record`
with the slice's measured seconds, `PARALLEL`, the last `new interesting` / `execs` /
`total` of that slice's log segment, and `crashes` = count of `Failing input written
to` lines. The rotation position then counts slices, so the once-per-cycle housekeeping
(sync, corpus sync, saturation report, rediscovery) runs every `len(TARGETS)` slices.

Failure handling (never stalls fuzzing): a missing/failed scheduler, an unusable plan or
a planned target outside the rotation logs `sched: ... static slice instead` and runs
the static slice. A slice with no progress line and no failing input is not recorded.

Interactions: planned slices ignore `DURATION_<fn>`, `REWEIGHT_CONFIRM` and
`CONCURRENT_TARGETS` (one target at a time). `deploy/deploy.sh` does not ship
`fuzz-sched` yet (follow-up; the runner falls back to static without it).

Known limits: a `crash` counts every `Failing input written to` line, before
reverification (a transient worker death can earn the bonus); the EXP3 replay assumes the
current target set (slices of removed targets are ignored); history is trimmed to the
newest 5000 slices.
