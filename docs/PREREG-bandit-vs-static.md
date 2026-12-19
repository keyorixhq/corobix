# Pre-registration: bandit vs static slice scheduling on pve01 (NOT RUN)

Written before any real-target run. **The gain of `SCHED=bandit` is unmeasured on real
targets.** Simulator output (`fuzz-sched sim`) is about invented targets and is not
evidence for this question. This file is to be edited only to fill in the "Frozen at
start" values before the first run; any other change after data exists must be listed
in an "Amendments" section with a date and the reason.

## Question

Does `SCHED=bandit` find more distinct crashes and more new-interesting inputs per
core-hour than the static rotation, on the same target set, cores, budget and starting
corpus?

## Design

| | |
|---|---|
| Arms | A = `SCHED=off` (static rotation, current rig `fuzz.conf`), B = `SCHED=bandit` (default `weights.v1.json`, neutral prior: no `SCHED_META`, `SCHED_SEED=1`) |
| Host | pve01 under PVE-BENCH-LOCK; one arm at a time, never in parallel with other load |
| Cores / budget | identical in both arms: same `PARALLEL`, same wall-clock budget per run (proposal: 72 h), same target set and `EXCLUDE` |
| Repeats | 3 per arm, run order interleaved A B A B A B |
| Start state | each run starts from the same corpus snapshot and the same runner and target commit; `STATE_DIR` wiped (so no `sat/` or `sched/` history leaks across runs) |
| Frozen at start | runner sha256, `fuzz-sched` sha256, `weights.v1.json` sha256, targets list, corpus snapshot sha256, Go version, `PARALLEL`, budget |

## Metrics

1. **Primary: distinct crashes per core-hour.** Distinct = distinct failure signature
   (the runner's `slice_failure_signature` / reproducer hash after reverification), per
   run, divided by `budget x PARALLEL`. Transient worker deaths that do not reverify do
   not count.
2. **Secondary: new-interesting inputs per core-hour**, summed over all slices from the
   Go progress lines. *Caveat:* this is the quantity the bandit is optimising, so a win
   here is expected by construction and is weaker evidence than the primary metric.
3. **Guardrail: per-target share of time** (from `rotation.log`) so starvation or a
   runaway share is visible; every target must have run at least its floor.

## Decision rule (fixed in advance)

Report all six run values and the three paired differences (B - A, in run order). With
n = 3 and crashes being rare events, the A/B can only detect large effects; no p-value is
computed and a null result means "no evidence of a difference", not "no difference".
Adopt `SCHED=bandit` as a default for a rig only if, in at least 2 of the 3 pairs,
distinct crashes per core-hour of B >= A **and** the sum over the three pairs of B's
new-interesting per core-hour is not more than 10 % below A's. If the primary metric is
zero in all six runs, the experiment is inconclusive on crashes and nothing is adopted
on that basis. A single run is never a basis for adoption. No parameter or weight is
changed between repeats.

## Procedure (not executed)

1. Build `tools/fuzz-sched` at the frozen commit; record hashes above.
2. Per run: restore the corpus snapshot, wipe `STATE_DIR`/`LOG_DIR`, start the runner
   with `~/.claude/scripts/spawn.sh` and a TTL equal to the budget, wrapped in
   `caffeinate -i` where applicable.
3. After each run: collect `rotation.log`, per-target logs, `findings/`, and for arm B
   `sched/history.json`; tar them on the host, copy off with `kssh --cp`, verify
   SHA-256 on both sides, record in `raw/MANIFEST.sha256`.
4. Compute the metrics with a script committed before the first run; publish raw data
   and the six values together.

## Not covered

A meta file (churn, survivors, coverage, trust boundary) is not part of this A/B: no
producer exists yet. A second A/B with an informative prior needs its own pre-registration.
