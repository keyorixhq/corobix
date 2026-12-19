# REDISCOVER-OWN-DEFECTS: pre-registered protocol

Status: DRAFT, written 2026-12-19 before any fuzz, health, mutation or model run on this
set. Anything marked `DECIDED BY ANDREI` is empty until Andrei fills it; nothing below is
run until then. After a first run starts, this file changes only by dated amendments at the
bottom; thresholds are never edited.

Question: do fuzzing arms (and harness variants) rediscover defects that we really had,
found and fixed in our own private code (no training-data contamination), and how fast?

## 1. Set

`set.tsv` (built by `build_set.py`, measured 2026-12-19 against 240 registry records):

| | rows |
|---|---|
| first-party, disposition active | 86 |
| of which source fuzz or differential | 37 |
| of which with a merged fix PR (selected) | 34 |
| status `feasible` (parent builds, harness compiles at the vulnerable commit, oracle observable) | 18 |
| status `needs-harness-rebuild` | 13 |
| status `infeasible` | 3 (non-Go SDK differentials) |

Of the 18 feasible rows only **11** can separate search engines: 9 have a native `Fuzz*`
target and 2 are backend-differential tests (`harness_kind` in `set.tsv`). The other 7 are
fixed regression tests (no input search); they are run once per harness variant, are not
5-repeat cells, and are excluded from every engine comparison. Rows 107 and 108 share one
parent and one fuzz target, and 044/045/046/048 share one parent, so the effective number
of independent vulnerable states is lower than the row count (14 parents for 18 rows).
Primary analysis unit = the row; the correlation is stated in the report, not corrected.

Selection is frozen by the commit hash of `set.tsv` at the time Andrei signs section 8.
Rows are never added or dropped after a run starts; a row whose control fails (section 4)
is reported as invalid with the reason, not silently removed.

## 2. Arms

| arm | what | status |
|---|---|---|
| A0 | stock native Go fuzzing (`go test -fuzz`) on the original harness | always |
| A1 | gosentry on the same harness | only if the pilot passes (below) |
| H1..Hk | harness variants as in the AI-layer experiment (AI-3 / AI-4 generated harnesses for the same target), run on the engine of A0 | `DECIDED BY ANDREI`: exact variant list |

Pilot for A1: `DECIDED BY ANDREI`. Proposal: gosentry builds at three feasible rows, runs
each control (section 4) for 2 minutes without `harness-error`, and reproduces the fix-PR
regression input on one row. Pass = all three. A pilot failure drops A1 and is reported.

Same harness file, same seeds, same machine class, same budget in every arm; only the
named factor differs. Seeds: the seed corpus committed at the vulnerable commit and nothing
else (no corpus from later commits, no registry crashers). `DECIDED BY ANDREI`: confirm.

## 3. Cell, budget, repeats

- Cell = (row, arm, repeat). Budget: **20 minutes wall clock per cell, 5 repeats** (minimum
  allowed 4, never fewer). Fixed fuzz flags, one worker count per arm (`DECIDED BY
  ANDREI`: workers, default `-parallel` = cores of the server class).
- Repeats differ by fuzz seed only: `-test.fuzzcachedir` is a fresh empty directory per
  cell, so no corpus carries between cells.
- Exact two-sided Mann-Whitney U on time-to-first-rediscovery within one row, per arm
  pair: smallest possible p is 0.10 with 3 repeats, 0.029 with 4, **0.0079 with 5**.
  A cell with no rediscovery is censored at 1200 s.
- Compute: engine rows x repeats x 20 min = 11 x 5 x 20 min = 18.3 server hours per
  engine arm (36.7 h for A0+A1), plus the same per harness variant; the 7 fixed-test rows
  add minutes. Cost per cell in EUR = cell wall hours x server hour price; the price is
  recorded separately, not baked into any table: `DECIDED BY ANDREI`: server class and
  EUR price per hour. Per-cell cost is written next to every result row.

## 4. Success, validity, controls

- **Rediscovery** (a cell succeeds) = the original oracle fires at the vulnerable commit:
  the harness assertion (property/differential) or panic that the finding harness raises
  fails the run. The `oracle` column of `set.tsv` names the check per row.
- **Validity check** (done after the cell, not counted as search time): the failing input
  is replayed against the fix merge commit with the same harness; it must pass there.
  A failure that also fails at the fix commit is a different bug, is recorded as
  `unrelated-failure`, and is not a rediscovery.
- **Control** per row: the same harness at the fix merge commit for one 20-minute cell on
  A0; it must not fail. A failing control makes the row invalid for every arm.
- A `harness-error` (build or setup failure) is rerun once, then the cell is invalid and
  listed.
- **Row credited** for an arm when >= 3 of its 5 repeats rediscover.
- Time-to-first-rediscovery = seconds from fuzz start to the first oracle failure
  (from the wrapper's timestamps, not from file times alone).

## 5. Pre-registered analysis

Primary: for each pair of arms, per-row credited/not-credited over the engine-comparable
rows (11), exact two-sided sign test on discordant rows.

Resolution limit, stated before data: with all discordant rows in one direction, 3 rows give
p = 0.25, 5 rows give p = 0.0625, 6 rows give p = 0.031. **A difference of fewer than 6
discordant rows between two arms, all in one direction, cannot reach p < 0.05 by an
exact two-sided sign test, so smaller differences are observations only** and are
reported without a significance claim. Mixed directions need more: 7 against 1 is
p = 0.070, 8 against 1 is p = 0.039.

What 11 rows can and cannot resolve: it can resolve a large difference (about 6 of 11 rows
or more going one way, i.e. a gap of roughly 55 percentage points in credited fraction).
It cannot resolve modest effects (gaps under about 50 points), cannot say anything about
single defect classes (classes have 1-3 rows), and cannot support a claim for "defects
in general": it is 11 rows from one codebase, mostly storage-fault and connector classes.
Secondary, per row with 5 repeats per arm: Mann-Whitney on time-to-first-rediscovery
(descriptive; many rows means many tests, no correction is claimed, p-values are
descriptive). Fixed-test rows: pass/fail table per harness variant only.
Confidence intervals: Wilson 95% on credited fractions are reported next to every count.

## 6. Secondary metric: reach versus trigger (borrowed from Magma)

For every feasible row `set.tsv` has a `reach_marker` (`file:line` at the vulnerable
commit): the first line of non-test Go code that the fix PR changes (hunks that only touch
imports or comments are skipped; `marker_conf` is `single-pr` or `shared-pr`; for a
shared PR the marker is the first hunk in the package the registry names for that row and
may belong to a sibling defect of the same PR, so such rows are flagged). Fixed before any
run; no instrumentation exists in any vulnerable checkout.

Per cell, a later run records two times:

- **time to TRIGGER**: the original oracle fires (section 4).
- **time to REACH**: the first moment an input covering the marker line exists.

Reading: reached but never triggered -> the oracle or the input values are the problem;
never reached -> the input generator or the harness plumbing is the problem; triggered
without reaching is impossible and is flagged as a wrong marker.

Procedure for REACH (replay, no instrumentation of the fuzzed binary, so the fuzzer's
feedback is unchanged). Designed here, not run. On the server day, per cell, after the
fuzz run, in the pinned vulnerable tree (`pin.sh <id>`, worktree mode) with the harness
copied in as `set.tsv` says:

1. The fuzz cache directory of the cell (`-test.fuzzcachedir <dir>`) holds one file per
   coverage-increasing input; their mtimes are the discovery times. Sort by mtime,
   `t0` = fuzz start stamp from the wrapper.
2. Coverage is monotone in the set of replayed inputs, so binary-search the smallest
   prefix k of the sorted corpus that covers the marker:
   `mkdir -p $W/replay/FuzzX && cp <first k files> $W/replay/FuzzX/`, then run in a
   scratch copy whose `testdata/fuzz/FuzzX/` is that directory:
   `go test -run '^FuzzX$' -count=1 -covermode=set -coverpkg=<package of the marker> -coverprofile=$W/c.out ./<pkg>`
   (replay of a corpus directory runs each file as a seed; no fuzzing happens).
3. `python3 marker_hit.py $W/c.out <reach_marker>` prints HIT / MISS / NOBLOCK
   (NOBLOCK = line not in any instrumented block: fix `-coverpkg`, not a result).
4. time to REACH = mtime of the k-th file minus `t0`; MISS for k = all files = never
   reached in that cell. Seeds from the vulnerable commit count as reached at 0 s and
   are checked first (k = 0).
5. For differential and fixed tests (no corpus), REACH is one plain run of the harness
   with the same `-coverprofile` flags: HIT or MISS.

`marker_hit.py` is a pure parser with a built-in self-test (`--selftest`), it runs no
harness. Rows whose marker cannot be determined: 3 of 34 (KFZ-2026-057, -058, -059: non-Go SDK
repo, reason in `marker_note`); all 18 feasible rows and the 13 rebuild rows have one.

## 7. Reporting, hygiene

- Per row and arm: repeats credited, REACH and TRIGGER medians (censored at 1200 s),
  cost EUR, cell count, invalid cells with reason. Whole table, no cherry-picking.
- Nothing from registry prose, crash bytes or reproducers goes into reports or logs:
  ids, classes, hashes, PR numbers, paths, sha256 only. Crash inputs found in a run stay
  on the rig and are named by sha256.
- The experiment is internal; nothing is published (private repo, no public mention).
- Registry source data is read-only; the registry snapshot used (git hash of
  keyorixhq/fuzz-corpus) is recorded in `README.md` at run time.
- Server runs follow PVE-BENCH-LOCK; raw per-cell data is copied back with a SHA-256
  manifest.

## 8. Fields only Andrei fills

| field | proposal | value |
|---|---|---|
| go / no-go to run | after this PR is reviewed | go for the gosentry pilot and arm A0 only; each run still needs a separate go (decided 2026-12-19) |
| budget per cell, repeats | 20 min x 5 (min 4) | 20 min x 5 (decided 2026-12-19) |
| arm list and harness variants (H1..Hk) | A0, A1 if pilot passes, AI-3 and AI-4 harnesses | A0 now; A1 only if the pilot passes; H1..Hk postponed until the AI-layer experiment is approved (decided 2026-12-19) |
| gosentry pilot pass criterion | section 2 proposal | section 2 proposal accepted (decided 2026-12-19) |
| seed policy | vulnerable-commit seed corpus only | vulnerable-commit seed corpus only (decided 2026-12-19) |
| server class, workers per cell | one bench-VM class, default parallel | same bench-server class as the measurement day (EM-I120E-NVMe, 8 cores / 16 threads); `-parallel 8` (physical cores), one cell at a time (decided 2026-12-19) |
| server hour price (EUR) | recorded separately | 0.36 EUR/h taken from the measurement-day runbook, to be re-checked with `scw` at order time and recorded in README.md (decided 2026-12-19) |
| whether the 13 rebuild rows get a harness rebuild first | after the 18-row result | after the 18-row result (decided 2026-12-19) |
| whether the 7 fixed-test rows are in the harness-variant arm | yes, 1 run each | postponed together with H1..Hk (decided 2026-12-19) |
| date set.tsv is frozen | at sign-off | at the go for the first cell (decided 2026-12-19) |
