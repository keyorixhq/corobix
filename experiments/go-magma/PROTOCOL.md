# Go Magma: protocol skeleton (pre-registration draft)

This is a skeleton. Arms, cells, the credit rule and the analysis are the ones in
[`experiments/rediscover-own/PROTOCOL.md`](../rediscover-own/PROTOCOL.md) (branch
`rediscover-own-defects-1/set`), and this file does not repeat them. It records only what differs for public
rows, plus the fields that must be fixed before the first run. Nothing here has been run.

## 1. Rows

- The rows are `candidates.tsv` with `status` `feasible`, `feasible-modinit` or `feasible-toolchain`, after the
  replay gate (SELECTION.md rule 7). Private rows (the rediscover set and our registry's upstream records,
  `own-upstream-ids.tsv`) are joined by id with `visibility=private`. Columns shared with
  `rediscover-own/set.tsv` have the same names and meaning: `id`, `class`, `module`, `vulnerable_parent`,
  `harness_at_vuln`, `oracle`, `reach_marker`, `builds`, `status`, `reason`.
- Strata `input` and `concurrency` are analysed separately and never pooled. A concurrency row is
  credited by its leak or deadlock oracle under a controlled schedule. It never counts in an
  input-fuzzing comparison.

## 2. Dev / held-out split (fixed seed)

- Seed string: `go-magma-1/split/v1`. Key per row: `sha256("go-magma-1/split/v1:" + id)` as lowercase hex.
- Rows are grouped by (stratum, class). Within a group, rows are sorted by key. The first
  `floor(0.4 * n + 0.5)` rows are `dev` and the rest are `held-out`. `build_candidates.py` computes this.
  Private rows get their split the same way when they are joined.
- Harness development, arm tuning and pilot runs use `dev` only. `held-out` rows get harnesses written
  blind to any result, are frozen together with the dev harnesses, and are run once for the reported numbers.
- Changing the seed or the share is a protocol amendment with its own commit.

## 3. Harness freeze

- One harness per row, written against the vulnerable parent through public API (SELECTION.md rule 4).
  Where `harness_at_vuln` shows that a fuzz function already exists, that function is the harness.
- Before the first cell of any arm, every harness file and its seed corpus is recorded by sha256 in a
  `harness-freeze.tsv` (id, path, sha256). That commit hash goes in the run log. Every arm uses the
  identical file. A change after the freeze voids every cell already run for that row.
- The reach-marker instrumentation is the same in every arm (see section 4) and is not part of the harness.

## 4. Metrics: REACH and TRIGGER

- **REACH**: the time from the start of a cell to the first execution of the `reach_marker` line (the
  first changed line of the fix, in vulnerable-parent coordinates). This is measured by a coverage
  counter on that line only, polled from outside the target. It follows rediscover-own PROTOCOL
  section 6.
- **TRIGGER**: the time to the first input (or schedule) on which the row's oracle fires:
  - `panic`: an unrecovered panic whose top frame lies in the fix diff's files.
  - `timeout`: one execution over 10 s.
  - `oom`: an RSS above 2 GiB, or an allocation bound written in the harness.
  - `differential` / `property`: the harness assertion fails.
  - `leak`: a goroutine left over after the harness function returns (goleak-style).
  - `deadlock`: every goroutine is blocked, or the harness watchdog fires.
- **Rediscovery**: TRIGGER fires, and the triggering input does not fire the oracle at the fix commit.
  The fix-side replay runs at most 5 times, and 0 of 5 is required. An oracle firing for another reason
  is a "foreign finding": it is logged by id only and does not count.
- A cell with no rediscovery is censored at the budget. REACH without TRIGGER is reported separately.

## 5. Repeats and thresholds (exact, pre-computed)

- 5 repeats per (row, arm), and never fewer than 4. The budget per cell is as in rediscover-own
  (20 min, DECIDED BY ANDREI).
- A row is credited to an arm when at least 3 of its 5 repeats rediscover (2 of 4 if a repeat is lost).
- **Primary: sign test** over the discordant rows (rows credited to exactly one of two arms), two-sided,
  exact binomial with p = 1/2. The minimum number of rows in the winning direction for p < 0.05:

  | discordant rows n | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 |
  |---|---|---|---|---|---|---|---|---|---|---|---|
  | wins needed | impossible | 6 | 7 | 8 | 8 | 9 | 10 | 10 | 11 | 12 | 12 |

  At least 6 discordant rows are needed before any comparison can be significant. A stratum with fewer
  feasible rows reports descriptively only.
- **Secondary, per row: exact two-sided Mann-Whitney U** on TRIGGER time (censored at the budget, with
  ties at the censoring value). p < 0.05 needs U ≤ 2 for 5 vs 5 (p = 0.0317), U ≤ 1 for 4 vs 5
  (p = 0.0317), and U = 0 for 4 vs 4 (p = 0.0286). The same test is reported for REACH.
- There is no correction across rows for the secondary test, so it is labelled exploratory.

## 6. Contamination and canary

- `post_cutoff_2026_06=yes` marks rows whose advisory date (or the fix date, when no advisory date is
  recorded) is on or after 2026-07-01. Model-assisted arms (harness writing by a model) report
  post-cutoff and pre-cutoff rows separately. The post-cutoff rows are the ones that cannot be in the
  training data. A difference that exists only pre-cutoff is treated as possible memorisation.
- Harness prompts for model-assisted arms never contain the fix diff, the advisory text or the issue
  text. They contain only the module, the package and the vulnerable-parent hash. The prompt file is
  frozen by sha256 with the harnesses.
- Canary: the run log records the canary string from rediscover-own section 7. The manifest itself is
  identifiers only (see LICENSING.md).

## 7. Hygiene

- No crash bytes in logs, reports or the repository. Logs hold row id, arm, repeat, times, the oracle
  kind and the sha256 of the triggering input. Inputs stay on the run host's scratch disk and are
  deleted with it.
- Third-party code runs only on the server day, inside the run sandbox (no network, CPU and memory
  limits per cell). It never runs on a workstation.
- No benchmark numbers go into repository docs. Results go to the session report.

## 8. Fields only Andrei fills

| field | proposal | status |
|---|---|---|
| arms for the first server day | as in rediscover-own section 2 | DECIDED BY ANDREI |
| budget per cell | 20 min x 5 repeats (min 4) | DECIDED BY ANDREI |
| rows in the first matrix | dev rows of the input stratum (see the session report) | DECIDED BY ANDREI |
| whether the concurrency stratum runs at all in round 1 | no (schedule-fuzzing arm not built) | DECIDED BY ANDREI |
| publication of the manifest | not before LICENSING.md conditions hold | DECIDED BY ANDREI |
