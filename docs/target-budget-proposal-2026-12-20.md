# Target budgets from yield data (TARGET-BUDGET-1), 2026-12-20

Status: **stopped after the data-quality section.** There is no proposed `BUDGET.tsv` in this PR, and that is the
result: the data to set budgets from does not exist yet. Nothing here claims that any budget split would find more
defects.

## 1. Data quality (read first)

All numbers were taken on 2026-12-20 from `keyorixhq/fuzz-corpus` main (`8e89a4d31`), `keyorixhq/keyorix` main
`scripts/fuzzing/targets.d`, and `docs/found-by-proposal-2026-12-19.tsv` in this repo (FINDING-TARGET-LINK-1, #176).

| fact | number |
|---|---|
| records in `registry/findings` | 241 |
| active records | 147 |
| records with a `found_by` field (any value) | **0** |
| targets in `targets.d` (`*.conf`) | 504 |
| entries in `BUDGET.tsv` | 18 (11 high, 7 low; every other target is the medium default) |

`found_by` exists as a schema and a read-only proposal (#176). The proposal was never applied by a data PR, so the
registry itself says "unknown" for every target. Counted the only way possible today, from the proposal TSV
(159 rows covering all 147 active records):

| proposal confidence | rows | distinct proposed target ids | of those, ids that exist in `targets.d` |
|---|---|---|---|
| high | 33 | 30 | 16 |
| low | 45 | 37 | 19 |
| none | 81 | - | - |

So at most 16 of 504 targets (3%) have a defect credited with high confidence, and 81 of 159 rows (51%) have no
attribution at all. Repeat attribution is rare: the most credited target has 2 defects, and only 3 ids have 2.
Fourteen high-confidence ids are not in `targets.d` (library or conformance targets under other names), so they
cannot be joined to a budget line without a human mapping.

Other inputs, checked:

- **Kill-rate per target:** HEALTH-OPERATORS-1 (#163) is merged and `health.Report.KillRate()` exists in code, but no
  stored per-target kill-rate output exists in any repo I can read. Unknown for all 504 targets.
- **Execs and wall time per target:** `telemetry` has an `execs` field and `cost.json` has `hours`, but the only
  committed campaign results are two 2026-09-19 measurement directories (`results/keyorix-fuzz`,
  `results/dashdiag-fuzz`), which hold throughput and time-to-find CSVs, not per-target campaign records. Unknown
  for all 504 targets.
- **Last-new-coverage date or plateau signal:** not in any file I can read. Unknown.
- **`BUDGET.tsv` keys:** the 18 lines are keyed by file name with the `.conf` suffix (for example
  `internal-notary__FuzzVerifyReceipt.conf`), while the proposal TSV uses ids without it. A join must normalise this.

Conclusion: of the four evidence columns the rule needs (credited defects, kill-rate, CPU spent, plateau), one is
partly there (credit, for at most 3% of targets) and three are empty. A budget derived from this would be built on
about 16 data points that the registry does not even record, and would mostly measure how the 2026-12-19 proposal
script reads titles. The 18 existing hand-set lines would be overwritten by "no evidence", which is worse than
leaving them.

## 2. The rule, fixed before any numbers are joined

Written now so that it cannot be tuned to the outcome. Apply it unchanged once the data exists.

Inputs per target: `credited` (active records with `found_by.target_id` equal to the target, `unknown` never counted
as zero), `last_credit_days`, `kill_rate` (when measured), `cpu_hours`, `plateau` (yes/no/unknown), `current`.

1. **Pinned high:** a hand-maintained list (`pinned-high.txt`, one target id per line, reason in a comment). A pinned
   target is high whatever the data says.
2. **Unknown stays:** a target with no `found_by` credit data AND no `cpu_hours` keeps its current priority.
   Never moved on absence of data.
3. **High:** `last_credit_days <= 180`, or `kill_rate` in the top quartile of measured targets and `plateau` is not yes.
4. **Low:** `credited == 0` over a window of at least 180 days of CPU, `plateau` is yes, and `cpu_hours` above the
   median of targets with data.
5. **Medium:** everything else.
6. A move needs the evidence printed next to it in the change table. Only one step at a time (high to medium to
   low), never high straight to low.

Weaknesses, stated up front:

- A target guarding a critical parser may deserve high without findings: that is the pinned list, and it must be
  kept by a person; a long pinned list makes the rule decorative.
- **Survivorship:** a target that found everything early looks idle and gets demoted exactly when it has been
  worked out (or because the fix landed). Rule 3 rewards recent finds, so it favours new code over hard code.
- Credit is attributed after the fact and incompletely (see section 1); a target the proposal could not name is
  silently undervalued.
- Small numbers: with 147 active records over 504 targets, a quartile of "targets with credit" is a handful of
  targets. A top-quartile cut on kill-rate is only meaningful once kill-rate exists for most targets.
- CPU "above the median" punishes targets that are just slow per exec.

## 3. What would unblock this

1. A data PR that applies the #176 proposal (human review of the 33 high and 45 low rows, and a decision for the 81
   with none) so that `found_by.target_id` is real. Target: at least 80% of the 147 active records with a value other
   than `unknown`. Owner: Andrei, data repo `keyorixhq/fuzz-corpus`.
2. Per-target campaign records stored where a script can read them: `crbx-fz record` output (execs, hours) kept per
   campaign, and `crbx-fz health` kill-rate saved per target. Without them the CPU and kill-rate columns stay empty.
3. A plateau signal per target (date of last new coverage) in the same place.

## 4. How the effect would be measured (not measured)

The effect of a data-driven split on defect yield is **not measured and nothing here says it would be better**. The
test: keep the total CPU fixed, run the old split and the new split for the same fixed period (for example 8 weeks,
alternating or on matched rigs), then compare credited defects and new-coverage edges per CPU hour. With the yield
seen so far (single digits of credited defects per quarter) such a comparison will usually be inconclusive; report
the counts, not a verdict.

## 5. Not delivered, on purpose

The analysis script, its unit tests on synthetic data and the proposed `BUDGET.tsv` are not in this PR. The brief says
to stop after this section when most records are unknown, and a script written now could only be tested on synthetic
data and run on empty input. They should be built in a follow-up after item 1 of section 3 lands.
