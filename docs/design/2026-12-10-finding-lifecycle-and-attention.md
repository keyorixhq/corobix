# Finding lifecycle and attention budget (draft, 2026-12-10)

Status: draft for review (2026-12-10). Inputs are named by record id and hash, never by bytes.

## 1. Why

Two failures of 2026-12-10 had the same shape: a state with no consumer.

- `fz-unverified` re-checked the first 40 inputs alphabetically each day; results for 12-08..12-10 hold 46 ERROR and 67 NOT-REPRODUCED and no pgx, MySQL or Mongo input. Nobody noticed because nothing measured which functions the job reached.
- The "unverified failure" alert repeated every time it ran, with the same text, and asked for attention without saying what to do; at the same time its "reproducer reverifies" check said "clean".

First-party registry shape: 155 records, 86 active, 43 false-positive, 22 handled-elsewhere, 4 not-reportable; 15 of the 22 handled records rest on a replay that cannot show the failure class.

## 2. States

signal -> unverified -> classified -> {confirmed, false-positive, handled-elsewhere, not-reportable} -> closed.

- **signal**: a fuzz or oracle failure line. Owner: rig.
- **unverified**: the reproducer did not re-verify, or no reproducer exists. Owner: rig; leaves the state only with a contract verdict (cold-input and, for protocol targets, starved). Time limit: `recheck_by`.
- **classified**: a cause class exists (oracle, budget, harness, environment, product, upstream). Owner: registry.
- **confirmed / false-positive / handled-elsewhere / not-reportable**: registry disposition, each with a structured verdict (method, commit, runs, date).
- **closed**: fixed with a regression test, or a false-positive whose cause was fixed.

Rules: every transition names its consumer (the job or person that reads the new state); a state with no consumer is not allowed in the table. "unknown-flaky" is not a final state: it is `unverified` with a `recheck_by` date.

## 3. Attention budget

What reaches Andrei is separated by who must act:

- **Needs a decision** (`fya:`): a finding that is confirmed and not handled, a verdict that blocks a release, a recheck_by overdue for a protocol target. At most N per day (proposal N = 5); above N, a digest line with the count and the list location, not N+1 messages.
- **Informational** (no `fya:`): state counts, new false positives with their cause, jobs that ran. Visible in a daily digest, never as a push.
- **Never**: a repeat of an unchanged alert. Rule from `FIX-PGX-BUDGET-1`: at most one alert per target per 24 h; extend it to every alert class.

An alert states: what failed, in which mode it was verified, what the system will do next, what (if anything) is asked of the reader.

## 4. Coverage of the pipeline itself

Each job that checks findings reports what it did not reach: functions with open unverified entries vs functions reached today, errors by cause (not only a streak), and entries stuck in one state longer than their limit. Proposal: one line in the daily digest, and a warning when the reached share of functions with open entries is below 100% for two days in a row. This would have shown the `fz-unverified` blindness on 12-08.

## 5. Open points (not verified)

- N = 5 and the 24 h dedupe window are proposals, not measured against the real volume of alerts.
- The current alert volume per day by class has not been counted; the first step of any implementation is that count.
- How this maps onto the harness's own queue and ask system (`kx-asks`, `fya` flow) was not checked.

## 6. Decisions needed

1. Value of N and the digest format.
2. Whether `recheck_by` default is 30 days for all, or shorter (7 days) for protocol targets.
3. Who owns the "pipeline coverage" line (rig digest vs registry check).
