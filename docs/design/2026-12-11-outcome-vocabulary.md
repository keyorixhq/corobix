# One outcome vocabulary (ENG-RIG-3B, step 1)

Status: implemented in `engine/outcome`. Part of `2026-12-11-one-rig-oracle-health-plant-unification.md`, step 3.

## Decision

The eight words of the design (`killed-by-seeds`, `killed-by-fuzz`, `survived`, `harness-error`, `control-failed`, `wrong-marker`, `skip`, `known-blind`) are defined once, as `outcome.Outcome`. `outcome.Table` maps every word the engine and oracle-health.sh write today onto them; `outcome.Map` applies it. The table is printed in `engine/README.md` and a test keeps both equal.

## What is not renamed

Files that other tools read keep their words. `results.tsv` of `plant` already uses four of the eight; the other four appear only in runs that could not exist before (`--mode seeds`, `--entries`). `controls.tsv` keeps `control-ok` and `control-FAIL(<outcome>)`, the telemetry keeps `control-ok`, `control-FAIL:<outcome>` and health's `ok`, `failed`, `killed`, `not-built`, `inconclusive`. Consumers that want one vocabulary call `outcome.Map`.

In-repo readers checked: `experiments/ai-harness-5/run-heldout.sh` only writes `results.tsv`/`controls.tsv` (the same format, including `control-FAIL(...)`); nothing in the repo parses the two trailing columns added in PR #92 (`rerun`, `first`). No new column was added: the flags of the new modes (skip reason, known-blind cleaning hint, marker failures) go into the existing `detail` column.

## Judgement calls

- `control-ok` maps to `survived`: the vocabulary has no "passed" word, and the control run passing is exactly "the harness saw nothing".
- health's `not-built` and `inconclusive` for a changed copy are `harness-error` (they say nothing about the defect); for the control they are `control-failed`.
- oracle-health's `BLIND-FIXED` is `killed-by-seeds`; the keyorix list entry that made it known-blind is flagged in the detail so it can be removed.
