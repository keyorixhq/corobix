# AI-HARNESS-5: held-out planted defects

Twenty realistic defects (4 per target) against clean copies of the libraries
the AI-3 and AI-4 harnesses target, written without looking at either harness or
at any surviving-mutant list. Nothing here was fuzzed or run against a harness.

Libraries: pkcs7 `a476de3098e4`, jwt `v5.4.0`, go-toml `v2.4.3` (Go module cache).

| file | purpose |
|---|---|
| `gen-patches.py` | defect specs P01..P20; writes `patches/Pnn.patch` and `defects.tsv` |
| `defects.tsv` | id, target, file:line, a-priori difficulty, one-line description |
| `witness/<lib>/heldout_witness_test.go` | one test per defect: passes clean, fails with the defect |
| `mkclean.sh` | clean library copies without upstream `*_test.go` |
| `prove.sh` | runs every witness clean and patched (Mac-safe, no fuzzing) |
| `run-heldout.sh` | the fz-runner run (never run on the Mac); `--check-layout` first |

## Pre-registered thresholds (fixed before any harness run)

Per generation g in {AI-3, AI-4}: `K_g` = defects killed (by seeds or by fuzz)
out of `N` valid defects. A defect is invalid for a generation when that
generation's clean-library control for the same library fails or the run ends in
`harness-error`; invalid defects are listed and excluded from `N`, and a
`harness-error` is rerun once before it is excluded.

**AI-4 generalises** when all hold:
1. `K_4 / N >= 0.70`;
2. `K_4 - K_3 >= 3` (the strengthening carries over to unseen defects);
3. every target has at least 2 AI-4 kills (no target left blind);
4. all AI-4 controls are `control-ok`.

**AI-4 is fitted to the mutants** when any holds:
1. `K_4 / N <= 0.45`;
2. `K_4 - K_3 <= 0`;
3. the AI-4 mutation score read from the AI-4 report by the coordinator exceeds
   `K_4 / N` by 0.30 or more.

Anything else is **inconclusive**: report the numbers, do not claim either.
The a-priori difficulty split (easy/medium/hard) and the mutation-operator vs
other split are reported as breakdowns, not as decision criteria.
