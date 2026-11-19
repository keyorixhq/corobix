# Mutation testing: resumable runs (MUTD-1..3), backlog (2026-11-18)

Where it belongs: mutation testing is test-quality work, adjacent to the fuzzer backlog through I4 (oracle health, `oraclehealth`) and the wave-3 idea "mutation testing of the fuzzers" (`2026-09-18-novel-fuzzing-ideas-wave3`). Master tracker entry is in `~/proj/prompts/BACKLOG.md` (MUTD-1..3); this doc is the reasoning.

## Why (measured, pve01 CT 100, 2026-11-05 study + 2026-11-18 observation)
- `internal/core` full run: ~148 s per mutant at 1 worker, ~92 s at 2 workers (1.55x, 3 workers OOM). Full suite (~256 s) per surviving mutant dominates; build+link is ~23 s.
- A full pass over core is about 7 days at 2 workers, the timer is weekly, so a run never finishes before the next. gremlins cannot resume: stopping loses everything (2026-11-18: run started 2026-11-17 05:00 UTC, 20 h in, 312 KILLED / 39 LIVED; the service is `disabled` but the timer fired).
- gremlins cannot select mutants by ID; `--diff` selects 0 mutants in this build; file exclusion (`-E`) and JSON output (`-o`) work.
- Mutation score is not a vulnerability signal (Sagax post-mortem); it finds weak tests. Security-scope run (A5): 650 of 1049 mutants in 16.5 h, 564 KILLED, 86 LIVED.

## Tasks
- **MUTD-1 (P3, Sonnet, pve01 or any host)**: resumable driver around gremlins. One run per file (exclude all other files with `-E`), result JSON per file into a ledger keyed by (file sha, package test-tree sha, gremlins version, flags). Interrupt loses at most one file; rerun skips unchanged keys; after a PR only changed files rerun. Acceptance: kill the driver mid-run, resume, verdicts identical to an uninterrupted run on a 3-file sample; measure the per-file overhead of the repeated coverage pass (unknown today; may hurt small files). Red-proof: change a file, its key must invalidate.
- **MUTD-2 (P3, after MUTD-1 measurements)**: per-mutant test selection. Build a line to tests map from coverage profiles, run only covering tests per mutant (small `go/ast` mutator or patched gremlins; `--diff` cannot be used). Risk: a test can kill a mutant without covering its line (shared state), so verdicts must be compared with the full-suite run on a sample before trusting it; report the disagreement rate.
- **MUTD-3 (P3, blocked on the startup-program cloud account for the full scope)**: security-scope run (about 1049 mutants, ~26 h) split across nights by MUTD-1's ledger, before-release check; widen PACKAGES one at a time as in the existing cloud-move item.

## Open decision for Andrei
Stop the current core run (20 h lost, it cannot finish in a week) and re-disable the timer. Not done yet: waiting for the go.

## Antipattern distilled
A long-running tool that cannot resume, scheduled on a period shorter than its runtime, never produces a result. Check runtime vs schedule period before enabling any timer, and prefer tools (or wrappers) whose unit of work is checkpointed.
