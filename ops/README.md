# ops — fuzzing pipeline operations (private)

Everything that runs the fuzzing pipeline on our own infrastructure. The public repo (keyorixhq/corobix) keeps the generic engine; fuzz-corpus keeps data only.

- `triage/` — crasher triage on fz-orch (moved from fuzz-corpus `scripts/triage`)
- `fz-progress-orch.sh` — weekly third-party progression: fz-orch orchestrates, fz-runner executes
- `deploy/fz`, `deploy/mac` — host-specific configs (rig aliases, runner paths, host lists) for the orchestrator/runner zones; the public corobix repo only ships `*.example`

`registry/`, `harnesses/` and `scripts/` here are the tool code, imported from fuzz-corpus with history. fz-progress places them into its corpus snapshot with `overlay-tools.sh`. fuzz-corpus keeps its own copy until the Monday run after the switch is verified, then it is removed.

`scripts/rediscovery-check.sh` and `coverage-map.sh` stay in fuzz-corpus: progression records (KFZ-2026-001/002) run them from the corpus snapshot.
- `starve-replay/` — starved replay mode (STARVE-1): nice 19, `-test.cpu 1`, P copies, one contract record per function; see its README

## fz-inputs timer (fz-orch)
`ops/systemd/fz-inputs.{service,timer}` run `fz-inputs-orch.sh` weekly, Mon 07:30 UTC (fz-progress runs Mon 06:00). Install on fz-orch:
`cp ops/systemd/fz-inputs.* /etc/systemd/system/ && systemctl daemon-reload && systemctl enable --now fz-inputs.timer`.

## fz-unverified (fz-orch, daily 05:40 UTC)
A rig quarantines a reproducer as "unverified" when it failed in live fuzzing and replayed clean once. `ops/fz-unverified-orch.sh` pulls the new ones (rigs listed in `ops/deploy/fz/unverified.conf`, read-only ssh, inputs up to 64 KB), builds the test binary of the target package on fz-runner and replays each input `FU_RUNS` (12) times with `FU_PAR` (6) at once, because CPU load is what exposes timing-dependent failures. Verdicts: `REPRODUCES` (ntfy priority 4), `NOT-REPRODUCED` (the subtest must have PASSed, so a vacuous run does not count), `ERROR` (retried next time). One ntfy line per run, nothing written to the registry or any repo; the state file `~/unverified/state.tsv` stops repeats. At most `FU_MAX` (40) inputs per run, picked fairly: round robin over the fuzz functions (oldest quarantine first inside a function, at most `FU_PER_FN` (3) per function), starting point rotating by one function per day, so a function with dozens of entries or one that always ends `ERROR` cannot hold the slots and every function is reached; the ntfy line says "reached N of M functions" and names the ones not reached. A test package that uses the shared Postgres (a `*.go` file in it mentions `KEYORIX_TEST_PG_DSN`/`CR_PG_DSN` or imports `internal/testutil/pgdsn|fuzzworld|pgcanary`) is replayed one copy at a time, since parallel copies reset each other's project. Tests: `bats tests/fz-unverified-orch.bats`. Install: `cp ops/systemd/fz-unverified.* /etc/systemd/system/ && systemctl daemon-reload && systemctl enable --now fz-unverified.timer`.
