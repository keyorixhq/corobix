# plant --entries and --require-env never run entry code and never print values

`plant --entries` reads the entries directory with `entries` (read only). It never runs `CMD` or `REPLAY_GEN` (an entry that needs them is skipped as `selftest-not-supported` / `replay-gen-not-supported`), copies only regular files of `REPLAY_DIR`, refuses a `MODULE_DIR`, `REPLAY_DIR` or replay package that is not a local path, and applies patches only inside its own copy of the tree. `--require-env NAME=VAR` reports the variable name in a skip reason, never its value. The detail columns of `results.tsv` and `controls.tsv` hold fixed text, ids and the marker/known-blind text of the entry, never text of a run. Runs use the same allow-listed environment as before (`plant-harness-env-allowlist.md`).

Guarded by `plant.TestEntriesAdapter` (no value in `results.tsv`, no planted run after a red control, replay and module-dir red proofs), `plant.TestSkipHeavyRequiresKnownBlind`, `entries.TestDefect`.
Limits: a patch or the Go code of an entry is run by `go test` like any harness: use `--isolated` zones; the logs under `--out` hold the output of runs.
