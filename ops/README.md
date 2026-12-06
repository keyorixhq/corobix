# ops — fuzzing pipeline operations (private)

Everything that runs the fuzzing pipeline on our own infrastructure. The public repo (keyorixhq/corobix) keeps the generic engine; fuzz-corpus keeps data only.

- `triage/` — crasher triage on fz-orch (moved from fuzz-corpus `scripts/triage`)
- `fz-progress-orch.sh` — weekly third-party progression: fz-orch orchestrates, fz-runner executes
- `deploy/fz`, `deploy/mac` — host-specific configs (rig aliases, runner paths, host lists) for the orchestrator/runner zones; the public corobix repo only ships `*.example`

Not moved yet: `registry/fz*.py` and `harnesses/` (still in fuzz-corpus; they are coupled to the data layout).

`scripts/rediscovery-check.sh` and `coverage-map.sh` stay in fuzz-corpus: progression records (KFZ-2026-001/002) run them from the corpus snapshot.
