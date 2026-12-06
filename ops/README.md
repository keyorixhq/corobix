# ops — fuzzing pipeline operations (private)

Everything that runs the fuzzing pipeline on our own infrastructure. The public repo (keyorixhq/corobix) keeps the generic engine; fuzz-corpus keeps data only.

- `triage/` — crasher triage on fz-orch (moved from fuzz-corpus `scripts/triage`)
- `fz-progress-orch.sh` — weekly third-party progression: fz-orch orchestrates, fz-runner executes
- `repro/` — reproducers of not-yet-disclosed findings (records point at ~/proj/job/fuzz-repro/...; the orchestrator ships them to the runner)
- `scripts/` — coverage-map, rediscovery-check (moved from fuzz-corpus `scripts/`)
- `deploy/fz`, `deploy/mac` — host-specific configs and notes for the orchestrator/runner zones

Not moved yet: `registry/fz*.py` and `harnesses/` (still in fuzz-corpus; they are coupled to the data layout).
