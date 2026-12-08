# ops — fuzzing pipeline operations (private)

Everything that runs the fuzzing pipeline on our own infrastructure. The public repo (keyorixhq/corobix) keeps the generic engine; fuzz-corpus keeps data only.

- `triage/` — crasher triage on fz-orch (moved from fuzz-corpus `scripts/triage`)
- `fz-progress-orch.sh` — weekly third-party progression: fz-orch orchestrates, fz-runner executes
- `deploy/fz`, `deploy/mac` — host-specific configs (rig aliases, runner paths, host lists) for the orchestrator/runner zones; the public corobix repo only ships `*.example`

`registry/`, `harnesses/` and `scripts/` here are the tool code, imported from fuzz-corpus with history. fz-progress places them into its corpus snapshot with `overlay-tools.sh`. fuzz-corpus keeps its own copy until the Monday run after the switch is verified, then it is removed.

`scripts/rediscovery-check.sh` and `coverage-map.sh` stay in fuzz-corpus: progression records (KFZ-2026-001/002) run them from the corpus snapshot.

## fz-inputs timer (fz-orch)
`ops/systemd/fz-inputs.{service,timer}` run `fz-inputs-orch.sh` weekly, Mon 07:30 UTC (fz-progress runs Mon 06:00). Install on fz-orch:
`cp ops/systemd/fz-inputs.* /etc/systemd/system/ && systemctl daemon-reload && systemctl enable --now fz-inputs.timer`.
