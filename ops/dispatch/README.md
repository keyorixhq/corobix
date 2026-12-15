# ops/dispatch: fz-intake-dispatch

Turns a triage-bot verdict on an intake PR (keyorixhq/fuzz-corpus, "intake (needs triage)") into a fix session for first-party
modules (keyorix, dashdiag). Consumer of `ops/triage/triage-intake.sh`; before it existed nothing acted on first-party verdicts.

- Runs on the Mac (launchd `com.keyorix.fz-intake-dispatch`, every 15 min), not on fz-orch: it starts sessions in the harness.
- Verdicts dispatched: live-bug, duplicate, false-positive-oracle, needs-human (the session settles the open question itself and
  stops with NEEDS DECISION only for a security or design judgement). Everything else is logged and left alone.
- Third-party libraries (module outside keyorixhq, verdict live-bug or needs-human): a disclosure-package session `FZT-<n>`, not a fix. Also when the target is in our repo but a live-bug or needs-human verdict says "third-party module, github.com/x/y": the brief then also asks for a separate mitigation PR in our repo.
  It verifies, finds the root cause in the library source, writes a minimal reproducer, `REPORT-TO-UPSTREAM.md` and `STEPS.md` in the
  crasher directory, and opens a registry PR. It never contacts upstream. Andrei sends the report himself, then runs
  `python3 registry/fz.py reported KFZ-... --channel ... --url ...`: that sets `dates.reported`, starts the 90-day clock (for a
  vulnerability record) and schedules the follow-up; `fz-progress` then watches for the upstream fix. FZT intake PRs are never
  auto-closed. Other third-party verdicts, and PRs where the module cannot be identified, stay with a human.
- Never merges. Auto-closes a dispatched intake PR once its fix PR and registry PR are merged (not for live-bug / needs-human).
- Off switches (in the harness dir): `watchdog/FZ-INTAKE-DISPATCH-OFF`, `watchdog/FZ-INTAKE-AUTOCLOSE-OFF`, `NO-NEW-SESSIONS`.
- Dry run: `DRY=1 BRIEF_OUT=/tmp/brief zsh fz-intake-dispatch.sh`. Test: `zsh test-dispatch.sh` (fake gh, nothing started).

## Harness dependency
The script lives here; the session machinery stays in the harness checkout (`HARNESS`, default `~/proj/prompts`):
`bin/lib-dispatch.sh`, `bin/start-session`, `sessions/TEMPLATE-MERGE-FIX.md`, `watchdog/` state and log.

## Deployment
launchd runs it from a clean checkout `~/proj/corobix-ops` (detached at origin/main), updated before each run:

    /bin/zsh -c 'git -C ~/proj/corobix-ops fetch -q && git -C ~/proj/corobix-ops checkout -q --detach origin/main; exec zsh ~/proj/corobix-ops/ops/dispatch/fz-intake-dispatch.sh'
