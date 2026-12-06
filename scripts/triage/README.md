# Intake triage (level 1)

`triage-intake.sh` polls open `intake (needs triage)` PRs in this repository and writes a first-pass verdict for each one.
It runs on pve01 from `/mnt/data/triage/` (systemd `fz-triage.timer`, every 15 minutes).

What it does: checks out the PR's crasher directory and the product repository, runs the reproducer 3 times
(`go test -run` on the exact fuzz case), then runs headless `claude -p` with read-only tools and `prompt.md`.
The verdict goes to `verdicts/prN.md` and one line to ntfy. With `POST=1` it also adds one comment to the PR.

What it never does: push, merge, edit files in the repositories, use the network from the model session.
Token: fine-grained PAT in `/root/.config/triage/gh_token` (Contents, Pull requests, Issues: read and write).

Env: `ONLY=<pr>` single PR (also closed or merged), `FORCE=1`, `POST=1`, `MAXRUN`, `DAILY_CAP`,
`CORPUS_REF` / `SRC_REF` (validate on old cases against the state before the fix).
Skip a PR: `touch state/<pr>-<head sha>`. Verdict classes: live-bug, false-positive-generator,
false-positive-oracle, fixed-on-main, flaky, duplicate, needs-human.

Validated 2026-12-06 on intake PR 272 (false-positive-generator) and 258 (live-bug); both matched the manual triage.

## Stage 2: report preparation

`report-prep.sh` runs after triage (systemd `ExecStartPost`) on verdicts `live-bug` and `duplicate`.
It writes a draft, never sends anything: first-party module gives `ROUTE: internal-fix`; a third-party module
gets public upstream facts from the GitHub API (SECURITY.md, CONTRIBUTING, bug template, duplicate search, our earlier
contributions) and a read-only claude run chooses `public-issue`, `private-advisory`, `already-reported <url>`,
`not-reportable` or `hold`. Private or unclear security cases are marked HOLD in ntfy. Output: `reports/prN.md`.
Policy: public channel for robustness bugs with neutral wording; private channel and a stop for anything that looks
like a secret leak or a verification bypass. Sending, opening PRs upstream and CLA signing stay with the owner.
