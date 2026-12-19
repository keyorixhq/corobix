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

## Isolation and the upstream check (2026-12-06)

Untrusted code never runs on the host that holds the GitHub token. Reproducers, fresh dependency versions and
candidate fix PRs run on the `fz-runner` VM (no secrets; egress only through an allowlist proxy on the hypervisor:
proxy.golang.org, sum.golang.org, github.com and its download hosts). `triage-intake.sh` stages the source and the
reproducer there over SSH (`RUNNER=bench@192.168.10.230`, empty value runs locally; if the runner is unreachable it
does NOT fall back to the host). The model session has only Read, Grep, Glob and read-only git/shell tools; the
`go` tools were removed from its allowlist.

`upstream-verify.sh <pr> <out.md>` (called by `report-prep.sh` for third-party harness targets, packages under
`fuzz/thirdparty/` or `internal/thirdpartyfuzz/`) uses `remote-verify.sh` on the runner to: detect the third-party
modules the harness imports, read the used and latest versions, rerun the reproducer on both, search upstream issues
and PRs by identifiers from the failure, and apply each candidate fix PR (archive download plus module `replace`) to
test the reproducer against it. Output goes into `verify.md`, the PR comment and `reports/prN.md`. PASS with a PR only
means the reproducer passes with that PR applied; it is not proof that the PR is the fix. Input bytes are redacted from
the failure line. The GitHub search API needs `is:issue` or `is:pull-request` in the query.

Network boundary of the runner (nftables bridge table `fzrunner`, unit `fz-runner-fw`) and the proxy
(`fz-runner-proxy`, tinyproxy, default-deny hostname filter) live on pve01 outside this repository; the canary test
`/mnt/data/fz-isolation-canary.sh` must pass (16 checks) before a workload moves to the runner.

`report-prep.sh` now also runs on `false-positive-oracle` and `needs-human` verdicts when the target is a
third-party harness, because a third-party function breaking its documented contract is an upstream bug, not an
oracle problem. Comments from stage 2 are posted (`POST=1`, marker `<!-- report-prep:v1 -->`).

## Where it runs (paths and zones)

The scripts take their locations from the environment, so the same files run on pve01 or on fz-orch:
`TRIAGE_BASE` (work dir, default `/mnt/data/triage`), `TRIAGE_TOKEN_FILE` (default `/root/.config/triage/gh_token`),
`TRIAGE_NTFY_FILE` (default `/root/.config/fuzz-lane/ntfy-url`), `RUNNER` (ssh target of the fz-runner VM).
On fz-orch (2026-12-06) they run from a checkout of this repository as user `fz`, with
`TRIAGE_BASE=/home/fz/triage`, `TRIAGE_TOKEN_FILE=/home/fz/.gh_token`, `TRIAGE_NTFY_FILE=/home/fz/.config/crasher-pull/ntfy-url`
and `RUNNER=fz-runner`; the model session still has no network and no GitHub token in its environment.

## ntfy priority by verdict
`triage-intake.sh` sends one ntfy line per verdict. Priority follows what a person has to do: `live-bug` 5 (siren), `needs-human` 3,
everything else (false-positive-*, duplicate, flaky, fixed-on-main, does-not-reproduce) 2, a quiet line, because the dispatcher
(`ops/dispatch`) or the registry already handles it. `test-verdict-prio.sh` pins the mapping. The raw rig alert
(`notify_crash` in the fuzz runner, priority 5 by default) fires before any verdict exists; set `NOTIFY_CRASH_PRIORITY=2` in the rig's
fuzz.conf so the verdict line is the loud one.

## When the bot itself fails
A run that exits non-zero or prints no `VERDICT:` line is a failure, not a verdict (the usual cause: the Claude login on fz-orch expired,
which happened on 2026-12-18 and went unnoticed for a day). The PR is NOT marked done: it is retried on the next runs, up to `MAXTRIES`
(default 3), then marked done as before. `lib-alert.sh` keeps a failure streak: from `ALERT_STREAK_MIN` (default 2) failures in a row it sends one ntfy
line (priority 4, at most once per 6 h) and opens ONE issue "fz-orch: triage bot is failing" in `ALERT_REPO` (default keyorixhq/corobix-private),
commented at most once a day with the last reason; the first run that produces a verdict again comments "Recovered" and closes it.
The token in `TRIAGE_TOKEN_FILE` needs Issues: write on `ALERT_REPO`; without it the ntfy line still goes out and the log says so.
`test-failure-alert.sh` pins the logic (fake api, no network); run it with `bash ops/triage/test-failure-alert.sh`.
