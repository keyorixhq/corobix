# Scheduling runbook

Nothing here is installed by the repo. Copy the units you want by hand.

Two jobs:
- `fz.py progress --apply --max-age-days 7`: weekly, on the Mac and/or the rig.
- `fz.py intake`: after each rig rotation (once new crashers are pushed to `crashers/`).

Both need `go` on PATH and (for `progress`) network access to the module proxy. Set `NTFY_TOPIC` (full URL, same as `rediscovery-check.sh`) to get one-line alerts. `intake --apply` only writes records and `registry/index/`; commit them yourself. Review `intake` output as a dry-run first.

`progress` exits 2 when it finds a regression on a record that already has `dates.fixed`, so a failing unit means "look at it".

## Mac: launchd (weekly, Monday 09:00)

`~/Library/LaunchAgents/com.keyorix.fz-progress.plist`:
```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.keyorix.fz-progress</string>
  <key>ProgramArguments</key><array>
    <string>/usr/bin/caffeinate</string><string>-i</string>
    <string>/usr/bin/python3</string>
    <string>/Users/abeshkov/proj/fuzz-corpus/registry/fz.py</string>
    <string>progress</string><string>--all</string><string>--apply</string><string>--max-age-days</string><string>7</string>
  </array>
  <key>WorkingDirectory</key><string>/Users/abeshkov/proj/fuzz-corpus</string>
  <key>EnvironmentVariables</key><dict>
    <key>PATH</key><string>/opt/homebrew/bin:/usr/local/go/bin:/usr/bin:/bin</string>
    <key>NTFY_TOPIC</key><string>https://ntfy.sh/CHANGE-ME</string>
  </dict>
  <key>StartCalendarInterval</key><dict>
    <key>Weekday</key><integer>1</integer><key>Hour</key><integer>9</integer><key>Minute</key><integer>0</integer>
  </dict>
  <key>StandardOutPath</key><string>/Users/abeshkov/proj/fuzz-corpus/.scratch/fz-progress.log</string>
  <key>StandardErrorPath</key><string>/Users/abeshkov/proj/fuzz-corpus/.scratch/fz-progress.log</string>
</dict></plist>
```
Load with `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.keyorix.fz-progress.plist`; unload with `launchctl bootout gui/$(id -u) ...`. Use a checkout whose `registry/` is current (`git fetch` + a clean `origin/main` worktree), not a stale one.

## Rig: systemd timer (weekly)

`/etc/systemd/system/fz-progress.service`:
```ini
[Unit]
Description=Findings registry progression check

[Service]
Type=oneshot
User=andrei
WorkingDirectory=/home/andrei/fuzz-corpus
Environment=NTFY_TOPIC=https://ntfy.sh/CHANGE-ME
Environment=GOTOOLCHAIN=local
ExecStart=/usr/bin/python3 registry/fz.py progress --all --apply --max-age-days 7
```
`/etc/systemd/system/fz-progress.timer`:
```ini
[Unit]
Description=Weekly progression check

[Timer]
OnCalendar=Mon *-*-* 09:00:00
Persistent=true
RandomizedDelaySec=15m

[Install]
WantedBy=timers.target
```
Enable with `systemctl enable --now fz-progress.timer`; check with `systemctl list-timers fz-progress.timer`.

## pve01: weekly third-party check (installed)

Runs `fz-progress-weekly.sh` every Monday 06:00 UTC on pve01 from `/root/fz-progress/`. pve01 has no GitHub credentials and no git checkout: `/root/fz-progress/snap/` is an rsync export of `main` (no `.git`, no `corpus/`; `crashers/` is included because the probes read their test files from it). Results are written into the snapshot and come back to the Mac with a script; you commit them through a PR.

Layout on pve01 (all under `/root/fz-progress/`):
- `snap/`: snapshot of this repo. `proj/`: private probe files that records reference as `~/proj/...` (`FZ_PROJ` points here). `logs/`: `progress.log` (unit output), `summary-YYYY-MM-DD.txt` (one line per record plus a totals line).
- `env`, mode 600: one line `NTFY_TOPIC=https://ntfy.sh/<random topic>`. The topic is a secret; it is not stored in this repo.

What the job runs: `registry/fz-progress-weekly.sh`, which calls `fz.py progress --id ID --apply --max-age-days 7` for every active record with a progression, except first-party replay scripts (script probes under `crashers/`, which need Keyorix worktrees that only exist on the Mac). It exits 2 when a record with `dates.fixed` regressed, 1 when a probe errored (harness rot, network), 0 otherwise. `progress` posts an ALERT line to ntfy on a regression; the wrapper also posts one heartbeat line per week with the totals, so silence means the job did not run. Probes that end in a script exit code other than 0 or 2 (for example `rediscovery-check.sh` exits 3 on a network error) are reported as `error`, never as a regression.

`/etc/systemd/system/fz-progress.service`:
```ini
[Unit]
Description=Findings registry weekly progression check (third-party records)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
WorkingDirectory=/root/fz-progress/snap
EnvironmentFile=/root/fz-progress/env
Environment=HOME=/root
ExecStart=/root/fz-progress/snap/registry/fz-progress-weekly.sh
Nice=10
IOSchedulingClass=idle
CPUQuota=200%
TimeoutStartSec=2h
StandardOutput=append:/root/fz-progress/logs/progress.log
StandardError=append:/root/fz-progress/logs/progress.log
```
`/etc/systemd/system/fz-progress.timer`:
```ini
[Unit]
Description=Weekly findings progression check

[Timer]
OnCalendar=Mon *-*-* 06:00:00 UTC
Persistent=true

[Install]
WantedBy=timers.target
```
Check with `systemctl list-timers fz-progress.timer`, run now with `systemctl start fz-progress.service`, read `journalctl -u fz-progress` and `/root/fz-progress/logs/`.

ntfy setup: create a random topic (`openssl rand -hex 16`), write `NTFY_TOPIC=https://ntfy.sh/<topic>` to `/root/fz-progress/env` (chmod 600), subscribe to the same topic in the ntfy app, and test with `curl -d "test" "$NTFY_TOPIC"`. Do not reuse a topic that appears in an old crontab or log.

Getting results back (Mac, from a clean checkout of `origin/main`; no pve01 write access to GitHub):
```
registry/fz-progress-sync.sh pull      # merges pve01's progression.last into this checkout, prints changed results and the latest summary
python3 registry/fz.py check && python3 registry/fz.py render
git add registry && git commit -s     # then open a PR
registry/fz-progress-sync.sh push      # after the PR merged and you updated main: send the new snapshot (new records, new probes, new scripts) to pve01
```
`push` refuses when pve01 holds results that are newer than the checkout (pull and commit first, or `push --force` to discard them). The weekly job only sees records that existed in the last pushed snapshot, so push after every registry change that adds or edits a probe.

KFZ-2026-001/002 use `scripts/rediscovery-check.sh` (the former standalone cron job on the retired dashdiag VM) as their script probe, so that cron entry is no longer needed.

Records that stay manual (no automated progression): see the `manual check` notes in the records, for example KFZ-2026-007. Records with a disposition other than `active` are never run by `progress`.

## Intake after a rotation

Run by hand or from the end of the rotation script, in a clean checkout of `main` that has the new crashers:
```
python3 registry/fz.py intake                 # review: new / duplicate / unmapped / flaky
python3 registry/fz.py intake --apply         # writes records + registry/index/
python3 registry/fz.py check && python3 registry/fz.py render
```
Then commit the new records and index changes. Add `--no-notify` when running it interactively.

## Daily: has upstream already covered an unreported record?

`fz.py watch` lists upstream issues (any state) and default-branch commits since 60 days before the
finding for every active, unreported upstream record, and prints the ones that share two or more
distinctive words with the record. A candidate means "maybe already reported or fixed": read it before
the 90-day clock or a report is spent (KFZ-2026-086 re-found KFZ-2026-037, which upstream had fixed two
weeks earlier). `--all` also checks records already reported. Report only, needs `gh` and network.
`fz.py latency` prints the upstream response medians (found to reported, reported to acknowledged,
reported to fixed) and the reported records nobody has acknowledged for more than `--silent-days`.

Not installed by the repo. Daily on the Mac: the same plist as above with
`ProgramArguments` = `/usr/bin/python3 .../registry/fz.py watch` and a `StartCalendarInterval` of
`Hour` 8, `Minute` 30; weekly `fz.py latency` next to the progress job.

`fz.py intake` now replays every new upstream crasher on the latest release and, if it still fails
there, on the default branch, before it files the record: a fix in a release becomes `not-reportable`
("bump pin"), a fix only on the default branch becomes `not-reportable` ("bump pin when a release
contains the fix"). It also prints `possible-duplicate` when the registry already holds the module.
`--no-latest` skips the replay (offline). A build or network error leaves the record unchanged.
