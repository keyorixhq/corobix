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

## Intake after a rotation

Run by hand or from the end of the rotation script, in a clean checkout of `main` that has the new crashers:
```
python3 registry/fz.py intake                 # review: new / duplicate / unmapped / flaky
python3 registry/fz.py intake --apply         # writes records + registry/index/
python3 registry/fz.py check && python3 registry/fz.py render
```
Then commit the new records and index changes. Add `--no-notify` when running it interactively.
