# rig-watch: rig watchdog

`tools/rig-watch/rig-watch.sh` checks one rig and reports one line per check:

```
CHECK <name> OK|FAIL|UNKNOWN <short reason>
```

It never invents a pass: a check that cannot read its data reports `UNKNOWN`, which is a
distinct status (never counted as OK, listed in every alert, and it blocks the heartbeat).

Two ways to run it:

* **Pull model (recommended).** `tools/rig-watch/pull.sh` runs on a central host (pve01)
  from a user crontab every 5 minutes. It pipes the unchanged `rig-watch.sh` over
  `ssh host 'rig-watch <config>'`, through the bastion, to a forced command. Nothing is
  installed on the rigs; all state (offsets, counters, the 2-failure rule) and all secrets
  live on the central host. A rig that cannot be reached is red.
* **Standalone.** Run `rig-watch.sh` on the rig from cron. Same checks, state in
  `~/.rig-watch`, sends its own alerts and heartbeat, can auto-restart PostgreSQL (off by default).

Exit codes: 0 all OK, 1 any FAIL, 2 only UNKNOWN, 3 config error. Without `-v` only non-OK
lines are printed, so it is silent under cron when healthy.

## Checks and thresholds

All thresholds are keys in the config (`tools/rig-watch/rig-watch.conf.example` lists them all
with defaults). Each check is switched off with `RW_CHECK_<NAME>=off` (`SERVICE PROGRESS
FASTEXIT POSTGRES RESOURCES GIT CLOCK`).

| # | Check | FAIL when | UNKNOWN when |
|---|-------|-----------|--------------|
| 1 | `service` | a unit in `RW_UNITS` is not active; restart counter grew by more than `RW_RESTARTS_MAX` (3) in the last hour | systemctl/journal unreadable |
| 2 | `progress` | newest `=== fuzzing X` line older than `RW_PROGRESS_MULT` x `RW_SLICE_SECS` (3 x 3600 s); a slice running longer than `RW_SLICE_HARD_SECS` (14400 s) | no journal access |
| 3 | `fastexit` | in `RW_FASTEXIT_WINDOW` (1 h), at least `RW_FASTEXIT_COUNT` (5) slices, or more than `RW_FASTEXIT_PCT` (20 %) of at least `RW_FASTEXIT_MIN_SLICES` (5), ended `exited N with no reproducer` within `RW_FASTEXIT_SECS` (30 s). The reason names the targets. | no journal access |
| 4 | `postgres` | `select 1` fails; new `could not open shared memory segment` lines in `RW_PG_LOG`; more than `RW_PG_FATAL_MAX` (10) new FATAL lines. The log is read from a saved byte offset (and inode), so old lines never re-alert. | psql missing / log unreadable |
| 5 | `resources` | root disk or fuzz-cache disk above 90 %; `/dev/shm` above 80 %; MemAvailable below 512 MB; at least 1 OOM kill in the last hour (`journalctl -k`); 15-min load above 4 x cores | `/dev/shm`, memory or kernel journal unreadable |
| 6 | `git` | checkout behind the remote and HEAD older than `RW_GIT_MAX_AGE_H` (48 h); `ls-remote` failing or exceeding `RW_GIT_TIMEOUT` (20 s) | git missing |
| 7 | `reboot` | never FAIL: after a boot-time change and `RW_REBOOT_DELAY_SECS` (300 s) it sends ONE message ("host rebooted at T: services, PostgreSQL, targets"). Alerts during the settle window are suppressed. | |
| 8 | alive self-test | `RW_SELFTEST=on`: one "alive" message per 24 h (default off) | |
| 9 | `clock` | `timedatectl` reports the clock not synchronised | timedatectl unreadable |

### Alerts

* Per-check rate limit: a still-failing check is repeated at most every `RW_ALERT_INTERVAL` (1 h).
* When a check returns to OK after FAIL, exactly one OK message is sent.
* A failed send is retried on the next run.
* Heartbeat: sent only when every check is OK. Any FAIL or UNKNOWN withholds it, so the
  external dead-man switch fires on its own.
* PostgreSQL auto-restart (standalone only): `RW_PG_AUTORESTART=on`, only after 2 consecutive
  failures, at most once per `RW_PG_RESTART_MIN_SECS` (30 min), via `pg_ctl`. Never in pull mode.

### What each alert means

| Alert | Meaning | First look |
|-------|---------|-----------|
| `service FAIL` unit inactive | the runner is down | `systemctl status X`, `journalctl -u X -n 50` |
| `service FAIL` restarted N times | crash loop | the journal for the exit reason |
| `progress FAIL` no slice start | runner alive but not starting slices (stuck or waiting) | journal tail, PostgreSQL, disk |
| `progress FAIL` slice too long | one slice exceeded the hard limit | the target named in the reason |
| `fastexit FAIL` k of n slices | slices end at once without a reproducer, so the time is not spent fuzzing | the named targets, PG errors (check 4), `/dev/shm` |
| `postgres FAIL` select 1 failed | database down or refusing | pg log, `pg_isready` |
| `postgres FAIL` shared memory segment | the DB cannot allocate shared memory | `/dev/shm` usage, leftover segments |
| `postgres FAIL` N new FATAL lines | error burst | pg log |
| `resources FAIL` | the named resource crossed its limit | `df -h`, `free -m`, `journalctl -k` |
| `git FAIL` | runner code stale or the remote unreachable | `git -C DIR status`, network |
| `clock FAIL` | NTP not synchronised; timestamps and slice ages become unreliable | `timedatectl` |
| `reach FAIL` (pull only) | ssh to the rig failed or timed out, or the forced command refused (hash not approved) | the message says which; are rig and bastion up? |
| `UNKNOWN` | the check could not read its input; not a pass | the reason says what was unreadable |

## Pull model runbook

Nothing here is installed by the PR. A human performs it, in this order: back up the crontab,
dry run, enable. Replace `USER` and the absolute paths.

### 1. Key (on pve01)

```
ssh-keygen -t ed25519 -N '' -C rig-watch@pve01 -f ~/.ssh/rig-watch_ed25519
```

### 2. Rig side (per rig, user USER)

1. Copy `rig-watch-ro.sh` to `~/.rig-watch/bin/` (mode 755). Put the sha256 of the approved
   `rig-watch.sh` into `~/.rig-watch/allowed.sha256` (one hash per line; the current value is
   in `tools/rig-watch/rig-watch.sha256`). A changed script is refused until a human adds its hash.
2. Add the key to `~/.ssh/authorized_keys` with the forced command (see
   `tools/rig-watch/authorized_keys.example`):
   `command="/home/USER/.rig-watch/bin/rig-watch-ro.sh",restrict ssh-ed25519 AAAA... rig-watch@pve01`
3. Optional rig-local settings in `~/.rig-watch/ro.env` (for example the path to `psql`);
   they are applied last, so pve01 cannot override them.

The forced command accepts only `rig-watch [base64-config]`, runs the script with `bash`,
accepts only whitelisted config keys and value characters, and runs with `RW_MODE=pull`: no
file writes, no sends, no restarts.

### 3. Bastion

Add the same public key with `command="/bin/false",permitopen="RIG:22",restrict,port-forwarding`
for each rig (jump only, no shell).

### 4. pve01 config (`~/.config/rig-watch`, directory mode 700)

* `pull.conf`: see `pull.conf.example` (`RW_RIGS`, `RW_SSH_KEY`, `RW_SSH_JUMP`, `RW_SSH_USER`).
* `rigs/<rig>.conf`: `RW_SSH_HOST=...` plus that rig's thresholds and units.
* `hc-<rig>.url`: that rig's Healthchecks ping URL, one line, `chmod 600`. One URL per rig.
* `ntfy.url`: optional ntfy topic URL, `chmod 600`.

These URLs are secrets. They are never in the repo, never printed or logged (messages show
`***`), and are passed to curl on stdin. A secret file that is group- or world-accessible is
ignored with a warning naming only its path, so that rig is not pinged.

### 5. Dry run, then cron

```
/ABS/PATH/tools/rig-watch/pull.sh -n -v
```

`-n` runs the checks over ssh and prints the report. It pings nothing, sends nothing and
writes no state. Then save the output of `crontab -l` somewhere safe and add:

```
*/5 * * * * /ABS/PATH/tools/rig-watch/pull.sh >/dev/null
```

`pull.sh` takes a lock, so overlapping runs skip. State lives under
`~/.local/state/rig-watch/<rig>/` (`cs.kv`, `as.kv`, `log`).

### Behaviour per rig

* All checks OK and ssh reachable: ping that rig's URL.
* Any FAIL or UNKNOWN, or the rig unreachable: no ping, alert (rate-limited). The dead-man
  switch then fires by itself even if the ntfy path is broken.
* One red rig does not stop the ping for a green one.

## Standalone use

```
tools/rig-watch/rig-watch.sh -c ~/.rig-watch/rig-watch.conf -n -v   # dry run
tools/rig-watch/rig-watch.sh -c ~/.rig-watch/rig-watch.conf --test-notify
```

`NOTIFY_URL` is read from the runner's `fuzz.conf` (`RW_FUZZ_CONF`) or the environment;
`HEARTBEAT_URL` from the environment. Run it from cron every 5 minutes.

## Tests

```
tools/rig-watch/test/run-tests.sh                # all
tools/rig-watch/test/run-tests.sh --update-hash  # refresh rig-watch.sha256 after editing rig-watch.sh
shellcheck -x tools/rig-watch/*.sh
```

No network, no sudo: every external command is a PATH shim. Covered: a passing and a failing
fake environment per check; the reboot, rate-limit, recovery and retry rules; heartbeat only
when green; a proof that notify, heartbeat, ping and DSN values never reach stdout, stderr,
logs or state files; the forced command (refuses other commands, an unapproved script hash and
non-whitelisted keys); the pull model (unreachable rig is red and unpinged, one green and one
red rig pings only the green, state stays on the pull host); and a regression with PostgreSQL
error lines plus eight fast-exit slices that must raise checks 3 and 4.

The script is bash 4 compatible. `rig-watch.sha256` must match `rig-watch.sh`; a test enforces it.
