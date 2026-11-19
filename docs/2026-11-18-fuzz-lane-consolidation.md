# Fuzz orchestrator consolidation on vcd-keyorix-fuzz (2026-11-18)

## Corrected picture (my first pass at this was wrong in one important way)

I initially framed this as "two independently-built, equally-ad-hoc runners
fighting over one box." That's half right. What's actually there:

- **`keyorix-fuzz.service`** (systemd, enabled, already running 21h+) runs
  `fuzz-runner.sh` from the `fuzz-harness` repo, staged back in September per
  `MIGRATION.md` in that repo. It has a real cgroup memory cap
  (`MemoryMax=5500M`, `MemorySwapMax=0`) specifically so an amplification/OOM
  bug gets contained and recorded, not left to take the box down. Its
  `discover()` runs `go list ./...` against `/opt/keyorix-fuzz/keyorix`
  (synced to `main`), which **already includes every `fuzz/thirdparty/*`
  target** — 209 `Fuzz*` functions total, confirmed from
  `harness-logs/rotation.log` that it has already cycled through
  `FuzzWebAuthnParsePublicKey`, `FuzzMySQLQuoteString`, pgx TLS/SSL-mode
  targets, etc. in past rotations. This part is not ad-hoc — it's the
  deliberate Sept migration, working as designed.
- **`queue-upstream.sh` → `fuzz-lane.sh`** was a *second*, completely
  separate, uncontained (no systemd, no cgroup) process, started 2026-11-15
  per `claude/2026-11-15-vcd-fuzz-lane-design-and-state.md` (ntfy + de-duped
  issue in `keyorixhq/fuzz-corpus`, chosen because the PR channel needed a
  trust-model change). `fuzz-lane.sh` itself is legitimate and tracked in
  `fuzz-harness` (`lane/fuzz-lane.sh`). But the `queue-upstream.sh` wrapper
  around it, and its predecessors `drv.sh`/`drv2.sh`/`queue-keyorix.sh`
  through `queue6-keyorix.sh` (6 rewrites in ~36h, all untracked, directly in
  `~/`), were never folded back into the Sept migration. Because it has no
  memory cap, it was the one driving the box into genuine global OOM
  (confirmed via `journalctl -k`: 4 kernel OOM-kills in 12h, each matching a
  "Fuzz lane problem" ntfy alert exactly) — load1 was observed at 8–13.5 on 7
  cores while it ran alongside the systemd-capped runner.

So: **the properly-contained runner was already doing the job**; the
uncontained duplicate was redundant *and* the actual source of the OOM noise.

## What I did (2026-11-18, no sudo needed, nothing systemd-level touched)

1. `touch ~/lane/STOP` on `vcd-keyorix-fuzz` — `queue-upstream.sh`'s own
   graceful-stop mechanism. Let the in-flight `FuzzWebAuthnParsePublicKey`
   60-min lane finish naturally rather than killing it mid-chunk.
2. Archived (not deleted) the untracked wrapper lineage into
   `~/archive-2026-11-18/` on the host: `drv.sh`, `drv2.sh`,
   `queue-keyorix.sh`, `queue2`–`queue6-keyorix.sh`, `queue-upstream.sh`,
   `replay-f1be.sh`.
3. Left `~/fuzz-lane.sh` in place (tracked, documented, still a legitimate
   tool for a one-off manual lane run) and left `keyorix-fuzz.service` /
   `fuzz-runner.sh` / its `fuzz.conf` completely untouched — no config edit,
   no restart, no sudo.

## Open decision for Andrei

- Keep `fuzz-lane.sh` around for occasional manual one-off sweeps (it's
  tracked, has the dedup-issue reporting Andrei specifically chose on
  2026-11-15), or retire it too now that the systemd runner covers everything
  continuously?
- `fuzz-runner.sh`'s rotation treats every target equally at
  `DEFAULT_FUZZTIME=15m` unless given a `DURATION_<fn>` override in
  `fuzz.conf` (like the core targets already have). With 209 targets, a full
  cycle takes many hours before it revisits a given thirdparty target. If any
  specific thirdparty target needs more/sooner attention than "somewhere in a
  209-target round-robin," that's a `fuzz.conf` edit (hot-reloads on its own,
  no restart needed) — worth deciding target-by-target rather than guessing.

## Antipattern distilled

Two orchestrators on one host, one contained and one not: the uncontained one produced the failures, and the alerts it raised looked like fuzzing findings. Rule: one supervised runner per box, resource caps at the supervisor (cgroup), and any ad-hoc wrapper either gets folded into it or archived.
