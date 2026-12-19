# OOM-SUSPECT: out-of-memory kills of the fuzz coordinator

The cgroup OOM killer ends a `go test -fuzz` coordinator with SIGKILL. The runner used to treat
that like any other worker death. It now classifies the chunk as **OOM-SUSPECT** when any of
these holds for a chunk that did not end cleanly:

- the exit status is 137 (SIGKILL);
- the go test output of that chunk contains `signal: killed`;
- the `oom_kill` counter in the runner's cgroup `memory.events` (cgroup v2) rose during the
  chunk. The file is read only; if it is absent or unreadable the check is skipped. With several
  targets running concurrently the cgroup is shared, so the counter cannot say which one was hit.

A chunk whose reproducer re-fails on replay is a real crash and is never relabelled.

## What happens

| Where | What |
|---|---|
| `rotation.log` | `OOM-SUSPECT <target> chunk=<dur> exit=<rc> evidence=<list> ...` |
| `$OOM_STATUS_LOG` (default `$LOG_DIR/oom-suspect.log`) | one tab-separated line: UTC timestamp, target, chunk, exit status, evidence |
| `$STATE_DIR/oom/<YYYY-MM-DD>` | count of OOM-SUSPECT chunks that day |
| saturation report | a line `OOM-SUSPECT chunks: today N, yesterday M` when either is non-zero |

Crash handling does not change: an unverified reproducer is still quarantined, nothing is
filed or pushed, and no network call is made. The chunk is counted as shortened: it is not
appended to the saturation history (`$STATE_DIR/sat/<target>`), and with `SCHED=bandit` it is
not recorded in the scheduler history.

## Optional memory limit

`FUZZ_OOM_GOMEMLIMIT` (for example `1500MiB`), set in `fuzz.conf` or the environment, is exported
as `GOMEMLIMIT` for `go test` only. Unset (the default) nothing changes. A `GOMEMLIMIT` set for a
single target through its target environment takes precedence. This is a soft limit for the Go
heap: it makes the garbage collector work harder near the limit and does not replace the unit's
`MemoryMax`.
