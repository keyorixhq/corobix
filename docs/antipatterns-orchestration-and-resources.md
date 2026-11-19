# DRAFT for corobix-private: orchestration and resource antipatterns for unattended fuzzing

Status: draft 2026-11-19, not yet published. Observed on one shared 8-core host running several unattended
AI sessions, a continuous third-party-library fuzz service and scheduled DAST. No host names or IDs.

## 1. The launch gate must count everything that heats the machine
- Antipattern: a gate that counts only AI sessions. A continuous fuzz service (4 parallel workers, nice 0) was
  invisible to it; load5 sat near 5.5 and temperatures at 89-91 C, and a session was denied for about two hours.
- Counter-measure: gate on measured load, temperature average and maximum, available memory and session count,
  and put every long-running consumer under the same accounting (or a resource cap such as Nice and CPUQuota,
  and a night window that does not overlap scheduled scans).

## 2. Process counting by command-line pattern lies
- Antipattern: `pgrep -f "<pattern>"` also matches the shell that is running the check, wrapper scripts and the
  very command that launches a session, so the gate reported 3 sessions instead of 1 and refused a valid launch.
- Counter-measure: anchor the pattern to the start of the real command line (`^claude -p ...`), or count by
  PID file / systemd unit instead of text.

## 3. A silent signal source is worse than no source
- Antipattern: a scheduled DAST stack sat in a restart loop (about 900 restarts) and every scan died in seconds
  for days; a continuous-rotation lane on two boxes was also dead for weeks. Nobody was told.
- Counter-measure: a heartbeat plus a dead-man switch (alert on absence of a successful run, not only on
  failures), the commit under test recorded in every result, and a first full scan after any repair before
  declaring it fixed.

## 4. Fix the product cause before the symptom
- Evidence: the restart loop had three independent causes (a product bug already fixed on main but absent from
  a stale checkout, a bind address that changed to loopback-only by default, and a secure-by-default setting
  that blocked provisioning). Each needed a different fix; changing one setting would have hidden the others.
- Counter-measure: search issues and merged PRs for the symptom before writing a patch, then refresh the
  checkout, then fix configuration.

## 5. Temp files on a spinning disk
- Antipattern: build and test temp directories on the shared HDD produce bursts of writeback that make the
  host audibly loud and slow other jobs.
- Counter-measure: put `TMPDIR`/`GOTMPDIR` of each session on tmpfs, removed on exit; keep build caches and
  reports on disk. A shared general cache is the next step, but only if memory headroom is monitored (a
  full tmpfs fails tests with "no space left"), so the gate also checks tmpfs free space.
- Measure before and after: count bytes written per process over a fixed interval; cumulative counters since
  process start cannot attribute a past burst.

## 6. Never run recursive search over shared volumes
- Evidence: a stray recursive grep kept the shared disk 98% busy for 17 minutes. Put the rule in every prompt:
  search only inside your own clone, under a timeout.

## 7. A session's report is an input to verification, not the verification
- The orchestrator re-runs the full suite itself, checks wall time against budget, reads the diff for changed
  assertions and compares claimed red/green proofs with the commands that were actually run.
- Push is separate from PR: finished and verified branches can be pushed; a pull request opens only on an
  explicit human go.

## 8. Dependency-to-fuzz-target matrix (in progress)
- Problem: it was impossible to answer "which upstream libraries have a fuzzer, which do not, and which of
  those get untrusted input" without reading code by hand.
- Approach: a generated, byte-stable table (module, version, importing packages, reach class, fuzz coverage
  class, evidence file:line), a test that fails when the table is stale or a new direct dependency has no row,
  and a ranked gap list. Results will be added here when the first run is reviewed.
