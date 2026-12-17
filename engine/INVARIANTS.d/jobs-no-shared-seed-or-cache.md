# Concurrent copies share no seed directory

With `--jobs N` (N > 1), `health` runs each changed copy in a private copy of the harness directory
(`<harness dir>-j<slot>`), so the failing input go saves for one copy is never a seed of another and the fuzz
cache (keyed by package path) is not shared. `quick` runs one target per harness directory. At most N units run at
once; the report is in unit order, not finish order; on SIGINT/SIGTERM no new unit starts, running ones finish
and clean up. Every concurrent unit also has its own `TMPDIR`, and its own `GOCACHE` with `--private-cache`; the report does not depend on N or finish order. `--jobs 1` is the unchanged sequential path in the original directory.

Guarded by `health.TestJobsBoundOrderAndPrivateDirs`, `TestJobsSignalDrains`, `jobs.TestPool*`,
`health.TestJobsReportBytesIdenticalShuffledPrivateEnvTelemetry`, `cmd/crbx-fz.TestFuzzTargets*`; the private-directory, private-environment and the bound checks were seen to fail with the defect put in.
Limits: tests use a fake fuzz runner, not a real `go test -fuzz`; a hand-written harness whose package depends on its
own directory name or on files outside it is not covered; `quick` is only interruptible this way with `--jobs` > 1.
