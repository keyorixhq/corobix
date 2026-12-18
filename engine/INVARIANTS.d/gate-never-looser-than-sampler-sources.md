# The pve01 launch gate reads the sampler's sources and never allows more than gate v1

`ops/pve01/gate-v2.sh` reads load, memory, CPU temperature and pressure from the sources in the
"Host sources" table of `docs/design/2026-12-11-run-telemetry-schema.md`, the same ones as
`telemetry/host_linux.go`. Thresholds are those of gate v1. A reading it cannot take is a DENY,
never an ALLOW. A change to a source or a threshold changes the table, both readers and
`telemetry/testdata/host/basic`.

Guarded by `telemetry/host_fixture_test.go` (`TestHostReaderSharedFixture`) and
`ops/pve01/test-gate-v2.sh` (boundary cases, missing-reading cases, "v2 LOOSER than v1" check).
Not covered: the real host files, the `free`/`df`/`pgrep` stubs.
