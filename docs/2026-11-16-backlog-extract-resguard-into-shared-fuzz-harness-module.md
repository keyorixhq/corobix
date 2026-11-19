# Backlog: extract resguard into a shared module in fuzz-harness (decided 2026-11-16, do tomorrow or later)

Decision with Andrei, 2026-11-16: do NOT block today's work on this. Today the total-fuzzing sessions for third-party libraries (yg1, p7t, cb1, js1) run with ad-hoc resource checks. The shared module is a later, calm refactor.

## Why
- `internal/fuzzutil/resguard` (keyorix, ~2000 lines) is `internal`, so a third-party library clone cannot import it. dashdiag has a second, shorter copy (`internal/testutil/resource`). Three places would hold one invariant.
- Resource oracles (budget p99 x factor, AbsMax, heap-delta drift, NetMeter, SleepClock, disk) are what found the yaml O(n^2) class of bugs. Sessions in library clones only have runtime.MemStats / testing.AllocsPerRun plus a wall-clock cap: fine for panics and hangs, coarser for super-linear memory.

## Target design
- New module in the private repo `keyorixhq/fuzz-harness` (last push 2026-10-02; the code repo is now renamed keyorixhq/corobix): `resguard`, standard library only, no `internal`.
- Core: Probe/Cost, budget with calibration, AbsMax, clocks, drift (live_heap per-input delta, LiveHeapAbs), disk, net, sleep.
- Not in core: `gormcost.go` (gorm), anything importing keyorix `fuzzutil/complexity` and `fuzzutil/taint`, WorldDigest. These stay in keyorix or go into a sub-package.
- INVARIANTS fragments move with the code.
- Unify dashdiag `testutil/resource` onto it.
- For sessions without network: vendor the module into the clone before launch.
- Added 2026-11-18: carry `Budget.UseBoundedAbsolute` and its invariant (`INV-RES-bounded-absolute-from-product-cap`) into the core; length-prefixed protocol targets need it (see the pgx/mysql root-cause doc).

## Order of work
1. One pve session (about 3 h) extracts the core into the new module with tests, no changes to keyorix or dashdiag.
2. New fuzz targets (libraries, future projects) use it from day one.
3. Separate PR migrating keyorix and dashdiag imports, only after the current fuzz-branch PRs have merged (more than twenty branches use the current import path; do not touch them in between).
4. Port the best library targets (from the total-fuzzing sessions) into the keyorix thirdparty lane with resguard for long vCD runs.

## Current state of the stopgap (2026-11-16)
- Library clones on pve01 at `/mnt/data/wave4/{yg1,cb1,js1,p7t,tsd}`, branches `fuzz/total-<name>`, tasks in `in/<name>-task.md`, queue `night-queue7.sh` (order yg1, p7t, cb1, js1). Resource oracles there are ad hoc and must be re-run under resguard when the module exists.
- Maintainer activity (GitHub, 2026-11-16): yaml/go-yaml pushed 2026-11-14, v4.0.0 on 2026-11-04, 28 issues closed in 90 days; fxamacker/cbor pushed 2026-11-15, v2.10.0; digitorus/pkcs7 pushed 2026-11-04; santhosh-tekuri/jsonschema pushed 2026-11-12 but only 1 issue closed in 90 days; digitorus/timestamp last push 2026-09-14.
