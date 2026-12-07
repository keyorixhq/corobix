# Taint oracle - validation results

Rules were fixed in `PREREG.md` (commit 670527c4) before any validation run. Host: pve01, one pinned core,
nice 19, Go 1.27.1 toolchain copy, `-parallel 1`. Details of individual findings are kept out of this repo.

## V1 positive control (Keyorix dynamic-secret DSN local file read, pre-fix commit of PR #3952)

PASS. At the pre-fix commit the oracle failed 3 of 3 runs (21 s to 52 s to first failure) with no knowledge of the
path: the DSN marker reached os.OpenFile through the pgx and mongo-driver TLS file options. At the fixed
commit a 600 s run was clean. The MySQL LOCAL INFILE variant is server-originated, so pure input-to-sink does
not see it; the rogue-server harness (`FuzzTaintMySQLServerInfile`) found it in 21 s at the pre-fix commit
(3/3 replays) and is clean at the fixed commit.
Caveat: the first campaign missed the MySQL variant because the DSN-key vocabulary was lower-cased; the
case-preserving vocabulary (`cmd/taintdict`) fixed it. That was a harness bug, not an oracle bug.

## V2 planted defects

PASS. exec, os.Open, net.Dial, sql query text, template parse, http URL host and log output planted in
`planted_test.go` are all detected and classified (path, command, host, query, template, urltail/log).
A uritemplate-based sensitivity check initially failed to be a valid plant (the template made authority
injection impossible by construction); redone with `TAINT_PLANT=1` and detected within 1 s.

## V3 negative controls

PASS. Six negative controls silent over 100,000 iterations each.

## V4 overhead

FAIL against the pre-registered threshold. Pre-registered metric was fuzz execs/s; it proved too noisy
(about 10x run-to-run variance), so a deterministic benchmark (`BenchmarkOverhead`, ns/op) replaced it. This
is a deviation from PREREG, disclosed here.

| Config | median ns/op (10 runs) | ratio vs plain |
|---|---|---|
| (a) plain `go test` | about 4.0k | 1.00 |
| (b) overlay, no marker | about 5.1k | about 0.78 (interleaved rerun median about 0.78) |
| (c) overlay, marker in every input | about 4.8k | about 0.83 (within noise of b) |
| (d) marker reaching an Expect-ed Stat | about 12.3k | about 0.32 |

Threshold (b)/(a) >= 0.90 was not met on this micro workload (about 4 microseconds of work with three hooked
sinks, so about 0.35 microseconds per sink call). The "cheap when no marker is present" claim is withdrawn for
sink-dense micro targets. For targets doing real work per input the absolute cost is small, but that was not
measured against the threshold. Case (d) is dominated by stack capture and is expected only on a violation or
an Expect-ed flow.

## Application summary

Real sinks existed in Keyorix dynamic secrets (control above) and in DashDiag collectors (two low-severity
hardening candidates). Keyorix config, connect, backup restore, DashDiag baseline and raw source, and the
four wave-1 libraries produced no new flows after contract allow-lists (3 runs of 600 s where run).

## Limits

reflect/unsafe sizes are not covered; transformations that destroy the marker hide flows; sinks that bypass
the patched funnels are not seen; collector coverage under replay is unmeasured; the overlay needs a
toolchain outside GOMODCACHE.
