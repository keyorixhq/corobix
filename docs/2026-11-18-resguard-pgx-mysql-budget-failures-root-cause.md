# RESGUARD pgx/mysql budget failures on clean main: root cause (2026-11-18)

Context: keyorix #4500 red CI. Five targets fail RESGUARD alloc budgets when fuzzed on clean main (78a4cab56). Not caused by #4500; its `fuzz-changed` job merely fuzzes them.

## Verdict per target (all deterministic on a 7-9 byte crasher, replayed in isolation)

| Target | Alloc | Root cause | Class |
|---|---|---|---|
| FuzzPgxCopyResponse | 775 MB, 9 B input ('Z' + length 0x2e2e2e2e) | pgproto3 `chunkReader.Next(n)` -> `iobufpool.Get(n)` sized from the server-claimed length before any body bytes arrive | by-design in pgx v5.13.0 (cap 1 GiB = PG limit; knob `MaxProtocolMessageBodyLen` / `Frontend.SetMaxBodyLen`); keyorix sets no cap |
| FuzzPgxHandshake | 8.6 MB | same (iobufpool size class) | same |
| FuzzPgxExtendedResponse | 8.5 MB | same | same |
| FuzzMySQLPreparedResponse | 3.1 MB, 7 B input | go-sql-driver `buffer.fill` sized from claimed packet length (<= maxAllowedPacket) | by-design; RSS stays flat (16 MB after 20 repeats) |
| FuzzPgxSSLNegotiation | 241 KB, 1 B seed | one-time lazy init (pgtype default map, regexp, net.open) charged to the first measured input in a cold process; budget (77 KB) was calibrated warm | budget calibration bug |

SSL evidence: `go test -run '^FuzzPgxSSLNegotiation$'` alone fails; the whole-package seed run passes (earlier targets warm the process).

## Lessons for AI-guided fuzzing (the reusable part)

- **Per-input-byte resource slope (Floor + PerByte*N) is the wrong model for length-prefixed protocols.** The cost is driven by a number inside the input, not by its size. Judge such targets with an absolute ceiling (calibrated AbsMax + the bound the product itself enforces), not a slope. Implemented as `Budget.UseBoundedAbsolute` (keyorix `internal/fuzzutil/resguard`, invariant `INV-RES-bounded-absolute-from-product-cap`).
- **The oracle must exercise what ships.** The harness built its pgx config without the production hardening, so it fuzzed a configuration nobody runs. Build the target through the same constructor as the product.
- **Cold-start initialisation is charged to the first measured input.** Warm the process unmetered before calibrating or measuring, otherwise a one-time init shows up as an "amplification bug" (SSL case).
- **The calibration corpus must reach every branch the fuzzer can reach** (here: the accepted-SSL 'S' branch). A budget calibrated on a corpus that skips a branch is too tight for that branch; the fuzzer then "finds" it within seconds (found by a 6-byte input, 89 KB vs 77 KB budget).
- **Triage question that separated real from noise:** is the cost reachable through a live caller, and is it a library design choice with a documented knob? Here yes to both, so the right move was a local protection plus a budget-model fix, not an upstream report.

## Real-world cost (RSS, not TotalAlloc)

Copy crasher replay: count=1 -> 15 MB max RSS (fresh mmap pages untouched); count=20 in one process -> 1.5 GB max RSS (reused spans are zeroed, so pages are touched). Repeated hostile connections turn 9 bytes into ~750 MB resident each; concurrency multiplies (4 goroutines ~5.9 GB); a 512 MiB cgroup with GOMEMLIMIT=400MiB was OOM-killed on the 3rd dial. MySQL does not show this.

## Reachability (traced at the dial layer only)

- `internal/dynamic/postgres.go` `connectPostgres` -> `pgx.ConnectConfig` with a project-admin-supplied `admin_dsn`, no `MaxProtocolMessageBodyLen` set anywhere in the repo (grep). Impact: multi-tenant only (project admin -> server-wide DoS).
- Threat: rogue/compromised target DB, or MITM when sslmode is not verify. Not traced: whether any request path lets a non-admin choose the DSN, and how many parallel connections the dynamic engine can open.
- Storage (gorm/pgx) connects to the trusted metadata DB; not assessed.

## Upstream

Not report-worthy: pgx documents the knob (CHANGELOG v5.5.2, 5.7.2, 5.9.0, 5.10.0, 5.11.0) and its default matches PostgreSQL's own 1 GiB limit. No registry entry needed.

## Fix (keyorix PR #4521)

1. `internal/pgxlimits.Apply` sets `MaxProtocolMessageBodyLen = 1 MiB` in `dynamic.connectPostgres`; test asserts the effect (allocation across Issue/Renew/Revoke against a hostile server), red before / green after.
2. AST guard: every pgx connect idiom in `internal/dynamic` must go through `connectPostgres` (with planted-violation red cases).
3. Harness: pgx config built through the same hardened path, unmetered warm-up, `{'S'}` seeds, budgets regenerated with `UseBoundedAbsolute`; MySQL uses the 16 MiB-1 packet maximum as its bound.

Repro: fresh worktree of main on pve01, `go test -run 'FuzzPgxCopyResponse/<crasher>' ./fuzz/thirdparty/pgx` with the crasher bytes `Z` + four 0x2e + ... (kept in ~/proj/.scratch/t4500/, not in the registry).
