# archdiff: pre-registration

Written and committed BEFORE any archdiff run (design fixed; no code written or executed
against planted defects or real targets). Anything changed after the first run goes
in "Amendments" at the bottom, dated, with the reason. Text above is never edited.

Date: 2026-11-07. Author: Claude session for Andrei Beshkov.

## 1. Claim under test

For a fixed input, fixed code and fixed Go toolchain, the observable result of a
fuzz-harness body must be identical across execution environments and across
repeated runs. A mismatch is a candidate defect: float fusion, unspecified order,
data race, uninitialised or stale memory, assembly-vs-generic disagreement,
compiler-optimisation dependence, or a harness artifact.

## 2. Result digest

A harness adapter feeds everything observable to a digest object `D`: return
values (`Any`, canonical reflect walk), error class plus normalised text (`Err`),
output bytes (`Bytes`), ints, bools, floats. Per field we keep an FNV-64a hash and
a printable preview; the digest is SHA-256 over (label, kind, field-hash, length)
tuples. Fixed normalisations (not tunable per target):

- map keys sorted by canonical encoding (maps are unordered by contract, so the
  digest of a map VALUE is order-free; order dependence inside the code under test
  must surface in what it returns or writes);
- float64/float32: exact bits, except every NaN is one value (payload and sign of
  NaN are not compared); -0 and +0 stay distinct;
- pointers are dereferenced, never printed; cycles cut at depth 64; func/chan/
  unsafe.Pointer contribute kind only; time.Time is UTC UnixNano;
- error text: hex runs of 4+ digits after 0x, goroutine ids, RFC3339-like times,
  temp/module/home paths are replaced by fixed tokens.

Anything else that differs is a divergence, however small.

## 3. Variants (execution environments)

Toolchain: ONE Go toolchain (the Mac's go1.27.3) cross-compiles every binary, so
compiler version cannot explain a difference (pve01's own go1.24.4 is not used).
Builds use `GOFLAGS=-p=2 -trimpath`, `CGO_ENABLED=0` except `-race` (cgo, Mac only).

| id | GOOS/GOARCH | build | run env | host |
|----|-------------|-------|---------|------|
| mac-arm64 (BASELINE) | darwin/arm64 | default | default | Mac |
| mac-arm64-nol | darwin/arm64 | `-gcflags=all=-N -l` | | Mac |
| mac-arm64-purego | darwin/arm64 | `-tags purego` | | Mac |
| mac-arm64-cpuoff | darwin/arm64 | default | `GODEBUG=cpu.all=off` if accepted, else each cpu.X=off | Mac |
| mac-arm64-p1 | darwin/arm64 | default | `GOMAXPROCS=1` | Mac |
| mac-arm64-pN | darwin/arm64 | default | `GOMAXPROCS=8` | Mac |
| mac-arm64-gc1 | darwin/arm64 | default | `GOGC=1` | Mac |
| mac-arm64-race | darwin/arm64 | `-race` | | Mac |
| mac-amd64-rosetta | darwin/amd64 | default (v1) | via `arch -x86_64` | Mac |
| lin-amd64 | linux/amd64 | GOAMD64=v1 | | pve01 |
| lin-amd64-v3 | linux/amd64 | GOAMD64=v3 | | pve01 (i7-6700 has FMA, AVX2, BMI2) |
| lin-amd64-nol | linux/amd64 | `-N -l` | | pve01 |
| lin-amd64-purego | linux/amd64 | `-tags purego` | | pve01 |
| lin-amd64-cpuoff | linux/amd64 | default | `GODEBUG=cpu.all=off` (as above) | pve01 |
| lin-amd64-p1 | linux/amd64 | default | `GOMAXPROCS=1` | pve01 |
| lin-arm64 | linux/arm64 | default | | only if Docker on the Mac is running; otherwise reported as NOT RUN |

`-tags purego` and `cpu.*=off` only matter where code has such switches; the tool
does not require it. GOAMD64=v2/v4 are not run (v3 already enables FMA, the
dominant effect). Quick profile = Mac variants only; full = all rows.

## 4. Inputs

Per target: seed inputs from (a) corpus/ and crashers/ trees of this repo and the
private crasher trees for that library, (b) `testdata/fuzz` files, (c) the
adapter's own hand-written seeds. Plus deterministic mutants (splitmix64, fixed
seed 20261107): 24 per seed, cap 4000 inputs per target, materialised ONCE on the
Mac into files and the same files are shipped to pve01 (no per-arch generation).

## 5. Determinism mode

Each input is run K=3 times in one process (fresh `D` each) -> in-process
instability `u`. Each variant is also run in 3 separate processes with different
input orders (forward, reverse, seeded shuffle), so map seeds, ASLR and heap
history differ -> cross-process/cross-order instability. A baseline digest is
accepted only if all of these agree.

## 6. Divergence protocol

Candidate: any input where some variant's digest differs from BASELINE, or any
variant is internally unstable. Confirm: re-run the candidate ALONE in a fresh
process, >=3 times per involved variant (>=20 if any run disagreed). Stable
divergence = all repeats agree within each variant. Otherwise NONDET with a
measured rate. Candidate that disappears when run alone = STATE-LEAK.
Processes that crash or time out (60 s per input): input is re-run alone; crash
class recorded as its own digest (`CRASH:<first panic/fatal line, normalised>`).

Minimise: byte-level delta debugging in batches (all single-chunk deletions per
round, then byte simplification), predicate = "the same two variants still give
different digests, stably". Budget 12 rounds, 400 candidates per round.

## 7. Classification (ordered, first match wins; evidence is stored)

C0 harness-artifact: diverging previews are equal after aggressive normalisation
   (digit runs >=6 stripped, tokens like paths/times/addresses) or the label starts
   with `env.`/`time.`.
C1 perf-artifact: divergence is only timeout/OOM in -race or -N -l variants.
C2 data-race: `-race` variant reports DATA RACE for the input, or NONDET that is
   stable at GOMAXPROCS=1 but unstable at GOMAXPROCS>1.
C3 state-leak/uninitialised: candidate vanishes when run alone or changes with
   input order (stale/uninitialised memory, global state), or differs between
   GOGC default and GOGC=1 on the same binary.
C4 map-order/unspecified-order: NONDET at GOMAXPROCS=1, race-clean, and the
   diverging values are permutations of each other (sorted-token equal) or floats
   with relative difference < 1e-9.
C5 nondet-single-thread-other: NONDET at GOMAXPROCS=1, race-clean, not C4
   (unsafe/uninitialised memory presumed).
C6 assembly-vs-generic: stable divergence between default and `purego`/cpuoff on
   the same GOOS/GOARCH while default and `-N -l` agree.
C7 float/FMA: stable, diverging fields are floats (or numeric within 1e-6
   relative), set of differing variants is {arm64*, amd64-v3} versus {amd64-v1}
   -> `float/FMA`; other float differences -> `float/other`.
C8 optimisation-dependent: stable divergence default vs `-N -l` on same arch.
C9 arch/os-specific: stable divergence only across GOARCH or GOOS with otherwise
   identical flags (int width, endianness, syscalls, OS data).
C10 unclassified: manual triage.

## 8. Validation (must pass before any real target counts)

Planted defects, each in its own function with a single clear cause:
P1 FMA-dependent float expression `a*b+c`; P2 map-iteration-order dependence
(string join of map range, and float sum); P3 unsynchronised counter race; P4
uninitialised read (`strings.Builder.Grow` tail read through unsafe); P5
assembly-vs-generic mismatch simulated with `!purego` / `purego` build tags.
Controls (must stay silent): C-a pure integer arithmetic; C-b explicit
`math.FMA` and `float64(a*b)+c` (spec-forbidden fusion); C-c sort+join of map keys;
C-d mutex-protected counter; C-e sha256/hmac/pbkdf2-style hashing of the input;
C-f json round trip with sorted keys; C-g zeroed buffer reuse; C-h integer
`math/bits` ops.

Pass criteria:
V1 each of P1..P5 is detected (some stable or NONDET divergence flagged on the
   planted corpus, quick+full profiles), P2-P4 in >= 9 of 10 independent runs.
V2 classification label is the expected one for >= 4 of 5 (misses are reported).
V3 controls: 0 divergences and 0 instability across 3 full-matrix runs. Any false
   positive means the tool failed validation; fix, record as amendment, re-run.
V4 overhead: ns per call with digest vs adapter body without hashing, on three
   workloads (small parse result, 4 KiB bytes, nested map/struct). Reported as
   measured, no pass bar; >2x on parser-class workloads is flagged "heavy".

## 9. Application

Order: upstream-wave1 modules (cbor, yaml, jsonschema, uritemplate, goxmldsig,
pkcs8, mongoscram, gomail, redis), fuzzguard/libs, Keyorix libconformance and crypto
wrappers, DashDiag parsers. Adapters are injected into the existing harness
module with `go -overlay` (no edits to those modules). Targets get a "depth"
statistic (fraction of inputs not rejected by the first parse) so a clean result
is not mistaken for coverage.

Outcome vocabulary: DIVERGENCE (classified, replayed), NONDET, CLEAN(n inputs,
variants, depth), NOT-RUN(reason). "Did not pay off" is a valid outcome and will be
stated plainly. Security-relevant divergences go only to
~/proj/archdiff-private/FINDINGS.md, never to this repo, PRs or issues.

## 10. Resources

Mac: short runs only (<= 2 jobs, builds -p=2). pve01: rsync to
/root/work/archdiff/, `nice -n 19`, `taskset -c 0,1` until /root/wave4/done exists
(about 2026-11-08 02:00 UTC), then at most 4 cores. Never touch CT 100/221/240/270.
Everything cleaned from pve01 by 2026-11-09 22:00 UTC.

## Amendments

A1 (2026-11-07, after the first planted run): C0 digit-run stripping erased the
difference between two float previews that differ only in far digits, so P1 (FMA)
was labelled harness-artifact. Fix: float-kind fields are never C0 candidates; C0
applies to string/int/bytes/error fields only. Found by validation, before any real
target was run.

A2 (2026-11-07, after the first planted run): P2 (map order) was labelled C2
data-race on some inputs because the GOMAXPROCS=1 variant happened to be stable in
only 6 replays (a 2-key map is unstable 50% per run). Fix: the C2 "stable at
GOMAXPROCS=1" clause requires >= 20 replays at p1, and variants {baseline, p1, pN,
lin-amd64, lin-amd64-p1} get 20 replays whenever the candidate is unstable anywhere
(first 4 candidates per target; others 6). Candidate selection is capped at 2 per
signature and 8 per target (not stated above).

A3 (2026-11-07, after the first overhead measurement): per-field hash changed from
FNV-1a (byte at a time) to a word-at-a-time multiplicative hash with explicit
little-endian loads, because the 4 KiB bytes workload was 3.2x the body. Digest
semantics are unchanged (equality of fields); only speed. Both overhead numbers are
reported in RESULTS.
