# Go Magma: selection rules (fixed before the candidate list is built)

These rules are committed before `candidates.tsv` exists. A later change to a rule needs its own commit
with the reason, and every row it moves is listed in that commit message.

## Unit of the benchmark

One row is one real, already fixed defect in Go code: the repository, the commit that fixed it, and the
commit right before it (the vulnerable parent). There is no composite application. The harness for a
row is written later, against the vulnerable parent, and is the same for every arm (see PROTOCOL.md).

## Inclusion (all must hold)

1. **Public fix.** A fix commit exists in a public repository and is reachable from that repository's
   default branch (or, for the Go toolchain, from `master`). Unmerged pull requests do not count.
2. **Public evidence.** A public advisory (GO id, GHSA, CVE), a public issue, or a public pull request
   names the defect. Listing it here therefore says nothing that is not already public.
3. **Pinned by hash.** The vulnerable parent is a full 40-character commit hash obtained with git
   (`git rev-parse <fix>^1`; for a merge commit the first parent). Tag ranges and version strings alone
   do not count.
4. **Public-API harness.** A harness can reach the defect through exported API of the module (or a
   fuzz function already exists at the vulnerable commit). Rows that need a patched or internal entry
   point are excluded.
5. **Deterministic oracle.** One of: panic, timeout, out-of-memory / allocation bound (class
   `resource`), sanitizer report, differential against a reference, a stated property, or a goroutine
   leak / deadlock check (concurrency stratum only). The oracle must not depend on wall-clock races
   outside the controlled schedule.
6. **Self-contained.** No network service, database, container runtime or external process is needed
   to trigger the defect. In-process loopback servers created by the harness are allowed.
7. **Replay gate (applied at build time on the server, not here).** Before a row enters a run, the
   original oracle must fire on N of N replays (N = 5) of the known trigger at the vulnerable parent and
   on 0 of N at the fix. A row that fires on fewer than N of N moves to `excluded.tsv` with reason
   `flaky-replay`. Timeout and out-of-memory rows are kept in the separate class `resource`, because
   they are the most likely to flake.

## Stratification

- Two strata that are never compared with each other:
  - `input`: defects triggered by input bytes (fuzzing proper).
  - `concurrency`: blocking bugs, goroutine leaks and deadlocks triggered by a schedule
    (`trigger=schedule`, `oracle=leak` or `deadlock`). Input-fuzzing results never include these rows.
- Within `input`, no defect class may exceed 40% of the feasible rows, and at least 4 classes must be
  present. If a class exceeds 40%, rows of that class leave the selected set by the split hash order
  (highest hash first). They get status `reserve` with reason `class-cap` in `candidates.tsv`, no split,
  and are not listed in `excluded.tsv`. A reserve row passes every other rule, is pinned and verified
  like a feasible row, and re-enters the selected set when rows of other classes are added (the cap is
  recomputed over the whole list on every build).
- Amendment 1 (GO-MAGMA-1, 2026-12-19), changed from "dropped and recorded in `excluded.tsv`". Reason:
  46 input rows build, but only 5 classes occur and two dominate (panic 24, resource 18; logic 2,
  arith 1, differential 1). The cap leaves 20 selected input rows. Recording the other 26 as excluded
  would make verified rows look unusable and lose them for later refreshes. Rows moved from excluded
  to reserve: GM-002 004 005 007 008 012 013 014 016 017 018 019 020 024 025 026 027 029 033 034 036
  038 040 041 043 045.
- Class labels (our words): `panic` (index, slice, nil, conversion), `resource` (algorithmic complexity,
  unbounded allocation, unbounded recursion, infinite loop), `arith` (integer overflow or truncation),
  `differential` (wrong result against a reference or against a second parser), `logic` (wrong accept
  or reject, authorisation), `leak` (goroutine leak), `deadlock`, `race` (data race), `other`.

## Exclusion (recorded with the reason, row by row, in excluded.tsv)

`fix-unmerged`, `no-fix-commit` (no public fix can be identified), `not-pinnable` (only a tag or version
range), `needs-network`, `needs-external-process`, `internal-entry-only`, `synthetic` (inserted or
extracted bugs, for example bug kernels or injected panics), `not-go`, `duplicate` (same fix as another
row), `flaky-replay` (server time), `not-fuzz-related-match` (a search hit that only
matched a word such as a function name).

## Feasible

A row is `feasible` when inclusion rules 1 to 6 hold, its parent resolves, and `go build` of the
package that holds the reach marker succeeds at the vulnerable parent with the current toolchain
(`GOTOOLCHAIN=local`). Rows in the Go toolchain itself (`std`) need the toolchain built at the parent
on the server and are `feasible-toolchain` until then. A row whose module needs `go mod init` to build
(pre-module code) is `feasible-modinit`: its dependency versions are today's, not the historical ones.

## Visibility and split

- `visibility=public` for every row from public sources; `private` for our own rows
  (REDISCOVER-OWN-DEFECTS-1 set and the upstream records of our registry), which are joined later by id.
- The dev / held-out split is fixed by the seed in PROTOCOL.md section 2 and computed by
  `build_candidates.py`; nobody assigns it by hand.
