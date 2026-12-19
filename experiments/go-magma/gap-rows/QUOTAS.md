# Go Magma gap rows: class quotas (fixed before any search result is recorded)

Written 2026-12-19, project doc `bug-class-coverage-map`. This file is committed before `SEARCH-LOG.md`, `gap-candidates.tsv`
and `gap-extra.tsv` exist. It extends `experiments/go-magma/SELECTION.md` of PR #169 (branch `go-magma-1/manifest`) and the
registry rules of GO-MAGMA-2 (branch `go-magma-2/registry-rows`); it changes neither. A later change to a rule or a quota needs
its own commit with the reason, and every row it moves is listed in that commit message.

## Why quotas, fixed first

Our corpus is panic and resource heavy (#169: panic 24, resource 18 of 73 rows). A manifest built by "whatever turns up first" would
repeat that, because crash bugs are the easiest to find, to reproduce and to describe. The quotas below are fixed before the
first search result is recorded, so rows are not chosen by how easy they are to collect or to harness. A quota is a target:
the report states the real number found and the real number usable per class, and a class that falls short stays short. No weak
row is added to reach a quota. A row that fails a rule below is recorded (with its reason) in `gap-excluded.tsv`, not hidden.

## The eight classes

`class_gap` in `gap-extra.tsv` takes one value per row. If a defect fits two classes, the first class in this precedence order
wins: 3, 7, 5, 6, 4, 8, 2, 1 (the more specific root cause first). The precedence is fixed here and is not used to move rows
between classes after the fact.

| # | class | quota | definition | oracle a fuzzer must check (`oracle_needed`) |
|---|---|---|---|---|
| 1 | round-trip / idempotence / normalisation / canonicalisation | 8 | an encode/decode, parse/print, clean/normalise or canonicalise step that does not return to the same value, is not idempotent, or yields different canonical forms for equal inputs, with no crash | `round-trip`: `decode(encode(x)) == x`, `f(f(x)) == f(x)`, or `canon(a) == canon(b)` for equal `a`, `b` |
| 2 | differential | 8 | two implementations or two parsers (inside Go, or Go against a reference) disagree on the same input, or one accepts what the other rejects | `differential`: run both, compare accept/reject and the parsed value |
| 3 | crypto logic with a known test-vector form | 8 | a signature, AEAD, ECDSA, RSA, KDF or ASN.1/DER acceptance or rejection bug (wrong accept of an invalid vector, wrong reject of a valid one, malleability) | `test-vector`: Wycheproof-style vector set with an expected valid/invalid verdict |
| 4 | injection sinks | 8 | path traversal, symlink following, argv or option injection, SSRF or redirect handling, CRLF or header injection, terminal escape injection: untrusted input reaches a sink that gives it meaning | `property`: a stated sink property (the resolved path stays under the root, no CR/LF reaches the header, no option-looking argument reaches argv, the request stays on the allowed host) |
| 5 | races / atomicity | 6 | a data race or a missing atomic step whose effect is an observable wrong result (wrong value, lost update, double use), not only a crash or a race-detector report | `property`: a stated post-condition checked after concurrent calls, under a controlled schedule or loop count |
| 6 | arithmetic overflow / conversion with a wrong result | 6 | integer overflow, truncation, sign or width conversion that produces a wrong value or a wrong decision without a panic | `property`: result compared with a big-integer or wide-type reference |
| 7 | time / expiry / replay | 5 | a clock, TTL, token-expiry, not-before/not-after, nonce or replay decision that is wrong (expired accepted, valid rejected, replay accepted) | `property`: decision checked against an injected clock or a stated lifetime |
| 8 | fail-open / error mapping | 5 | an error is swallowed into success, into not-found, or into a weaker mode (verification skipped, check bypassed on error) | `property`: the failing condition must produce an error, not a success value |

Total target 54. Cap 10 per class (a class that has more usable rows than 10 stops at 10 by lowest `id`, the rest are `reserve`,
not deleted).

`oracle_needed` takes: `crash`, `round-trip`, `differential`, `property`, `test-vector`. `oracle_effort` is the estimated harness
cost: `S` up to 2 person-hours, `M` over 2 up to 8, `L` over 8 up to 16 (a harness above 400 lines is excluded, see below).
The effort is an estimate made from the fix diff and the public API at the vulnerable parent; nothing is run.

## Usable-row rule (all must hold; otherwise the row is not usable)

1. **Public fix commit** in a released version or on the default branch of a public repository (checked with git, not from an
   advisory text alone). Unmerged pull requests do not count.
2. **Public evidence**: a GO id, GHSA, CVE, public issue or public pull request names the defect.
3. **Compiles at the vulnerable parent**: `go build` of the package that holds the reach marker, `CGO_ENABLED=0`,
   `GOTOOLCHAIN=local`, in a scratch copy, nothing else is run. Rows in `std` cannot be built here and stay `feasible-toolchain`
   as in #169; they count as usable and are reported separately.
4. **Reach marker** `file:line`, derived from the fix diff in vulnerable-parent coordinates.
5. **Licence known** (SPDX guess from the LICENSE file at the parent; `unknown` or `none-file` is not usable).
6. **Pinned by full 40-character hash** for fix and parent (`git rev-parse <fix>^1`). Unresolvable means status `unresolved`,
   never a guess.
7. A harness can reach the defect through exported API (or a test-reachable function), as in #169 rule 4.

## Exclusion rule

`cgo-only` (the defect is only in code that needs cgo), `needs-network` or `needs-external-service` (database, container
runtime, external process; in-process loopback servers made by the harness are allowed), `harness-too-large` (the harness would
need more than 400 lines), `synthetic` (injected or extracted bugs), `fix-unmerged`, `no-fix-commit`, `not-pinnable`,
`internal-entry-only`, `not-go`, `duplicate`. Every excluded row is listed with its reason; reasons are not merged into a
catch-all.

## Dedup rule

A candidate is a `duplicate` when its fix commit hash, or any of its GO id, GHSA id or CVE id, already appears in (a) #169's
`candidates.tsv` or `excluded.tsv`, (b) GO-MAGMA-2's `candidates-registry.tsv` (including `ref_ids`), or (c) another row in this
directory. Two advisories that share one fix commit are one row. `duplicate_of` in `gap-extra.tsv` names the earlier id. The
fuzz-corpus registry is not a source here; it is read only to detect duplicates by advisory, GHSA, GO id or fix commit.

## Data hygiene

Identifiers only: ids, URLs, commit hashes, file paths, sha256, class labels in our words. No crash bytes, no exploit input, no
exploit detail, no text copied from advisories. Third-party trees are untrusted: only `git`, `go list` and compile-only
`go build` / `go vet` run on them, in scratch copies that are deleted afterwards. No fuzzing, no harness, no test is executed.
`visibility` is `undecided` for every row until the publication policy of #169 (`LICENSING.md`) is applied.
