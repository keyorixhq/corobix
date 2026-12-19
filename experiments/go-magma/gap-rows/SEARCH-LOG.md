# Search log (GO-MAGMA-3 gap rows)

Written 2026-12-19. Every search that was run is listed, including the ones that gave nothing. Regular expressions are shortened
to their key terms; the class a query served is in the first column. Counts are not recorded for exploratory queries; what each
query produced is in the `gap-seeds.tsv` rows (ids `GG-nnn`) and in `gap-excluded.tsv`.

## Sources used

| key | source | how it was read |
|---|---|---|
| `vulndb` | golang/vulndb `data/reports/*.yaml` (cloned read-only, indexed into a local TSV by a throwaway script: id, module, summary, CWE, CVE, GHSA, fix URL) | line-level parse, no network after clone; dates from `https://vuln.go.dev/ID/<GO-id>.json` |
| `golang-go-commit` | golang/go `master` history (treeless clone), commits with a `Fixes #` line, grepped by message | `git log --grep`, hashes resolved with git, CLs matched by `Reviewed-on` |
| `release-tag` | upstream release tags, only to confirm that a backport fix is in a released version (GG-607, GG-709) | `git merge-base --is-ancestor` |

## Queries

| class | source | query terms | result |
|---|---|---|---|
| 1 | golang-go-commit | since 2023: round trip, idempot, canonical, normali, String() | seeds GG-101..GG-109 |
| 1 | golang-go-commit | since 2024: Indent, prefix | GG-109 |
| 2 | golang-go-commit | since 2022: differ, inconsisten, disagree, mismatch, stricter, lenient, accept/reject invalid | GG-201, GG-202, GG-203, GG-205 |
| 2 | golang-go-commit | since 2024: differential, disagree, inconsistent, mismatch, RFC, strict, lenient, accept, reject | GG-206 |
| 2 | vulndb | parser differential in gin/echo/fasthttp (one candidate looked at, GG-204 ClientIP trust) | rejected: not a differential, no row |
| 3 | vulndb | signature, ecdsa, ed25519, ed448, schnorr, rsa, aead, asn | GG-301..GG-309, GG-312 |
| 3 | golang-go-commit | x509 constraints, trailing data | GG-310, GG-311 |
| 4 | vulndb | traversal, symlink, zip slip, argument injection, option injection, ssrf, crlf, redirect | GG-401..GG-408, GG-412 |
| 4 | golang-go-commit | CRLF/trailers, redirect host, header copy | GG-409, GG-410, GG-411 |
| 5 | vulndb | race condition, data race, TOCTOU, concurrent, atomic, mutex, double use, lost update (app-heavy modules skipped) | GG-507, GG-508 |
| 5 | golang-go-commit | since 2020: data race, race condition, racy, not safe, concurrent use/access (test/doc/deflake commits removed) | GG-501, GG-502 |
| 5 | golang-go-commit | since 2024: race, atomic, concurrent, mutex, lost, twice | GG-503; GG-504 rejected (lost wakeup = hang) |
| 6 | vulndb | overflow, truncat, wrap-around, off-by-one, integer conversion, signedness, sign extension, underflow (app-heavy modules skipped) | GG-607, GG-608 |
| 6 | golang-go-commit | since 2022 and 2023: overflow, truncat, wrap, conversion, wrong result, int32, uint32 | GG-601..GG-606 |
| 7 | vulndb | expir, replay, nonce, not-before, not-after, clock, timestamp, ttl, stale | GG-703, GG-707, GG-708, GG-709, GG-710; GG-701, GG-702, GG-704, GG-705, GG-706 rejected after reading the fix (documentation-only, or not a time decision) |
| 8 | vulndb | ignored error, swallowed, fail open, unchecked error, silently, incorrectly return/treat | GG-309, GG-805..GG-809 |
| 8 | golang-go-commit | since 2021: ignore/swallow error, silently ignore/drop/succeed, error lost/dropped/masked | GG-801..GG-804 |

## Candidates read and rejected before the build

Early seed ids were renumbered; these are named by module or commit subject, not by id.

| candidate | reason |
|---|---|
| std: keep RSA CRT values in ParsePKCS1PrivateKey | performance change, no wrong result |
| std: connCount underflow race; ReverseProxy 1xx race; readdir dirinfo race; Config.Clone ticket keys | effect is a panic or a redundant allocation, not a wrong result |
| std: database/sql closingMutex | lost wakeup = hang (deadlock class, not a wrong result) |
| gin ClientIP trusted proxies | not a differential |
| tar-utils "match default tar errors", fasthttp normalizePath (Windows) | unclear fix intent; Windows-only path code |
| nats-io/jwt, altcha splice, nebula-mesh TTL, fiber csrf, fosite | documentation-only fix, or not a time/replay decision |
| gobase (GG-507), workflow-manager (GG-508), zitadel (GG-709) | kept in `gap-candidates.tsv` with status `excluded` or `infeasible-build` and a reason, see `gap-excluded.tsv` and the status column |

## Sources named in the brief that were NOT searched

These were not searched in this pass. They are reachable work, not closed ones; the report lists the effect on each class.

| source | status |
|---|---|
| GHSA advisory search by CWE (22, 59, 88, 918, 113, 150, 190, 681, 367, 362, 295, 347, 345, 613, 303, 755, 391, 176, 180, 20) | not queried directly. The Go vulndb carries the same advisories for Go modules and was searched by summary text, not by CWE id |
| OSV API | unreachable from the sandbox (network allow-list) |
| Wycheproof families, Go libraries with acceptance bugs | not searched as a source; class 3 rows come from the vulndb and from std commits |
| GoBench / GoKer concurrency rows | not searched |
| Go YAML / TOML / JSON differential findings | not searched |
| golang.org/x issue tracker (x/net, x/text, x/crypto) | not searched beyond what vulndb names; no x/ row |
| fuzz-corpus registry | not a source (read only for dedup keys, via `known-keys.tsv`) |

## Fix years

Per fix year counts are in the report (`SESSION-GO-MAGMA-3.md`); the TSV carries `fix_year` in `gap-extra.tsv`.
