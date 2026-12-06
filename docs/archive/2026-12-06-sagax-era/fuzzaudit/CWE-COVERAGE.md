# What `fuzzaudit` can and can't find: a CWE-699 coverage map

## Purpose

CWE-699 ("Software Development") is MITRE's view of the Common Weakness
Enumeration organized by development concern — dozens of top-level
categories, several hundred individual weakness IDs, spanning everything
from memory-safety bugs to missing authentication to bad variable naming.
This document maps `fuzzaudit`'s actual methodology against that taxonomy
**honestly** — what it structurally finds, what it can help find only when a
human designs a bug-specific oracle, and what's out of scope entirely.

This exists to prevent exactly the failure mode this whole methodology
warns against elsewhere: a coverage claim that sounds broad ("we test for
Cryptographic Issues!") because it caught one implementation-level bug,
while the category it's claiming credit for is actually 90% architecture
and design concerns no fuzzer touches. A percentage is easy to make
misleading. A category-by-category table with a stated reason for each
verdict isn't.

**Caveat on exact CWE IDs**: the specific 4-digit numbers below were
compiled from general knowledge of the CWE-699 category structure, not a
verified live extraction — two automated fetch attempts against the real
page produced inconsistent/duplicated IDs and were discarded as unreliable
rather than used. **Before this document is published or cited externally,
verify each CWE ID against <https://cwe.mitre.org/data/definitions/699.html>
directly.** The category-level classification (does fuzzaudit's approach
apply, and why) is the durable content here; the ID numbers are a
citation detail to confirm, not something to trust blindly from this pass.

## How `fuzzaudit` actually finds bugs (recap, for calibrating the table)

Two real mechanisms, both demonstrated in the campaign that produced this
tool:

1. **Generic oracles applied to any parsing/decoding call site**:
   `FuzzGuard` (wall-clock hang/amplification) and
   `FuzzAssertBoundedAllocation` (declared-length-drives-disproportionate-
   allocation). These require no per-bug design — point them at a call site
   and they catch a specific *shape* of bug automatically.
2. **Human/AI-designed, bug-specific oracles**: a positive control mirroring
   a real function with a defect deliberately reintroduced, a deterministic
   PoC test, a differential/metamorphic check (e.g. "two authorization
   paths that make the same read must fail the same way"). These found the
   pkcs7 padding oracle, the gopsutil panics, the MCP symlink-escape path
   traversal, and the YAML null-handling bug — but each required a human to
   already suspect the shape of the bug and build a check for it. This is
   real coverage, but it does not generalize automatically the way (1) does.

Everything below is classified against these two mechanisms, not against
"could a sufficiently motivated security researcher ever find this."

## Coverage table

| Category (typical CWE-699 grouping) | fuzzaudit coverage | Why |
|---|---|---|
| **Memory Buffer / Resource Control Errors** (uncontrolled resource consumption, allocation without limits, buffer over-read) | **Direct** | Exactly what `FuzzAssertBoundedAllocation` + `FuzzGuard` were built for. The mysql/redis/gopsutil-v3 findings are textbook examples. |
| **Improper Check/Handling of Exceptional Conditions** (unguarded panics, unchecked error paths) | **Direct** | A recover-wrapped fuzz loop with a real corpus finds these reliably and cheaply — the single highest hit-rate category in this campaign (gopsutil v3, chi, mysql all hit here). |
| **Improper Input Validation** (type confusion, missing bounds/length checks, malformed-structure handling) | **Direct, with caveats** | Structural fuzzing of a parser's input space is the core use case. Caveat: finding a *crash* is direct; finding that validation is *semantically wrong* (accepts something it shouldn't for business reasons) needs a human-designed oracle, not just "doesn't panic." |
| **Data Neutralization / Injection Issues** (SQL/command/path injection, escaping failures) | **Partial** | A generic fuzzer won't know what "injection" means for a given sink. But a human-designed oracle absolutely can (the MCP path-traversal fix is exactly this: an AI-guided review found the exact injection-shaped gap, then a targeted test proved and fixed it). Requires the review step every time — no generic oracle exists for this class yet. |
| **Numeric Errors** (overflow, underflow, sign confusion, incorrect calculation) | **Partial** | Fuzzing surfaces overflow-triggered crashes/wrong-answers well when the harness asserts a numeric invariant (e.g. "output is never negative," "sum never wraps"). Requires the human to state the invariant; a bare "doesn't panic" oracle misses silent wraparound. |
| **Cryptographic Issues** | **Partial, narrow** | Implementation bugs in a specific primitive (a padding oracle, a timing side-channel, a malformed-signature acceptance) are findable with the right differential/metamorphic oracle — see the pkcs7 finding. Algorithm choice, key size, protocol design, and key-management lifecycle are pure design review, not fuzzable at all. |
| **Authentication Errors** | **Out of scope (fuzzing); in scope (review)** | No generic fuzz oracle exists for "is this authentication check even present." This campaign's real auth findings (admin-rank ceiling gaps, missing ownership checks) came from targeted code review and red/green regression tests, not from `fuzzaudit`-style parsing fuzzers. Worth stating plainly: the *broader methodology* (read source, write a targeted test) helps here; the *fuzzing tool specifically* does not. |
| **Authorization Errors** (missing/incorrect permission checks, privilege escalation) | **Out of scope (fuzzing); in scope (review)** | Same reasoning as Authentication Errors. These are logic/architecture bugs a parser-fuzzer structurally cannot see — there's no malformed byte string that represents "the ceiling check is missing." |
| **Business Logic Errors** | **Out of scope** | By definition these require domain understanding a generic tool has none of. |
| **Bad Coding Practices** (dead code, deprecated functions, code smells) | **Out of scope** | Not a bug-finding category at all — this is a linter's job (`go vet`, `staticcheck`), not a fuzzer's. |
| **Behavioral Problems / State Issues** (unexpected state transitions, race conditions) | **Partial, different tool** | This campaign found real concurrency bugs (the share-record resurrection bug, the MaxReads race) — but via dedicated concurrency-stress test harnesses (`-race`, barrier-synchronized goroutines racing two API calls), a structurally different technique from `fuzzaudit`'s byte-input fuzzing. Worth a future `fuzzaudit`-adjacent tool, not the same oracle shape. |
| **Permission Issues / File Handling Issues** (path traversal, symlink races, insecure file creation) | **Partial** | Path-traversal-shaped bugs (the MCP symlink escape) are findable once a human identifies "this function resolves a path from untrusted input" and builds a targeted containment test. No generic "find path traversal" oracle exists yet — plausible future work (a reusable `AssertPathContainedIn`-style oracle, analogous to `FuzzAssertBoundedAllocation`). |
| **Random Number Issues** (predictable randomness, weak PRNG use) | **Out of scope** | Requires statistical/design analysis of *how* randomness is generated and used, not input fuzzing. |
| **Information Management Errors** (sensitive data exposure, insufficient redaction) | **Partial** | The dashdiag redaction review (checking `dsd_share`'s output against a known field list) is exactly this — but it's a manual completeness audit against a human-built "what should be redacted" list, not something a fuzzer discovers on its own. |
| **Encapsulation / Type Errors / Notational Issues** | **Out of scope** | Code-quality and architecture concerns; not observable as a crash or a wrong-output from adversarial input. |
| **User Interface Security Issues** (terminal escape injection, spoofing, clickjacking) | **Partial** | The `SanitizeControl` bypass and the C0/C1-control-character sweep are exactly this category, found via a human-designed "no raw escape byte survives render" oracle — genuinely fuzzable once someone states that invariant, but nobody ships a generic "detect terminal injection" oracle today. |
| **Signal Errors / Lockout Mechanism Errors / Key Management Errors** | **Out of scope** | Narrow, design-heavy categories with no generic input-fuzzing angle. |

## Summary

Of CWE-699's ~30 top-level groupings, `fuzzaudit`'s two generic oracles
(`FuzzGuard`, `FuzzAssertBoundedAllocation`) give **direct, automatic**
coverage of roughly 3-4 categories (resource control, exceptional-condition
handling, and the crash-shaped half of input validation) — this is the
tool's real, honestly-claimable strength.

A further 6-8 categories are **reachable with the broader methodology**
(review-first-then-hammer, including human-designed positive controls and
differential oracles) but are NOT things `fuzzaudit init`/`check`/`run`
finds by themselves without a human first identifying the specific bug
shape and writing the assertion. This is genuine, demonstrated value — the
whole campaign's real findings are proof — but it's a different claim than
"the tool covers this category," and the README/docs should say so plainly.

The remaining majority (authentication, authorization, business logic,
crypto design, bad coding practices, most of the 1200-series categories)
are structurally out of reach for any input-fuzzing tool and should be
stated as explicit non-goals, not left as an implied gap for a user to
discover the hard way.

## Recommended framing for the OSS README

Something like: *"`fuzzaudit` targets memory-safety and resource-exhaustion
bugs directly, and helps you build targeted checks for injection,
crypto-implementation, path-traversal, and information-disclosure bugs once
you've identified the specific risk — it does not find authentication,
authorization, or business-logic flaws, which need architectural review,
not fuzzing."* Concrete, falsifiable, matches what the tool actually does.
