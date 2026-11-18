# Lessons carried over from the Sagax review (2026-08)

Source: a separate, already-shelved project called "Sagax" — a reachability-index
tool for adversarial security review (not to be confused with this project's own
pre-rename name, also briefly "Sagax", now Corobix). That project ran a full
adversarial review against Keyorix (134 targets, 322 normalized findings) to test
whether a guard-set-clustering heuristic (`outliers`) could surface authorization
bugs a plain code read would miss. The full write-up lives in that project's own
`docs/ADDENDUM.md`; this file extracts only what's relevant to Corobix's own
AI-guided-review ambitions (see `docs/2026-11-17-ai-guided-security-review-architecture.md`
in this repo).

## What was tested and what happened

`outliers` was falsified twice — 7.1% detectable-with-peers at n=14, confirmed at
7.1% again at n=121 against a pre-registered 25% floor. **The decision not to
build it stands, on ten times the evidence.** This is not the interesting part.

## What actually worked, and why it matters for Corobix

A **targeted, human-aimed guard-inventory audit** — take 8 known-critical guard
functions, enumerate every call site, ask "who should call this and doesn't" —
found the single worst finding of the whole exercise (a privilege-escalation-by-
proxy bug across JIT/group/machine grant paths), which 322 module-scoped reviews
had completely missed. The mechanism is mechanical: a reviewer reading one file in
isolation cannot know a stricter check exists in a different file. That
information lives outside the module under review, by construction, no matter how
good the reviewer is.

**Revised position from the ADDENDUM: guard-set comparison is a good *query*, not
a good *product*.** A one-off, human-aimed audit beats a tool that sprays across
the whole codebase and drowns the signal. If anything from that line of work is
ever worth building, it's a single targeted command answering one question about
a function a human already named — not a general clustering heuristic.

This bears directly on Corobix's own AI-T (AI-triage) backlog items and the
architecture doc's review-pipeline design: prefer a narrow, human-aimed query over
a broad automated sweep when the signal is this sparse.

## Confirmed findings-distribution data (useful as a prior)

| Class | n / 322 |
|---|---|
| broken-access-control | 103 |
| information-disclosure | 49 |
| audit-integrity | 39 |
| everything else | remainder |

`audit-integrity` (39) was invisible in the original design and wouldn't have been
caught by any static-analysis approach discussed across three design docs for that
project. Worth keeping in mind when scoping what Corobix's own finding-class enum
should cover — don't assume access-control bugs are the only class worth a fixed
category.

## Measured orchestrator-cost savings (the actual biggest win, no code)

Two prompt-level changes — **fresh session per run**, **subagent results written
to files instead of returned inline** — cut a cost pool from ~40% to ~7% of total
spend across four runs (66 targets): orchestrator context floor 173,992 → 0,
orchestrator `cache_read` per module 3.35M → 0.48M, wall clock 48 min for 18
targets vs. ~3 hours for the baseline. **This had nothing to do with the tool
being tested — it's a pure orchestration-pattern result**, and it generalizes
directly to how Corobix's own AI-T review runs should be structured.

## Five concrete practices for any future review run (ADDENDUM §7)

1. Fresh session per run; subagent results to files. Non-negotiable.
2. Fixed enum for finding `class`, plus a `guard_shape` field — free-text
   taxonomy produced 100+ distinct strings including case variants and full
   sentences; normalizing cost an extra pass.
3. Run the targeted guard-inventory audit *early, not last* — it found the worst
   issues, and per-module review structurally could not.
4. Split module targets to roughly 3–8 files — a ~200-file target gets one
   agent and only shallow review; cost per file falls as targets grow, but so
   does depth.
5. Disable subagent nesting unless paying ~3× cost per target.

## Open questions that were never resolved (don't assume these generalize)

- Whether the 42/32/24 present-wrong/bypassable/absent split is a property of
  authorization code generally, of Keyorix specifically, or of the one reviewer
  model used — n=1 codebase, one reviewer, unresolved.
- Whether the reviewer has a present-wrong bias beyond the information-
  availability explanation above — untested.
