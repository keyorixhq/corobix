# corobix-private

Private architecture, backlog, and internal-reasoning notes for
[Corobix](https://github.com/keyorixhq/corobix) — kept out of the public repo
because they reference internal lab hostnames/machine names, pre-disclosure
specifics, internal PR numbers, or business reasoning not meant for a public
audience. Mirrors the existing `keyorix-private` pattern for the Keyorix
product.

## Contents

- `docs/BACKLOG.md` — **the** fuzzer backlog: open items only, one line each, kept short.
  Edit this one.
- `docs/2026-09-18-fuzzer-backlog-not-yet-implemented.md` — backlog history and
  reasoning: coverage-gap IDs (V/I/K/D/T/B/AI-T/SG) across dated update sections,
  newest-first. Append-only; do not track open items here.
- `docs/2026-11-17-ai-guided-security-review-architecture.md` — the broader
  architecture doc: the DAST/fuzz-harness outage-and-fix saga, the 11-capability
  map, and the proposed 3-move architecture.
- `docs/lessons-from-sagax-review.md` — methodology lessons carried over from a
  separate, already-shelved project ("Sagax", a reachability-index tool, no
  relation to this project's own pre-rename name) that ran a full adversarial
  review against Keyorix. Relevant to Corobix's own AI-guided-review ambitions.
- `docs/anti-patterns.md` — validated anti-patterns of AI-guided fuzzing/review (from the shelved Sagax review).
- `docs/antipatterns-unattended-ai-fuzz-sessions.md`, `docs/antipatterns-orchestration-and-resources.md`,
  `docs/shared-findings-and-target-model.md` — anti-patterns of unattended AI sessions, orchestration/resource
  mistakes, and the shared findings/target model (drafts promoted 2026-11-19).
- `docs/2026-11-18-resguard-pgx-mysql-budget-failures-root-cause.md` — why a per-byte resource budget is wrong for
  length-prefixed protocols (includes Keyorix-specific reachability detail).
- `docs/2026-11-16-backlog-extract-resguard-into-shared-fuzz-harness-module.md`,
  `docs/2026-11-18-mutation-testing-resumable-runs-backlog-mutd.md`,
  `docs/2026-11-18-fuzz-lane-consolidation.md` — backlog and orchestration notes.
- `docs/2026-09-16-ai-fuzzing-best-practices-benchmark.md` — field consensus vs our program (the competitive/state-of-the-art view).
- `docs/2026-09-17-spec-sast-guided-harness-targeting.md`, `docs/2026-09-16-invariant-fuzzing-playbook.md` — specs/method.

## What's NOT here

A genuine third-party finding surfaced incidentally during that same shelved
project's work (BurntSushi/toml v1.6.0, a Marshal/Unmarshal round-trip
inconsistency on year-0 dates) is tracked in the private `fuzz-corpus` registry
instead, per the existing convention that findings and their reproducers live
there, not in a general private-notes repo.
