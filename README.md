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
- `docs/antipatterns-ai-guided-fuzzing-techniques.md` — validated anti-patterns of AI-guided fuzzing/review
  technique (from the shelved Sagax review): what doesn't work and why, with evidence.
- `docs/antipatterns-unattended-ai-fuzz-sessions.md` — antipatterns of unattended AI sessions building and
  verifying fuzzers (false "COMPLETE", test adjusted to behaviour instead of fixed, LLM as sole judge).
- `docs/antipatterns-orchestration-and-resources.md` — orchestration/resource antipatterns on a shared host
  (launch-gate blind spots, process-counting by command line, silent dead signal sources).
- `docs/shared-findings-and-target-model.md` — the shared findings/target model design (not an anti-patterns
  doc).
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

## Source of truth (from 2026-12-08)
This repo is the only place where Corobix is developed. Everything the public `keyorixhq/corobix` repo had (the shell layer at the repo root, `lane/`, `lib/`, `deploy/`, `cgo/`, `bench/`, `targets/`, `tests/`, `scripts/` and so on) was imported here on 2026-12-08 from public `8caa137`. `engine/` here is a strict successor of the public one (the public one is the ancestor). The public repo is a published mirror: nothing is changed there directly, and nothing goes there without an explicit "да". `publish/` holds the files that exist only for the public repo (its README).

### Publishing
`ops/publish/publish.sh --check` builds the mirror from `ops/publish/public.manifest` and diffs it against public main (today: identical). `--pr` opens a PR in the public repo if the lines it adds pass `ops/publish/deny.patterns`; it never pushes to public main. `engine/` is not in the manifest: it goes public only with an explicit "да".
