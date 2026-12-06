# Sagax

A reachability index for adversarial security review of Go services.

`sagax` (Latin: *keen-scented, discerning* — used of hunting dogs working a trail)
answers navigation questions about a Go codebase in one cheap command, so that a
human or AI reviewer spends its attention on security reasoning instead of on
reconstructing the codebase from scratch every session.

## The premise

The expensive part of adversarial security review is not reasoning. It is
**reconstruction**. Every review session re-derives the same facts: which handler
serves this route, what middleware wraps it, whether a tenancy check sits on the
path to this query. That derivation is deterministic and cacheable. Sagax caches it.

## What it answers

- Does a path exist from X to Y?
- What reaches this dangerous sink, and from which entrypoints?
- Which guards are on every path from this entrypoint?
- Which entrypoints diverge from the guard pattern their peers follow?
- What becomes reachable if this guard fails open?
- What changed in the attack surface between two revisions?

## What it is not

- Not a taint engine. Taint analysis is bought (CodeQL, Semgrep), not built.
- Not a vulnerability scanner. It produces navigation, not verdicts.
- Not CI infrastructure. It is a local tool, run on demand.
- Not a graph visualiser. Output is short text, sized for a context window.

A call graph is an over-approximation. An edge means a call *may* be possible,
not that it is taken. Sagax output is a map for triage, never proof of
exploitability.

## Status

**See `docs/ADDENDUM.md` first — written after the full review completed, and
authoritative where it contradicts anything else here.**

Short version: the tool was not built, and that was correct. But the *mechanism*
it was built around works when a human aims it at a handful of guards they
already know matter, rather than spraying it across every entrypoint. Guard-set
comparison is a good query, not a good product.

**Scoped down 2026-08-07 after measurement.** Two hypotheses were tested against
a review baseline before any code was written:

- **`outliers` falsified.** 7.1% of real authorization findings would have been
  detectable by guard-set clustering, against a pre-registered 25% floor.
  Re-confirmed at n=121: only 24% of access-control bugs are *absent* guards at
  all; 74% are guards that exist and are wrong or bypassable. Phases 0, 1, and 3
  struck, along with the SSA/VTA call graph.
- **Orchestrator cost confirmed addressable, but mostly for free.** Two
  operational changes — fresh session, subagent results to files — cut a pool
  worth ~40% of total spend down to ~7%. No tool required. This remains the
  largest result of the exercise.

`entrypoints`, `guards`, and `plan` are specified but unbuilt, and the addendum
argues they should probably stay that way.

This is a personal analysis project with no stability guarantees. The commercial
case closed with the H1 result.

| Document | Contents |
|---|---|
| `docs/ADDENDUM.md` | **What the full review taught us. Read first.** |
| `docs/EXPERIMENT.md` | Measurements, hypotheses, results |
| `docs/ARCHITECTURE.md` | Components, index schema, data flow |
| `docs/COMMANDS.md` | CLI surface and output formats |
| `docs/DECISIONS.md` | Design decisions and rejected alternatives |
| `docs/ROADMAP.md` | Build plan, with struck phases marked |

Findings, target lists, and the review method live separately in
`~/proj/keyorix-private/adversarial-review/` — see `LESSONS-LEARNED.md` there.

## Success criterion

Answered. *"Does `outliers` surface authorization divergences that would not
have been found by reading the code?"* — no for the tool as designed, yes for
the same mechanism applied by hand to eight functions a human named. See
`docs/ADDENDUM.md` §3.
