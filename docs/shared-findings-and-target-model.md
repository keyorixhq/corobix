# DRAFT for corobix-private: shared findings registry and target model (SAST, DAST, fuzzing)

Status: draft 2026-11-19, reconstructed from a design answer given earlier in a working session plus the
architecture note `claude/2026-11-17-ai-guided-security-review-architecture.md`. It is NOT a verbatim copy of
that answer, and the open questions below are real. Not yet published.

## Idea
One place for findings and one place for "what is a target", so that SAST, DAST and fuzzing feed each other
instead of producing three unrelated piles of output.

## Components
1. **Shared findings registry.** Every source writes the same record: source (sast, dast, fuzz), tool, rule or
   target id, location, evidence, commit under test, state (new, confirmed, duplicate, fixed, wont-fix) and a
   link to a reproducer. Intake is one command per source (for DAST: an `intake --dast` mode on the existing
   fuzz registry intake). Deduplication is content-level, not only by signature.
2. **Shared target model.** Entry points (routes, RPC methods, CLI inputs), their auth state and middleware
   chain, the third-party calls reachable from untrusted input, and sink rankings. Built once by static
   analysis, reused by all three. This is what lets a SAST sink pick a fuzz target, and a DAST hit confirm
   that a fuzz-reachable function is also reachable over the network.
3. **Alert validator.** Takes a SAST or DAST alert, derives a minimal harness or request, tries to reproduce
   it, and returns confirmed / not reproduced / inconclusive. The product promise ("a button, a confirmed bug,
   not an alert to triage") depends on this loop.
4. **AI layer on top (AI-T1..T4).** T1 structured first-pass triage fed by deterministic evidence (stack,
   reachability, auth state); T2 a regression-test requirement or draft from the minimised reproducer; T3 a CI
   re-fuzz gate on pull requests that touch code with finding history; T4 coordinated-disclosure tracking and
   drafts. The AI proposes and drafts; a human sends and merges.

## Reuse-first
Integrate existing engines (CodeQL, Semgrep, Nuclei, ZAP, OSV-Scanner, a mutation tool, DefectDojo) and build
only the glue: SBOM-to-target selection, sink-ranked mutation survival, the validator loop, reachability
reconciliation between static, dynamic and fuzz views.

## Temporary files
Scanner scratch directories can sit on tmpfs only if memory headroom is monitored; the stack answered "no" for
the DAST container volumes (the databases and keys must persist) and "yes" for build temp directories of
unattended sessions (see the orchestration draft).

## Open questions
- Which route count does the reachability walk start from (declared in the API description vs parsed from the
  router registration)? A previous audit found 542 routes in code vs 167 in the description; the ranking is only
  as complete as its starting set.
- Where reachability evidence is stored so DAST can confirm it without rerunning the static pass.
- How a dependency-to-fuzz-target matrix (generated table, stale-check test) plugs into target selection.
- A pruning signal (discard executions that cannot reach the target) as the missing half of additive ranking;
  speculative, kept only if it beats plain mutation on a planted-defect suite.
