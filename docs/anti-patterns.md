# Anti-patterns: what doesn't work in AI-guided fuzzing/review

Validated failures, not opinions — each entry below has either a red/green-style
measurement behind it or a concrete named instance where it went wrong. Collected
from running an adversarial security review (a separate, already-shelved project,
"Sagax") and from years of fuzzing/review work on Keyorix. Kept here because
Corobix's whole pitch is AI-guided fuzzing/triage — this is exactly the list of
things to not rebuild, and the evidence to cite if a prospect or a talk audience
asks "why not just do X".

## 1. Automated structural clustering as an authorization-bug detector

**Claim tested:** can a guard-set-clustering heuristic (`outliers` — group call
sites by which guard functions protect them, flag the odd ones out) surface
authorization divergences a plain code read would miss?

**Result:** no, tested twice. 7.1% detectable-with-peers at n=14 (hand-counted),
confirmed at 7.1% again at n=121 (full normalized corpus) against a pre-registered
25% floor. The decision not to build it stands on ten times the evidence.

**Why it fails, mechanically, not just empirically:** the findings distribution
itself (present_wrong 42%, present_bypassable 32%, absent 24%) is a ceiling —
even perfect absent-guard detection tops out at 24%, before the peer-majority
requirement that drops the real figure to 7.1%. Spraying a structural heuristic
across the whole codebase doesn't compensate for the heuristic addressing only
the smallest of three failure categories.

**What worked instead:** a targeted, human-aimed guard-inventory audit — 8
hand-picked guard functions, find every call site, ask "who should call this and
doesn't" — found the single worst finding of the whole exercise (a privilege-
escalation-by-proxy bug across JIT/group/machine grant paths), which 322
module-scoped automated-ish reviews had missed. **Guard-set comparison is a good
query, not a good product.** The judgment of "which guards are load-bearing" is
the input a static tool can't supply and a human can, in about a minute.

## 2. Semantic/field-weighted mutation without a measured win over plain mutation

The idea (bias Go's native fuzzer toward mutating fields a human would call
security-sensitive — role, tenant ID, token exp/sig, environment scope) sounds
right and is cheap to try here (authzdiff/faultops op structs are already typed
and named). **It is not being built anyway**, because it's held to the same bar
another experiment already failed: `#4041` (authz-tuple-novelty) tested a
structurally similar idea and came back "no effect" against plain corpus
mutation on the planted-defect suite. SG1 is parked under the identical
measure-or-drop bar, not built on the strength of sounding plausible.

**The anti-pattern:** building a smarter-sounding mutation strategy on priors
alone, without first running it against a planted-defect oracle suite to confirm
it beats uniform mutation. "Sounds more targeted" is not evidence.

## 3. Hybrid fuzzing + symbolic/concolic execution for Go

Explicitly rejected, not just deprioritized. Go's symbolic-execution tooling is
immature — no mature SMT-backed path solver comparable to angr/KLEE exists for Go
binaries. Building this in-house means building a research-grade solver first,
not adopting one. The anti-pattern: treating "a well-studied academic technique"
as portable to a language ecosystem where the supporting tooling doesn't exist
yet. Reconsider only if a mature Go-targeted concolic tool ships upstream.

## 4. Fully autonomous agentic fuzzing that also patches and merges

Rejected outright: it conflicts with a human-review discipline that exists for a
reason (patches are reviewed and merged by hand per PR). An AI pipeline that
finds, patches, *and* merges removes the one checkpoint that catches a bad fix —
including the specific failure mode AI-T3 exists to catch (a "fix" that only
patches the one byte sequence a reproducer happened to hit, not the underlying
bug class). Autonomy that collapses discovery and remediation into one
unreviewed step is the anti-pattern, not autonomy itself.

## 5. LLM-only severity/exploitability triage without deterministic evidence underneath it

An LLM judging "how bad is this" from the crash alone, with no structured
evidence to ground it, is unreliable by construction — it has nothing to check
its own output against. The fix already adopted: AI-T1 is specified to consume
deterministic evidence that already exists (`entrypoints.json`'s
`auth_state`/`middleware_chain`/`authz_mechanism` fields), not to re-derive a
severity judgment from the finding text alone. The anti-pattern is triage that
reads prose and emits a verdict with nothing machine-checked in between.

## 6. Protocol/ceremony state-machine inference where you already control both sides

Automated TLS/protocol state-learning (the kind of tool that earns its keep
against a *third-party* implementation you don't fully understand) was
explicitly not built for Keyorix's own WebAuthn/SSO/OIDC, because Keyorix wrote
both sides of those ceremonies — the state machine is already known. Hand-written
sequence fuzzers get equivalent coverage for a fraction of the engineering cost.
**The anti-pattern: reaching for inference tooling to learn something you
already know**, just because the tooling exists and the survey literature uses
it. Worth revisiting only when consuming a third-party protocol implementation
you don't control.

## 7. AI-review orchestration without fresh-session-per-run and file-based subagent results

Not a fuzzing technique, but the single largest measured cost anti-pattern found
running the Sagax review: without these two changes, orchestrator overhead was
~40% of total spend; with them, ~7% — across four runs (66 targets), orchestrator
context floor dropped 173,992 → 0, `cache_read` per module 3.35M → 0.48M, wall
clock 48 min for 18 targets vs. ~3 hours for the baseline. No code, two prompt-
level changes. **The anti-pattern: running an AI-guided review pipeline with an
orchestrator that keeps accumulating context across runs and returns full
subagent output inline** — the overhead compounds and dwarfs the actual
review cost.

## 8. A green check that doesn't cover what its name implies

Not specific to fuzzing, but directly applicable to any "AI-guided" claim: a
check validated only on the failure its author imagined, never against a real
historical defect, converts an unknown into a false assurance — worse than no
check. Before trusting any AI-guided triage/detection mechanism (here or in
Corobix itself), confirm it fires on a planted historical defect it's supposed
to catch, not just on a synthetic case built to make it pass. Four checks in the
RemoteStorage proxy campaign were each red/green-validated and mutation-kill-
confirmed, and caught **zero of nine** real historical defects — one of them
actively certified a real bug as correct.

## Not covered here

Items explicitly out of scope for this stack rather than failed experiments
(firmware/kernel fuzzing, hardware-state fuzzing, side-channel-guided fuzzing) —
these aren't anti-patterns, they're "doesn't apply here," and don't carry the
same evidentiary weight. See the fuzzer backlog doc's "Explicitly not building"
section for the full reasoning on each.
