# Finding critic pass: an independent session that tries to disprove a finding

Status: process doc (FINDING-VERIFY-CHECKLIST-1). Applies to every finding before it
is written up, filed, or reported upstream. Docs only: nothing here calls a model or
runs code.

## Why this is a written step

The fuzzing catches ledger (`keyorixhq/fuzz-corpus`, `docs/fuzzing-catches-ledger.md`,
section "How catches happen here") records four cases where the first claim about a
finding was wrong and only a second, adversarial look caught it:

- Lesson 3: the first root cause was wrong. A minimal reproducer disproved it and found
  the real one.
- Lesson 4: the impact claim was wrong. The call graph and default configuration showed
  the vulnerable path is off by default, so the severity fell while the bug stood.
- Lesson 7: the "bug" was the library's documented default. Re-testing with the relevant
  option, at the current release, turned a draft upstream report into "not a bug".
- Lesson 11: the oracle fired, but for an unrelated reason (a decoder mismatch). The
  catch was real, the stated reason was not, and the harness still had the blind spot.

Today each of these was done by hand, by whoever noticed. Lesson 3 itself calls it "a
good argument for an adversarial prove-it / disprove-it pass", and
`docs/patterns/catch-patterns.md` (rows 3 and 4) lists the explicit "try to disprove"
line as still to add. This document is that line. Lesson 14 extends it: a reason for
NOT fixing is a claim too and gets the same pass.

## What the critic is, and is not

- The critic is a **separate session** that receives only the evidence bundle below and
  tries to disprove the finding's three claims: root cause, reachability, impact.
- The critic is **advisory and never the oracle.** The oracle is the harness plus a
  replay (three of three runs with a green control, as the ledger rows state it). A
  critic verdict does not open, close, downgrade or file anything by itself. It is an
  input to the author, who must either amend the claim or write down why the critic is
  wrong, and to the person who decides.
- `confirmed` means "I tried to disprove it, here is what I tried, it survived". It is
  not a replay result, not an approval, and not a substitute for the fix verification
  in `docs/finding-fix-verification.md`.
- A model can be wrong in both directions. A `refuted` that cites no evidence is
  discarded; a `confirmed` that lists no disproof attempt is discarded.

## What the critic receives (the evidence bundle)

Exactly these seven fields and nothing else. In particular **not** the author's
reasoning, the draft FINDING text, the chat or session log, or the proposed fix.

| Field | Content |
|---|---|
| `reproducer` | repo-relative path and SHA-256 of the minimal input (never the bytes) |
| `commit` | repository and full SHA the reproducer fails on |
| `oracle_id` | the oracle, target or test that fired (name as registered) |
| `fingerprint` | the stack frames and error text that identify the failure |
| `claimed_root_cause` | one or two sentences |
| `claimed_reachability` | who or what can drive that input to that code, in the default configuration |
| `claimed_impact` | what an attacker or operator gains, with the preconditions |

Rules for assembling it:

1. The author builds the bundle, then **re-reads it once as a stranger**: every field
   must be understandable without the author's context. If it is not, the claim is not
   written down clearly enough yet.
2. No crash bytes, secrets or tokens in the bundle or the prompt: path plus hash. The
   critic opens the file itself, in a sandboxed checkout of `commit`.
3. A third-party defect stays in the private repo (standing rule): the bundle, the
   critic output and the session live there only, and the critic prompt is run in a
   session that cannot publish.
4. A critic session is fresh, has read access to the repository at `commit` and may run
   the reproducer, but may not edit the repository or push anything.
5. Use a different session from the author's. A different model family is better when
   available, because it does not share the author's blind spots; if not available, a
   fresh session of the same model is the minimum.

## What the critic must try (per claim)

**Root cause**
- Re-derive from the reproducer alone why the oracle fired. Write the cleanest input
  that trips the oracle on the claimed property and nothing else (lesson 11). If only an
  unrelated path trips it, the verdict is at best `weakened`.
- Look for a simpler or different cause that explains the same fingerprint (lesson 3).
- Check the library's documented options and its current release before calling its
  behaviour a defect (lessons 7 and 17); check that a reference decoder or model in the
  harness parses the way the production code does.

**Reachability**
- Trace the call graph **and** the wiring: can the code path be constructed at runtime
  in the default configuration, from the claimed entry point? A call graph is not a
  deployment path (lesson 4).
- Name the precondition the claim leaves out (authentication, a non-default flag, a
  hostile or intercepted backend, a particular platform or kernel).

**Impact**
- State the blast radius, then try to knock it down: the sibling path that already
  handles it, the default that makes it unreachable, the mitigation that bounds it
  (lesson 4).
- Check whether the effect needs privileges that already imply the effect.

## Output schema

One block per claim and one summary, in plain text with these keys (JSON or YAML is
fine as long as the keys are kept). Verdict values are exactly `confirmed`, `weakened`
or `refuted`.

```
finding: <id or slug from the bundle>
bundle_commit: <sha from the bundle>
claims:
  root_cause:
    verdict: confirmed | weakened | refuted
    disproof_attempts: [<what was tried, one line each, at least one>]
    evidence_used: [<file:line, command and its result, document and section>]
    narrower_claim: <only when weakened: the claim that does hold>
    could_not_check: [<item and the concrete blocker>]
  reachability:   (same keys)
  impact:         (same keys)
summary: <two lines: what survives, what does not>
advisory: true
```

Verdict rules:

- `confirmed`: at least one concrete disproof attempt is listed and the claim survived
  it.
- `weakened`: the claim holds only in a narrower form (stated in `narrower_claim`), or
  the critic could not assess it. "Could not check" is never `confirmed`.
- `refuted`: evidence contradicts the claim; `evidence_used` must name it.
- Every `could_not_check` entry carries the concrete blocker (what was tried, what
  stopped it), not "not checked".

## Prompt template

Plain text, no crash bytes. Fill the angle-bracket fields from the bundle only.

```
You are an independent reviewer. You have not seen how this finding was reached and
you must not assume it is right. Your job is to try to DISPROVE its three claims. You
are advisory: you are not the oracle, you do not decide, and you must not change any
file or push anything.

Evidence bundle (this is everything you are given):
  reproducer:           <repo-relative path>  sha256 <hash>
  commit:               <repo> <full sha>
  oracle_id:            <oracle / target / test name>
  fingerprint:          <stack frames and error text>
  claimed_root_cause:   <text>
  claimed_reachability: <text>
  claimed_impact:       <text>

Work in a read-only checkout of the commit. Open the reproducer file yourself and verify
its hash before using it.

For each claim, try hard to refute it, and record what you tried:
  1. Root cause: work out from the reproducer why the oracle fired. Is that the stated
     reason? Is there a simpler or different cause with the same fingerprint? Is the
     behaviour a documented default or option of the library, or already changed in its
     current release?
  2. Reachability: trace both the call graph and the wiring. From the stated entry point,
     in the default configuration, can this input reach this code? Which precondition
     does the claim leave out?
  3. Impact: state the blast radius, then try to cut it down. Is there a sibling path,
     default or mitigation that bounds it? Does the needed privilege already imply the
     effect?

Answer with the output schema below, one verdict per claim: confirmed, weakened or
refuted. "confirmed" requires at least one disproof attempt you actually made. If you
could not assess a claim, answer weakened and say what blocked you. Cite the evidence you
used (file and line, command and result). Do not guess. Do not output the reproducer's
contents.

<output schema from docs/finding-critic-pass.md>
```

## What the author does with the result

1. Put the critic output next to the finding (a `## Critic pass` section in the FINDING
   doc, freeform, or a file beside it; the template only machine-checks the
   `**Regression test:**` line).
2. `weakened` or `refuted`: amend the claim to what survives, or write a short rebuttal
   that cites evidence. Do not file the finding with the original wording.
3. `refuted` on root cause or reachability: re-run the replay first (three of three,
   green control) before accepting or rejecting the verdict.
4. `confirmed` on all three: continue to the fix and to `docs/finding-fix-verification.md`.
5. A disagreement between critic and author that evidence does not settle goes to the
   coordinator as a decision, with both outputs attached.

## Limits (stated, not implied)

- The critic sees what the bundle says. A wrong reproducer hash or commit makes the
  whole pass meaningless; the critic's first step is to verify the hash.
- It does not replace replay, red/green proof, or review. It adds an independent
  attempt at the three claims, which the ledger shows is where wrong claims survive.
- Which model runs the critic, and the cost of running it on every finding, are open
  and not decided in this document.
