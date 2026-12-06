# Addendum — what the full review taught us

Written 2026-08-08, after completing the Keyorix adversarial review: 134 review
targets, 322 normalized findings, five runs.

The docs in this directory were written *before* most of the evidence existed.
This addendum records what changed. Where it contradicts an earlier document,
this one is correct.

---

## 1. The falsification held, and got stronger

H1 was tested at n=14 by hand and gave 7.1% detectable-with-peers. The full
normalized corpus gives the same answer at n=121:

```
present_wrong        42%   guard called on the wrong object/tenant/scope,
                           or its own logic is incorrect
present_bypassable   32%   guard called but skippable — error path, race,
                           async job, alternate route, retry, stream
absent               24%   no guard at all
```

`outliers` addressed the bottom category only. Even granting perfect detection
of every absent guard, the ceiling is 24% — before the peer-majority requirement
that dropped H1's figure to 7.1%.

**The decision not to build stands, on ten times the evidence.**

---

## 2. But the distribution is an artifact of the review method

**This is the most important thing in this addendum, and it partially rescues
the idea.**

After all 322 findings were in, a targeted guard-inventory audit was run: take
eight known-critical guard functions, find every call site, and find every
function that arguably *should* call one but does not.

It surfaced roughly ten additional **absent**-guard findings that 322
module-scoped reviews had missed entirely — including the most severe issue found
all weekend.

The mechanism is mechanical, not subtle: **a reviewer reading `jit_access.go` in
isolation cannot know that a stricter check exists in `authz.go`.** The
information required to notice an absent guard lives outside the module under
review. Per-module review over-reports present-wrong because present-wrong is
what is locally visible.

So `absent = 24%` is a **floor produced by the measurement instrument**, not a
property of the codebase.

### The example

`requireGranterHoldsRolePermissions` — documented in-repo as the stricter
complement to the coarse `requireAuthorityForRole` — had **exactly one caller in
the entire repository**, with five plausible call sites:

```
AssignUserRole              ← the only caller
AssignUserRoleWithExpiry    ← missing BOTH checks; POST /api/v1/user-roles
AssignRoleToGroup           ← coarse check only
AssignGroupRoleWithExpiry   ← coarse check only
AssignMachineRole           ← coarse check only
```

Privilege escalation by proxy across the JIT, group, and machine grant paths.
A `roles.assign` holder can grant super_admin.

"A guard with one caller and five plausible call sites" is exactly the shape
`outliers` was designed to find. It was found by a hand-aimed query instead.

---

### Confirmed a second time, by the CLI

A final gap-closing run covered 15 subpackages that earlier rounds had missed —
they were children of directories that had themselves been targets. It produced
62 findings, 1 critical and 11 high, and the pattern reinforces §2:

- `internal/cli/rbac/group_role.go:103` — bypasses the core SoD check *and* audit
  logging by writing to storage directly
- `internal/cli/rbac/group_role.go:165` — bypasses the last-global-admin lockout
  guard the same way
- `internal/cli/share/create.go:71` — hardcodes the local-mode actor to literal
  user ID 1 instead of the caller's identity

**The CLI is a second, unguarded API surface.** None of these is visible to a
reviewer scoped to `internal/cli/rbac` — you have to know what `internal/core`
expects of its callers, and that knowledge lives elsewhere.

Note what this means for the tool: a call-graph index *would* have surfaced these,
because "who calls `storage.AddUserToGroup` without going through
`core.AddUserToGroup`" is a reachability question. That is a point in sagax's
favour, and it should be recorded honestly.

It is not enough to reverse the decision. The finding was reached by naming eight
guard functions and asking who calls them — a query, not a product — and the
CLI-specific criticals (plaintext secret writes, `LD_PRELOAD` injection via secret
names, prefix-matched loopback checks) were found by ordinary review and are
outside any call-graph analysis. But it does narrow the claim: the index has value
for *cross-layer convention violations* specifically, which is a smaller and more
defensible scope than "finds authorization bugs".

---

## 3. What actually survived: aiming, not spraying

The mechanism was never the problem. The **targeting** was.

| | sagax `outliers` | the audit that worked |
|---|---|---|
| Input | 200+ entrypoints, no prior | 8 hand-picked guards |
| Question | which clusters have outliers? | who should call this and doesn't? |
| Judgment supplied by | inferred from structure | the human |
| Result | 7.1% of real bugs | the weekend's worst finding |

The judgment *"which guards are load-bearing"* is the input a static tool could
not supply and a person could, in about a minute, from knowing the codebase.

**Revised position:** guard-set comparison is a good *query*, not a good
*product*. A one-off, human-aimed audit run once per quarter beats a tool that
sprays across the whole codebase and drowns the signal.

If any part of sagax were ever built, it would be this — and it would be
`sagax callers <guard> --and-non-callers-in-same-package`, a single command
answering one question about a function the human already named. Not `outliers`.

---

## 4. The measured cost savings, confirmed at scale

`docs/EXPERIMENT.md` predicted 20–25% from the operational fixes. Across four
subsequent runs (66 targets), they held:

- Orchestrator context floor: 173,992 → **0**
- Orchestrator `cache_read` per module: 3.35M → **0.48M**
- Wall clock: 48 minutes for 18 targets, vs ~3 hours for the baseline's 68

Two prompt-level changes — fresh session, subagent results to files — took a
pool worth ~40% of total spend down to ~7%. No code.

**This remains the largest single result of the exercise, and sagax had nothing
to do with it.**

---

## 5. The findings distribution invalidates the original design premise

Sagax was designed almost entirely around authorization. The full corpus:

| Class | n |
|---|---|
| broken-access-control | 103 |
| information-disclosure | 49 |
| audit-integrity | 39 |
| everything else | remainder of 322 |

Access control is genuinely the largest class — larger than the baseline's 16%
suggested. So the *focus* was right.

But `audit-integrity` at 39 is notable and was invisible in the original
planning. Logging gaps, monitoring bypasses, accountability holes. No part of
the sagax design addressed these, and no static-analysis approach discussed over
three design documents would have.

---

## 6. Two design decisions were validated by the data

**D9 — derived, not maintained.** The threat model turned out to be a maintained
artifact whose ✅ markers had drifted from reality: all six mitigations marked
"Implemented" were contradicted by findings, two critically. This is exactly the
failure mode D9 predicted for `last_verified`-bearing artifacts, observed in the
wild on this project.

**D8 — mutation testing scoped hard.** The orchestrator session used for the
baseline was later killed by an OOM caused by running mutation tests. Direct
local evidence for the scoping already written into D8, plus one addition: run it
as a detached background process, never alongside an interactive session.

---

## 7. Lessons for the next review, not for the tool

`plan` and `entrypoints`/`guards` are still unbuilt and probably should stay
that way. What the data supports instead is a set of practices:

1. **Fresh session per run; subagent results to files.** Non-negotiable. §4.
2. **Fixed enum for finding `class`, plus a `guard_shape` field.** Free-text
   taxonomy produced 100+ distinct strings including case variants and full
   sentences. Normalizing cost an extra pass, during which reviewers' own labels
   were frequently overridden after reading the text.
3. **Run the targeted guard-inventory audit early, not last.** It found the worst
   issues and per-module review structurally could not. §2.
4. **Split module targets to roughly 3–8 files.** The baseline gave
   `internal/core` (~200 files) one agent; that agent could only review shallowly.
   Cost per file falls as targets grow, but so does depth.
5. **Disable subagent nesting** unless you want ~3× cost per target.

---

## 8. Open questions this exercise could not answer

- Is 42/32/24 a property of authorization code generally, of Keyorix, or of the
  LLM reviewer? **n=1 codebase, one reviewer model.** A second codebase by the
  same author cannot resolve it — same producer, same confound.
- Does the reviewer have a bias toward present-wrong *beyond* the
  information-availability explanation in §2? Untested.
- What is the false-positive rate, and does it differ by `guard_shape`? If it
  does, the headline distribution is partly an artifact. Will become partly known
  during remediation.

---

## 9. Standing conclusion

The project's stated success criterion was *"does `outliers` surface
authorization divergences that would not have been found by reading the code?"*

Tested twice, at n=14 and n=121. The answer is no for the tool as designed, and
**yes for the same mechanism applied by hand to eight functions a human named.**

That distinction — the mechanism was right, the automation was not — is the
result worth carrying forward. The rest of this directory records how it was
arrived at.
