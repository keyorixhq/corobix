# Experiment design

Pre-registration. Written before any tool-assisted run. The value of this
document is that it existed before the results did — do not edit the hypotheses,
metrics, or match rule after seeing outcomes. Append findings; do not revise
predictions.

---

## Baseline

68 module reviews, 2026-08-07, 09:58–12:47 UTC, single Claude Code session,
one subagent per module across 26 `adversarial-review-baseline-*` workflow runs.

Properties that make this usable as a control arm:

- **Code frozen.** Nothing committed since the review began. No fixes, no
  remediation history, no regression tests naming vulnerabilities. Both arms
  see identical bytes.
- **Findings off-repo.** Bug data stored outside the project. Not readable by a
  future agent.
- **Subagents were independent.** Fresh context per module. No warmth gradient
  across the run — module 68 was not reviewed by something primed on modules
  1–67.
- **Full transcripts retained**, with per-turn itemized `usage` and complete
  `tool_use.input` for every call.

Known limitation: reviews were per-module by design (easier to measure). No
cross-module analysis was possible. See H3.

## Frozen snapshot protocol

Tag the current commit as `baseline-2026-08`. Per experimental run:

```
git clone --depth 1 --branch baseline-2026-08 <keyorix> /tmp/sagax-exp/<arm>/<module>/
```

Shallow clone matters: a full clone lets an agent read `git log` and infer
review history. Snapshot is never modified; Keyorix `main` proceeds
independently. This decouples fixing bugs from running experiments, and lets
the experiment be re-run as sagax evolves.

---

## Pre-test results (already collected, zero cost)

Computed from baseline transcripts before any tool work. These bound what is
achievable and are recorded here because they constrain the predictions below.

### External read fraction

| Group | n | Median | Q1 | Q3 |
|---|---|---|---|---|
| All agents | 68 | 0.397 | 0.265 | 0.614 |
| Directory targets | 54 | **0.387** | — | — |
| Single-file targets | 14 | 0.533 | — | — |

Directory targets are the honest figure — single-file targets score high
structurally, since everything but the one file is external by definition.

**~38.7% of Read-channel bytes in a module review came from outside the module.**
This is the pool sagax addresses.

### Re-read ratio: 1.088 (median)

Agents read their target essentially once. **There is no within-module
navigation waste.** Per-module partitioning already solved that problem. Sagax
has no addressable value inside the module boundary — a whole class of features
is ruled out by this number.

### External file concentration: diffuse

199 distinct external files. Most-read is `server/http/router.go` at 10 of 68
agents. **No small shared core.** External context needs are agent-specific.

Consequence for design: a precomputed shared prelude injected into every
subagent cannot work. Per-agent scoped queries can. See ARCHITECTURE.md.

### Token composition

| Category | Subagents (68) | Orchestrator |
|---|---|---|
| input | 40,224 | 1,056 |
| cache_creation | 10,274,838 | 975,946 |
| cache_read | 217,056,908 | 227,798,323 |
| output | 1,367,024 | 620,957 |
| **new_input** | **10,315,062** | 977,002 |

`new_input` as share of total input: median 6.02% per agent, 4.54% overall.
**95.5% of input tokens are cache reads.**

Cost-weighted (cache_read 0.1×, cache_creation 1.25×, output 5×):

```
subagents    ≈ 41.3M units
orchestrator ≈ 27.4M units      (~40% of total)
```

The orchestrator is a large fixed cost sagax cannot reduce. Any headline
"tokens saved" figure is diluted by it.

### Channel coverage

Grep and Glob: **zero calls across all 68 agents.** All searching went through
Bash (median 11 file-reading calls per agent), and Bash output passes through
rtk compression.

So the 38.7% measures the Read channel only and understates raw external
context. But the uncounted channel was already compressed, so it understates
*cost* far less. The two effects largely cancel for cost purposes.

---

## Pre-registered prediction

Combining: ~38.7% of subagent file content is external; subagents are ~60% of
cost-weighted spend; cache_read is turn-multiplied so removing content early
saves on every subsequent turn.

> **Expected reduction in total cost-weighted tokens: 20–25%.**

Recorded before running anything. This is the number to judge the result
against — not 60–90%. A 22% reduction is useful at volume. It is not
transformative, and reading it as failure would be a calibration error, not a
result.

---

## Hypotheses

### H1 — `outliers` predicts real authorization findings
**Cost: zero. Run first.**

Retrospective correlation on data already held. Build the index, run
`outliers`, intersect flagged entrypoints with the authz/IDOR findings in the
baseline.

- Recall: of baseline authz findings, how many sit on a flagged entrypoint?
- Precision: of flagged entrypoints, how many correspond to a real finding?

Decision rule, registered before the result: above ~50% detectable-with-peers,
Phase 3 is justified as designed. 25–50%, `outliers` is a supplement rather than
the headline. Below 25%, the clustering premise does not match the bug
distribution.

#### RESULT — FALSIFIED, 2026-08-07

Run as a manual classification dry run against the 68-module A0 findings, before
writing any query code. Report at `/tmp/sagax-h1-dryrun.md`.

89 total findings → 14 authz/access-control/IDOR/tenant-isolation/privesc.
75 excluded: crypto/trust 13, secrets-handling 11, correctness 11,
availability/race 7, DoS 6, info-disclosure 6, missing-confirmation 6,
path-traversal 5, SSRF 3, authn/session 3, injection 2, XSS 1,
prompt-injection 1.

| Category | n | Detectable by guard-set clustering |
|---|---|---|
| A — guard absent | 2 | yes |
| B — guard present, wrong object/tenant | 3 | no |
| C — guard present, bypassable | 3 | no |
| D — authn without authz | 0 | yes |
| E — guard logic internally wrong | 2 | no |
| F — does not fit the model | 4 | no |

```
detectable            = (A+D)/14 = 14.3%
detectable-with-peers =            7.1%
```

Only one of the two absent-guard findings (a critical JIT-access privilege
escalation) had confirmed comparable sibling paths to diverge from. The other
had no peer majority to stand out against.

**Below the 25% floor. Decision rule applies: `outliers` is not built.**

#### What the distribution shows

B + C + E = 8 of 14 are "the guard was called, and it was the wrong call" —
wrong object, skippable, or internally broken. Each requires reading the guard's
arguments and implementation. A presence check structurally cannot do this.

The 4 category-F findings are worse for the premise than they look: reconcile
loop bugs, cache invalidation, frontend issues with intact server guards. These
do not sit on a call path from entrypoint to sink at all. **The mental model
"authorization bugs are missing edges on a graph" does not describe this
codebase.**

Secondary finding: 14 of 89 (16%) of all findings were authorization-related.
Sagax was designed almost entirely around authorization, which is a minority of
what this review actually produces.

#### Consequences

- **Phase 3 struck.** `outliers` and `blast-radius` share the guard-presence
  premise. Neither is built.
- **Phase 0 and Phase 1 struck.** SSA, VTA, and the call-graph engine existed
  primarily to feed `outliers`. `paths` and `callers` retain some navigation
  value but no longer justify the build cost on their own.
- **Phase 2 survives**, justified independently by the 38.7% external-read
  measurement.
- **`plan` survives**, justified independently by the orchestrator diagnostic.
- **H3 is void** as stated — it assumed `outliers` worked cross-module.
- **The commercial case is closed.** The moat argued for earlier was outlier
  detection finding bugs nobody specified. That mechanism does not work here.

#### Not doing

Do not redesign toward "detect wrong-argument authz". That requires
interprocedural taint with field sensitivity — the thing D1 says to buy, not
build. Reaching for it now would be rescuing a hypothesis rather than following
the evidence.

### H1b — survived mutants predict real findings
**Cost: zero (both datasets already exist).**

Per module, does "survived NEGATION mutant in a guard package" predict "authz
finding here"? Compute the 2×2 and the lift over base rate.

Decision rule: no lift → delete D8 from the roadmap; stop considering mutation
testing entirely.

### H2 — tool access reduces cost without reducing recall
**Primary quantitative hypothesis. Expensive. See arms and metrics below.**

### H3 — cross-module findings
**Existence test, not a comparison.** Deferred by choice; recorded so it is not
lost.

The baseline had a structural blind spot: a vulnerability whose source and sink
live in different modules was invisible to every subagent by construction. A
cross-module index can see those.

Falsifiable form:

> Sagax surfaces at least one authorization or data-flow finding whose source
> and sink live in different modules, which no single-module subagent could
> have detected.

Success is n ≥ 1. No statistics needed. No blinding needed — you cannot
overfit toward bugs nobody found.

The candidate list is enumerable directly from the index: every call site where
caller and callee are in different modules, on a path from an entrypoint to a
sink.

**Gating requirement:** this requires the index to span module boundaries. If
`go/packages` + VTA cannot cross them, H3 is untestable. Promoted to a Phase 0
exit condition in ROADMAP.md.

---

## Arms (H2)

Ablated, not one blob — so that a null result on the expensive component can be
distinguished from a null result overall.

| Arm | Contents |
|---|---|
| **A0** | Baseline. No tools. Already collected — but see the orchestrator confound below. |
| **A0'** | Re-baseline. No tools, clean orchestrator. **The real control.** |
| **A1** | `entrypoints` + `guards`, queried per agent. **Requires no call graph.** |
| **A1p** | A1 plus `plan` — dispatch from JSON, no LLM reasoning in the dispatch layer. |
| **A2** | Full set: `paths`, `callers`, `outliers`, `blast-radius`, `plan --slice`. |

A1 exists because it is Phase 2 of the roadmap and needs no SSA/VTA work. If A1
captures most of the benefit, the call-graph engine is unnecessary — a two-week
saving discovered by adding one arm.

A1p is separated from A1 because they attack different cost pools. A1 reduces
subagent external reads; A1p reduces orchestrator `cache_read`. Merging them
makes the result uninterpretable.

Prior: a meaningful share of the gain lives in A1, since a complete route table
with middleware chains removes a lot of blind searching.

## Orchestrator confound — RESOLVED, A0' is required

The baseline orchestrator cost ~27.4M weighted units, about 40% of total spend,
84% of it `cache_read`. Diagnostic run 2026-08-07 over assistant turns from line
18,450 to end of the orchestrator JSONL:

| | value |
|---|---|
| turns | 528 |
| first turn cache_read | 173,992 |
| last turn cache_read | 623,605 |
| min | 173,992 |
| median | 436,536 |
| max | 623,605 |

`min == first` and `max == last`: monotonic growth, no compaction, no reset.
Arithmetic check: 528 × 436,536 ≈ 230.5M against 227.8M reported. Numbers hold.

### Decomposition

```
floor   = 528 × 173,992  =  91.9M   (40.3% of orchestrator cache_read)
growth  = 227.8M − 91.9M = 135.9M   (59.7%)
```

**The floor is pure waste.** 173,992 tokens were in context before the first
benchmark turn — carried over from ~18,450 lines of unrelated prior
conversation. All 528 turns re-read it. That is 91.9M tokens, **≈9.19M weighted
units, ≈13.4% of total spend**, on content unrelated to reviewing Keyorix.

Fix: run the dispatcher in a fresh session. Zero engineering.

**The growth is quadratic.** 449,613 tokens over 528 turns ≈ 851 tokens/turn of
dispatch calls and returned results. Each turn re-reads everything prior, so
total ≈ n²/2 × per-turn growth = 528²/2 × 851 ≈ 118M, close to the 135.9M
observed.

Fix: subagents write findings to files and return a one-line status. This
collapses the per-turn growth term, and the saving scales with the **square** of
agent count. At 68 agents that is most of the 135.9M.

### Consequence

```
floor removal (fresh session)          ~13.4% of total spend
growth reduction (results to files)    up to ~20% more
─────────────────────────────────────────────────────────
operational fixes alone                ~25–33% of total spend
```

Two operational changes, costing nothing, save roughly as much as the entire
tool. This does not argue against sagax — the savings compound, and the tool's
real case was always H3 and `outliers` rather than token economics. It does mean
**A0 is not a usable control.** A third of its cost is session hygiene; any
sagax effect measured against it would be inflated by that amount.

**A0' re-baseline is required, not optional.** Run against the frozen snapshot
in a fresh session, subagent results written to files rather than returned into
context. Report A0 vs A0' separately — that delta is the value of session
hygiene alone.

### Side observation

528 turns for 27 `Workflow()` calls is ~19.5 turns per dispatch. That is a lot
of orchestrator reasoning per batch. If most of those turns are deliberation
about what to dispatch, `plan` removes them entirely rather than shrinking them
— which would make A1p's effect larger than predicted. Worth checking what those
turns actually contain before running A1p.

---

## A0' RESULT — partial, 16 modules, 2026-08-07

Run halted after batch 2 at a clean boundary. Session
`447c4c4f-8969-487a-b807-af43b332ed0e`, started fresh in the same worktree,
subagent results written to `/tmp/a0prime/findings/` and only a one-line status
returned to the orchestrator.

Halted deliberately: with `outliers` falsified (see H1 below), a full 68-module
control is more rigour than the remaining question needs. The orchestrator
interventions are measurable at n=16; the recall comparison is not needed for a
context-optimisation tool whose case rests on already-collected measurements.

Deviation from protocol: target 12 (`internal-core-blast_radius-go`) was
interrupted and re-dispatched separately, outside its batch.

### Orchestrator

| | A0 (68 mod) | A0' (16 mod) |
|---|---|---|
| turns | 528 | 93 |
| first turn cache_read | 173,992 | **0** |
| median cache_read | 436,536 | 83,138 |
| max cache_read | 623,605 | 114,273 |
| sum input | 1,056 | 1,285 |
| sum cache_creation | 975,946 | 204,292 |
| sum cache_read | 227,798,323 | 7,694,911 |
| sum output | 620,957 | 205,480 |

**Floor eliminated.** First-turn `cache_read` = 0. The fresh-session fix is
confirmed: the 173,992-token carried-over context is gone, and with it the 91.9M
tokens (~13.4% of A0 total spend) that were spent re-reading it.

**Growth per turn:** A0 ≈ 851 tokens/turn; A0' ≈ 114,273/93 ≈ 1,229. Slightly
steeper per turn, but from zero rather than from 174K.

**Normalised, the result is large:**

```
A0   orchestrator cache_read:  227.8M / 68 modules  =  3.35M per module
A0'  orchestrator cache_read:    7.7M / 16 modules  =  0.48M per module
```

**Seven-fold reduction per module.** Because growth is quadratic in agent count,
extrapolating A0' to 68 modules gives ≈ 7.7M × (68/16)² ≈ 139M — still a ~39%
cut on the orchestrator pool at full scale, on top of removing the floor.

Cost-weighted, the orchestrator falls from ~27.4M units (≈40% of A0 spend) to
≈1.8M units (≈7% of A0' spend). **That pool is effectively solved, by two
operational changes costing nothing.**

### Subagents

| | A0 (68 agents) | A0' (48 transcripts / 16 targets) |
|---|---|---|
| sum input | 40,224 | 104,599 |
| sum cache_creation | 10,274,838 | 8,822,725 |
| sum cache_read | 217,056,908 | 91,081,518 |
| sum output | 1,367,024 | 488,277 |

Per-agent `cache_creation`: A0 ≈ 151k, A0' ≈ 184k. **Higher, not lower** — as
expected. A0' changed nothing about how subagents review. The 38.7% external
read fraction is untouched.

Cost-weighted subagents ≈ 22.6M units.

**Unresolved:** 48 agent transcripts for 16 targets. Probable nested subagent
spawning. This is an uncontrolled difference from A0 and makes the per-agent
comparison above unreliable. Resolve before using these subagent figures for
anything.

### Conclusion

The two free operational fixes remove most of a pool that was ~40% of the bill.
**Adopt permanently in every review run, independent of sagax.**

What remains is the subagent pool: ~22.6M weighted units, still carrying 38.7%
external reads. That is now the *only* thing sagax addresses, which sharpens the
build decision — a ~3-day Phase 2 (`entrypoints`, `guards`, `plan`) against that
pool, with a plausible 15–20% dent in it.

Recorded caveats: n=16 vs n=68 means totals are not directly comparable, only
per-turn shape and the floor. The floor comparison is valid regardless of module
count, since the floor is a constant.

## Prediction revision

The 20–25% prediction above was made assuming the orchestrator pool was
untouchable. With `plan` and clean-session dispatch it is partly addressable, so
predictions are pre-registered per arm against **A0'** (the clean control), not
against A0:

| Comparison | Predicted reduction in cost-weighted total |
|---|---|
| A0 → A0' | 25–33%. Measured, not predicted — see the decomposition above. Session hygiene alone. |
| A0' → A1 | 15–20% |
| A0' → A1p | 20–28% |
| A0' → A2 | 25–35% |

Recorded before running anything. Marketing for tools in this space quotes
60–90%; that is unreachable here and reading a 25% result as failure would be a
calibration error, not a result.

### Train/test split

The contamination vector is not the AI — sessions are isolated and the agent has
no access to baseline findings. **The vector is the human writing the config.**

`sagax.yaml` encodes which functions are guards and which are sinks. Written
with knowledge of where the bugs are, it will be tuned toward them. Not
deliberately; that is simply what knowing something does.

- **Train (34 modules):** config tuning, output format iteration,
  `--min-cluster` adjustment. Baseline findings visible. Use freely.
- **Test (34 modules):** config frozen at a commit hash before the arm runs.
  Baseline findings not consulted until after the run completes.

Match the split on module size and baseline finding count; assign randomly
within matched pairs.

If a needed sink surfaces mid-experiment, that is a training-set observation.
Note it, apply it in round two, do not apply it now.

### Held constant across arms

- Model version (baseline and arms must match; drift would be measured as tool effect)
- rtk version and hook configuration
- Orchestrator prompt and subagent count
- Delegation structure (one subagent per module)
- Review depth instruction and stopping criterion
- Code (frozen snapshot at `baseline-2026-08`)

Only difference: the sentences introducing sagax commands.

### Prompt and CLAUDE.md hygiene

The review instruction must be identical to the baseline's except for the
sagax-introducing lines. No "pay particular attention to…" phrasing — that
carries knowledge into the session.

Command examples in `CLAUDE.md` must be neutral. If an example reads
`sagax callers db.ExecuteRaw` and that is where three bugs were found, the
example is a hint. Use synthetic function names.

---

## Metrics

### Primary

**`new_input` = input_tokens + cache_creation_input_tokens**, summed per
subagent. This is where fresh file content lands and where a reduction in
external reading will show.

**Cost-weighted total**, reported alongside:
`cache_creation × 1.25 + cache_read × 0.1 + output × 5`

Raw total tokens is reported but is **not** the primary metric. Cache reads bill
at roughly a tenth of fresh input; weighting them equally distorts the
comparison in whichever direction cache-hit rates happen to differ.

Report subagent and orchestrator components separately. Sagax cannot affect the
orchestrator; folding it in understates the effect on the part that can move.

### Substitution diagnostics

Token reduction can come from three sources and only one is a win:

1. Fewer file reads because the tool answered the question — **the hypothesis**
2. Shorter reasoning — ambiguous
3. **Earlier termination** — the model explores less and stops sooner — a
   quality regression that looks identical to efficiency in the aggregate

To distinguish them, capture per subagent:

```
input_tokens, output_tokens, cache_creation_input_tokens, cache_read_input_tokens
tool_calls by type: {Read, Bash, Grep, Glob, sagax_*}
files_read, total_bytes_read, external_bytes_read
turns_to_completion
wall_clock
findings: [{file, line, class, severity}]
```

Diagnostic ratio: **`sagax_calls / files_read`**.
- Cost falls AND the ratio rises → substitution. The hypothesis.
- Cost falls AND the ratio is flat → the model did less work. A regression.

Also watch `turns_to_completion` and `external_bytes_read`. A drop in external
bytes with stable turns is the clean signature of the intended mechanism.

### Outcome measures

**Pre-registered match rule** — same file, same function, same vulnerability
class counts as the same finding. Ambiguous pairs adjudicated manually.
Committed before any results are seen.

**Adjudicate blind.** Strip arm labels before matching. Matching while knowing
which arm produced a finding is where a real effect gets manufactured from a
null one.

**Severity-weighted recall.** Missing a critical is not equivalent to missing a
low. An unweighted count hides the failure mode that matters.

**Count novel findings separately.** Findings the tool arm caught that the
baseline missed are the most interesting outcome. The baseline is a floor, not
ground truth — a design that only measures "did it match baseline" cannot see
them.

---

## Power and honest limits

With n=34 per arm and low per-module finding counts:

- A large cost effect (≥20%) is detectable.
- **Non-inferiority on recall is not establishable** with statistical
  confidence. Say so in any writeup.

The supportable claim is: *"cost fell by X% and recall showed no obvious
degradation."* Weaker than proof, sufficient to act on.

### The most likely boring outcome

Cost falls and recall falls proportionally, because the model reads less and
therefore finds less. The severity-weighted recall and the termination
diagnostics exist specifically to detect this. If it happens, report it.

---

## Sequencing

1. ~~**Orchestrator diagnostic**~~ — done 2026-08-07. Result above. A0' required.
2. **H1 dry run, by hand.** Before building `outliers`: take 5–8 baseline
   authz/IDOR findings and ask whether a guard-set outlier would have flagged
   each. If the bugs are mostly "guard present but wrong" rather than "guard
   absent", `outliers` will not catch them — a two-week saving, discovered on
   paper. Highest information per hour available.
3. **H1b** — retrospective mutant/finding correlation. Zero cost.
4. **A0' re-baseline** — fresh session, results to files. The real control.
5. **Phase 0 spike** — SSA/VTA, module-boundary crossing, CHA-degradation check.
6. **5-module pilot** — sizes the effect before committing 34.
7. **A1 arm** (34 test modules) — no call graph needed.
8. **A1p arm** (same 34) — isolates the dispatch-layer effect.
9. **A2 arm** (same 34) — only if A1/A1p leave headroom.
10. **H3** — largely subsumed by `plan --slice` in A2. Separate pass only if A2
    does not use slicing.

Steps 2 and 3 are free and can reshape or kill the project. Do them before
writing Go.

---

## Changelog

| Date | Change |
|---|---|
| 2026-08-07 | Initial pre-registration. |
| 2026-08-07 | Added `plan` command. Split arms into A1/A1p. Added orchestrator confound analysis, A0' re-baseline decision, and per-arm predictions against A0'. |
| 2026-08-07 | Orchestrator diagnostic resolved: 528 turns, floor 173,992, monotonic growth to 623,605. Floor = 91.9M tokens (~13.4% of total spend) of carried-over session context. Growth quadratic in turn count. A0' promoted from advisable to required. |

---

## Open follow-ups

Cheap, and the parsing script already exists:

- **Bash-channel external classification.** Bash file-reading calls ran at a
  median of 11 per agent and were excluded from the 38.7%. Classify their target
  paths as internal/external to get a fuller picture. Note the near-zero agents
  (`web/src/features/secrets` at 0.000) that were reaching third-party and
  stdlib source through Bash.
- **rtk compression ratio** on those Bash calls, if the hook audit log and
  `history.db` were retained. Determines how much the excluded channel actually
  cost.
- **Turn-level cache_read growth.** Confirms the turn-multiplier assumption
  behind the 20–25% prediction.

---

## Changelog

| Date | Change |
|---|---|
| 2026-08-07 | Initial pre-registration. |
