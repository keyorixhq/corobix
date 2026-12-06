# Design decisions

Recorded with reasoning so the rejections stay rejected.

## D1 — Build reachability, buy taint

Reachability and taint are different problems, and most proposals conflate them.

**Taint analysis** needs aliasing, interface resolution, field sensitivity,
container modelling, reflection. A correct interprocedural taint engine for a
real Go backend is a multi-year effort. Never write one. That is what CodeQL and
Semgrep exist for.

**Reachability** needs call edges. That is it. `go/ssa` + `vta` hands you the
graph; queries over it are ordinary graph code. A weekend, not a research
project.

Sagax builds the second and shells out for the first.

## D2 — Custom CodeQL path queries are out of scope

Every source discussion proposed writing 5–10 project-specific CodeQL taint
queries. This is the single largest time sink on any of those lists:

- QL authoring with custom sources and sinks is a genuine skill acquisition
- Database builds take 10–30 minutes per iteration, so the feedback loop is brutal

Run the standard Go/TS security suites once — that is one command. Budget zero
for custom queries.

**Semgrep instead.** `pattern-not-inside` expresses missing-guard rules
directly: "function reachable from a route handler that touches `db.Raw` but is
not inside a call to `CheckProjectMember`" is fifteen lines of YAML. In QL it is
an afternoon. Five or six such rules against local wrapper functions
(`ExecuteRaw`, `FetchURL`, `RequireRole`) will out-earn the entire CodeQL branch.

Semgrep OSS is a pattern layer, not proof of cross-file taint flow. Do not treat
its output as evidence of a data flow.

## D3 — Runtime route extraction over AST parsing

See ARCHITECTURE.md. Cheaper to build, more accurate, and avoids the failure
mode where the tool silently reports the wrong guard set.

## D4 — SQLite index over gob cache

See ARCHITECTURE.md. The highest-value query is a `GROUP BY`.

## D5 — CLI first, human UI second (and maybe never)

The AI-facing version forces the data model to be honest. A visualisation
tolerates vagueness — a fuzzy box labelled "auth layer" looks fine. A command
that answers `paths A B` either returns a correct path with file:line or it does
not. Building the query layer first means the index has to be right before
anyone gets to make it pretty.

They are not two tools: one index, two renderers. `--json` on every command from
day one is what keeps that true. Without it, phase 2 becomes "parse my own text
output" or "reimplement the queries", and both are bad enough that phase 2
quietly never happens.

**Do not assume phase 2 is a graph viewer.** Graph visualisation has a poor
track record in security review — go-callvis and dot renderings of real services
are unreadable, and the reason is not tooling quality: the useful subgraph is 8
nodes, and the picture only helps once you know which 8. What humans want is the
same short answer the agent gets, plus a table of divergences and click-through
to source. That is an HTML page, not a graph engine.

Trigger for building it: running the same three commands in sequence and pasting
results together, or someone other than the author needing to consume output.

## D6 — In-repo first, extract on second use

Build against Keyorix until it finds a real bug, then extract when DashDig needs
it. Starting standalone means designing abstraction boundaries before knowing
where the seams are — over-abstracting what turns out identical, under-
abstracting what turns out variable. The second consumer tells you what is
genuinely variable; guessing does not.

Cost of the wrong order: a week of framework design producing a tool with no
findings.

Mitigation that makes later extraction mechanical: put guards, sinks, and
entrypoints in `sagax.yaml` from the start rather than hardcoding them.

## D7 — No MCP server

A CLI is strictly simpler, Claude Code already runs bash, and documented commands
in `CLAUDE.md` give the same token savings with none of the protocol overhead.
MCP earns its keep when structured multi-turn state is needed, which reachability
queries do not have.

## D8 — Mutation testing: deferred, then narrow

Initially rejected; partially reversed. The cost objection was wrong — mutation
testing costs **zero tokens**, and the constraint here is context, not CPU. A
scoped overnight run producing twenty ranked locations is exactly the right
shape.

Also retracted: "if your negative-authz tests are thin, you already know."
People do not generally know *which specific guards* lack a negative test. A
survived negation on `if !member.HasRole(RoleAdmin)` is a precise fact.

What survives the correction — the value is narrower than proposed. It measures
*"which guards have no test exercising the deny path with a real assertion."*
That is a test-suite property. It correlates with vulnerability, but weakly
enough that ranking review by mutation results rather than reachability would be
a mistake.

**Get 80% free first:**

```
go test -covermode=count -coverprofile=c.out ./internal/authz/...
```

If `return ErrForbidden` shows zero hits, the gap is found with one command and
no mutation engine. Go coverage is statement-level, and in idiomatic Go guard
code deny branches are usually their own statements. The residual only mutation
finds — branches that *are* executed but where no assertion distinguishes the
outcome — is real but smaller.

**When it happens, scope hard:**
- Tier S only (authn/authz guards, tenant isolation, validation). Skip Tier A:
  rate limits, timeouts, and quota arithmetic breed equivalent mutants —
  30s → 31s is semantically real but almost never test-distinguishable.
- `NEGATION` and conditional-removal only. Negating an authorization check is
  essentially never an equivalent mutant, which makes it the one operator with
  clean signal. Drop boundary and arithmetic entirely at first.
- Target: hundreds of mutants → twenty to forty.

**Cost driver is not mutant count.** Runtime is *mutants × suite duration*.
Restricting to `./internal/authz` limits mutants but not necessarily tests — if
those packages need a database container, 200 mutants at 30s is two hours.
Scope the tests too, or ensure guards have pure unit tests running in
milliseconds.

**Sequencing:** phase 2, not because it is low value but because it is only
interpretable once the index exists. A survived mutant in a guard nothing
reachable passes through is noise; the same mutant on twelve public paths is the
top finding. Mutation results are a *multiplier* on reachability.

Verify the maintenance state of any mutation engine (e.g. Gremlins) before
committing — a dead engine is a bad mid-weekend discovery.

**Observed, not hypothesised:** the orchestrator session used for the 68-module
baseline was later killed by an OOM caused by running mutation tests. This is
direct local evidence for the scoping above, and adds one requirement: run
mutation testing as a detached background process, never in or alongside an
interactive session. Scope the *tests* as well as the mutants — memory pressure
comes from the suite, not the mutation count.

## D9 — Artifacts must be derived, never maintained

The single filter that keeps this tool from becoming a platform.

**Derived**: regenerate from source, throw away, never edit. Cannot drift,
because it is recomputed.

**Maintained**: needs an owner, a review cadence, a process. The tell is a
`last_verified` field. An artifact that needs one is an artifact that can be
wrong.

Reject anything that cannot be regenerated from source in one command. Otherwise
the result is the Confluence pages these proposals opened by complaining about,
rewritten in YAML.

## D10 — No fabricated confidence scores

Proposals included `{"spoofing": {"confidence": 0.95}}` with no stated
methodology. False precision is worse than no number: a reviewer will act on
0.95 and will not act on "probably fine". If a score cannot be explained
mechanically, do not emit it.

Any risk score must be explainable — the reviewer must see exactly why something
was prioritised.

## D11 — Sagax is not an agent, and does not orchestrate

Three related proposals, one accepted.

**Rejected: sagax as an LLM subagent** that reasons about a module and reports
findings. Its entire value is being deterministic, cacheable, and free — a SQL
query over a precomputed index costs nothing and returns the same answer every
time. Wrapping it in a model call converts the cheap layer into another
expensive one and reintroduces nondeterminism, which kills prompt caching. This
is D7 in a different costume.

**Rejected: sagax answers "how many vulnerabilities are in this module".** It
has no concept of a vulnerability. It knows call edges, guard sets, and sink
categories. It can say "12 entrypoints reach a SQL sink, 3 lack the tenancy
guard their 209 peers have, 2 of those cross into internal/storage" — a ranked
list of places worth looking. The judgment "is this exploitable" requires a
model reading source. Keep that boundary sharp or the index starts being
trusted as a verdict, which every other document here warns against.

**Accepted: sagax computes the dispatch plan.** `sagax plan --json` emits review
tasks with scope, priority, precomputed guard chains, and token estimates. A
dumb script iterates it. No LLM reasoning in the dispatch layer at all — quite
possibly no LLM orchestrator at all.

This is the only part of the design that touches the orchestrator cost pool
(~40% of baseline spend, 84% of it `cache_read` from accumulated context). A
`for` loop over JSON has near-constant context; an orchestrator that reasons,
reads files, and holds returned results does not.

**Hard boundary: sagax emits the plan, something else runs it.** Executing means
retries, concurrency limits, progress tracking, resumption — a workflow engine,
and precisely the scope creep the anti-goals exist to prevent.

---

# Rejected

| Proposal | Reason |
|---|---|
| Custom CodeQL path queries | Largest time sink; Semgrep covers most of it at a tenth the cost. See D2. |
| Joern | Weakest of its language frontends is Go. Exploratory value, no reliability. |
| `go-callvis`, `.dot` output | Visualisation is for humans, not context windows. Unreadable at real scale. |
| Repository-wide call graph | Token noise and false confidence. Scoped subgraphs only. |
| One massive "complete DFD" | Same. |
| Security digital twin | Formal-methods work that drifts from code within a sprint. An integration test answers "can tenant A read tenant B" better. |
| Red/Blue/Arbiter agents | Multiplies token cost for precision a second look at source gives free. |
| Git hotspot / churn scoring | Weak signal, deprioritised even by its proposer. |
| PEG (Pattern Enforcement Graph) | Is Semgrep with more YAML — its schema is literally Semgrep's rule schema. |
| MRO (Machine-Readable Oracle) | Is an integration test as JSON, plus a runner to build. Write the test. |
| EASL (abuse scenario library) | Hand-authored prose in YAML, no generation path. A plain `hypotheses.md` for parking open questions between sessions is fine — without the schema. |
| CGRR (risk register) | A findings database. Phase 3 concern at earliest. |
| CCG (ASVS compliance mapping) | Different product, different buyer, most maintenance-heavy of the nine. Noted as a business observation, not a feature. |
| CSP (STRIDE profiles) | Content collapses into `outliers` output with STRIDE labels glued on. |
| `learn-patterns.py --secure-only` | Hand-waves the hard part: how does the script know which existing code is secure? That is the whole problem, assumed away in a flag name. |
| Python helper scripts | Venv, requirements, drift. Subcommands instead. |
| CI integration | Explicitly deferred until the workflow proves it reduces review time without hiding reasoning. |

## On unverified claims

Source discussions contained figures like "65x token reduction" and "80–90%
savings" with no methodology. The nine-artifact knowledge-graph proposal claimed
"5,000 tokens → 800" while its own example loaded five artifacts at 200–500
tokens each — 1,500–2,000 before reading a line of source. A large artifact
graph is a plausible way to *increase* context cost while feeling like
optimisation.

Measure tokens-per-confirmed-finding on the first real session against a manual
baseline. It is entirely possible the real win is `outliers` rather than token
reduction — in which case version two should look quite different.
