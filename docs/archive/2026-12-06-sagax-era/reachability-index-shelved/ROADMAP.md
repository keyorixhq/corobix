# Build plan

> **REVISED 2026-08-07 after H1 falsification and the A0' result.**
> Phases 0, 1, and 3 are struck. What remains is roughly three days of work, not
> three weeks. See `docs/EXPERIMENT.md` for the evidence. The original phase text
> is kept below, marked, so the reasoning is not lost.

## What survives

| | Justified by |
|---|---|
| `index` — routes, middleware, guard chains only. **No SSA, no VTA, no call graph.** | supports the below |
| `entrypoints`, `guards` (Phase 2) | 38.7% external read fraction |
| `plan` (Phase 2.5) | orchestrator diagnostic; 7× per-module reduction measured |

## What is struck

| | Why |
|---|---|
| Phase 0 — SSA/VTA spike | existed to enable the call graph, which existed to feed `outliers` |
| Phase 1 — `paths`, `callers` | same; retain navigation value but do not justify the build cost alone |
| Phase 3 — `outliers`, `blast-radius` | H1: 7.1% detectable-with-peers, below the pre-registered 25% floor |

## Do first, before any code

Two operational changes, measured, costing nothing. A0' confirmed both:

1. **Run the dispatcher in a fresh session.** Removes the context floor
   entirely — A0 first-turn `cache_read` 173,992 → A0' 0.
2. **Subagents write findings to files, return one status line.** Orchestrator
   `cache_read` per module: 3.35M → 0.48M.

Together these cut a pool that was ~40% of total spend down to ~7%. Adopt
permanently in every review run, independent of whether sagax is ever built.

---

## Phase 0 — Spike (half a day) — STRUCK

**Goal: find out whether the graph can be built at all before designing around it.**

- [ ] Load the two Go modules with `go/packages`. Resolve the multi-module
      question now: `go.work`, or index per-module and stitch?
- [ ] Build SSA with `ssa.InstantiateGenerics`. Record peak memory and wall time.
- [ ] Build a VTA call graph. Record node and edge counts.
- [ ] Sanity check: pick one known route handler and one known repository method,
      confirm an edge path exists between them.
- [ ] Note every package that fails to load. Load failures are silent false
      negatives and must be visible.

**Exit criterion 1 — interior chains resolve.** A real path found between a real
handler and a real sink: `CreateExport → ExportService.Create → repo.Query →
db.ExecuteRaw`. That interior chain is what sagax must derive statically and
nothing else can supply. If it is broken, everything downstream is worthless.

Note the entrypoint edge is *expected* to be missing. HTTP routers and gRPC
servers dispatch by string at runtime, so `ServeHTTP → CreateExport` will never
exist statically under any algorithm. That gap is designed around by the Phase 2
runtime route dumper — it is not a failure.

**Exit criterion 2 — the graph crosses module boundaries (gating).** H3, the
strongest hypothesis, requires source and sink in different modules to be
connected. If `go/packages` + VTA cannot span the boundary, H3 is untestable and
the tool's primary differentiator over the existing per-module review does not
exist. Resolve `go.work` versus per-module stitching here.

**Kill condition:** if VTA degrades toward CHA — every interface call fanning
out to all implementations — `outliers` will find nothing because every cluster
is identical mush. Diagnostic: run `callers` on a known sink. If `db.ExecuteRaw`
reports 400 callers on a codebase with ~200 handlers, over-approximation has
won. Common cause is runtime DI (uber/fx, dig) where wiring happens inside
reflection; `google/wire` generates plain Go and is fine.

Before abandoning: try manual bridge edges in `sagax.yaml` for known DI
boundaries, narrowing index scope to business-logic packages, or `go/pointer`
(more precise, much slower — check its maintenance status first).

**Design requirement regardless of outcome:** emit unresolved call sites
explicitly. `→ Repository.GetProject [UNRESOLVED: interface, 4 candidates]` tells
the reviewer something true. A path that silently stops tells them a lie.

---

## Phase 1 — Index and reachability (2–3 days) — STRUCK

Retain only the parts that serve Phase 2: config loading, SQLite schema,
deterministic output, `--json`. Drop `paths` and `callers` and the call graph
they query.

**Ships: `index`, `paths`, `callers`.**

- [ ] `sagax.yaml` loader — modules, guards, sinks, exclude patterns
- [ ] SQLite schema and writer; `.sagax/index.db`, gitignored
- [ ] `sagax index` with `--algo=vta|rta`, reporting counts and load failures
- [ ] `sagax paths <from> <to>` — shortest paths, `--max`, `--via`, `--not-via`
- [ ] `sagax callers <sink>` — reverse reachability, `--depth`
- [ ] Deterministic output: sorted, no timestamps, stable tie-breaking
- [ ] `--json` on every command (cheap now, expensive to retrofit)

**Exit criterion:** `sagax paths` answers in one command what previously took
several rounds of manual file reading.

---

## Phase 2 — Entrypoints and guards (2–3 days)

**Ships: `entrypoints`, `guards`.**

- [ ] Route dumper contract — output format sagax consumes
- [ ] Dumper for the target repo's actual router (`chi.Walk` or equivalent)
- [ ] gRPC: `GetServiceInfo()` + `buf build -o descriptor.binpb` for services,
      methods, streaming modes, request types
- [ ] Load entrypoints and middleware chains into the index, tagged
      `source=runtime`
- [ ] `sagax entrypoints [--kind] [--unauthenticated]`
- [ ] `sagax guards <entrypoint>` — authn and authz separated, partial-path
      coverage flagged

**Exit criterion:** `sagax entrypoints --unauthenticated` produces the complete
unauthenticated attack surface in one command.

**Note:** streaming gRPC methods need explicit attention — unary interceptors do
not cover them, and that gap is a recurring real-world finding.

---

## Phase 2.5 — Dispatch plan (1–2 days)

**Ships: `plan`.**

Arguably higher priority than Phase 3. It attacks the largest measured cost pool
and closes the cross-module gap structurally.

- [ ] `sagax plan --json` — tasks with scope, entrypoints, guard chains, est_tokens
- [ ] Explainable priority scoring; per-task score breakdown emitted
- [ ] `--budget=N` — cap task count, drop lowest priority first
- [ ] `--slice` — extend task scope with the external file ranges its
      entrypoints actually reach
- [ ] A dispatch script (bash or JS) that iterates `plan.json` and spawns agents.
      **Lives outside sagax.** Reference implementation only.

**Why this matters more than it looks.** In the 68-module baseline the
orchestrator cost ~27M weighted units — roughly 40% of total spend — and 84% of
that was `cache_read`, i.e. accumulated context re-billed on every turn. An
orchestrator that reasons about what to dispatch, reads files, and holds
returned results grows that context monotonically. A `for` loop over a JSON file
does not. This is the only part of the design that touches the orchestrator pool
at all.

Two operational practices belong alongside it, and cost nothing:

- Subagents write findings to files and return a one-line status. Full reports
  accumulating in orchestrator context makes cost quadratic in agent count.
- Run the dispatcher in a fresh session. The baseline's benchmark ran in the
  tail 8% of a 20,166-line session, so every dispatch re-read ~18,450 lines of
  unrelated prior conversation.

**Exit criterion:** a full review run dispatched with zero LLM reasoning in the
dispatch layer.

**Bonus:** `--slice` makes H3 testable without a separate pass. Tasks scoped to
a module *plus* the external ranges its handlers reach let a single reviewer see
a complete cross-module path — the blind spot the baseline had by construction.

---

## Phase 3 — Outliers (2 days) — STRUCK

**H1 falsified the premise.** Manual classification of the 14 authorization
findings from the 68-module baseline: 7.1% detectable-with-peers, against a
pre-registered 25% floor. 8 of 14 were "guard called, wrong call" — wrong
object, bypassable, or internally incorrect — which a presence check cannot see.
A further 4 do not sit on an entrypoint-to-sink path at all.

Do not build `outliers` or `blast-radius`. Do not redesign toward wrong-argument
detection; that is interprocedural taint, which D1 says to buy rather than
build.

Original text retained below for the reasoning.

**Ships: `outliers`, `blast-radius`.**

- [ ] Path-shape hashing: `(entrypoint kind, guard set, sink category, shape)`
- [ ] Cluster and report minority divergences, `--min-cluster`
- [ ] `--dimension=guards|sinks|shape`
- [ ] `sagax blast-radius <guard>` — reverse reachability intersected with sinks

**Exit criterion — the one that decides the project:**

> Does `outliers` surface at least one authorization divergence **spanning
> modules** that the per-module baseline could not structurally have found?

The cross-module qualifier matters. The 68-module baseline reviewed each module
in an isolated subagent, so any vulnerability whose source and sink live in
different modules was invisible by construction. That is the gap sagax uniquely
fills. A within-module divergence is a weaker result — the existing process
could have found it.

Run H1 from EXPERIMENT.md first: intersect `outliers` output against the
baseline findings already on disk. Zero token cost, and it answers the precision
and recall questions before any review session runs.

If yes, the technique has legs and it is worth testing on a second codebase.
If it only confirms what was already known, this is an excellent personal tool
and should be enjoyed as one. That is a fine outcome. The failure mode to avoid
is productising before knowing which case applies.

---

## Phase 4 — Surface diff (half a day)

**Ships: `diff`.**

- [ ] Index at two revisions, diff entrypoints and guard sets
- [ ] Report added / removed / guard-changed, with file:line

Nearly free once Phase 2 exists. Local pre-review command, not CI.

---

## Later, conditionally

Each needs a trigger, not a schedule.

| Item | Trigger |
|---|---|
| Semgrep integration (`pattern-not-inside` missing-guard rules) | Any time — independent of the index, high ROI |
| `govulncheck` / `osv-scanner` wrapper | When dependency triage becomes routine |
| Mutation testing, Tier S, NEGATION only | After coverage of deny branches has been checked first (see D8) |
| Extraction to standalone tool | When DashDig needs it — second consumer defines the seams |
| Human-facing renderer | When the same three commands get run and pasted together repeatedly |
| CI | Only after the workflow has demonstrably reduced review time |

---

## Integration with review sessions

Document the command set in the target repo's `CLAUDE.md` so the agent reaches
for `sagax callers db.ExecuteRaw` by reflex instead of grepping. That
documentation is where the token reduction actually comes from — not from the
index existing, but from it being reached for.

Review sessions use hierarchical context:

- **L1 summary** (~200 tokens): source, sink, risk, step count, unresolved guard
- **L2 path card** (~800 tokens): exact path, file:line, authn/authz, validation
- **L3 deep dive** (~3,000 tokens): only the required code fragments

Start at L1/L2. Open L3 only for paths still credible after initial review.

## Review posture

Sagax output is navigation, never proof. Every finding requires source-level or
runtime confirmation. In particular:

- A call-graph edge means a call *may* be possible, not that it is taken
- Missing edges are possible (reflection, dynamic dispatch) — absence of a path
  is **not** evidence of safety
- Do not treat a function named `Validate`, `Authorize`, `RequireRole`, or
  `Sanitize` as correct without reading it. Validation must be checked against
  the requirements of the *specific* sink: a string validator may be irrelevant
  to SSRF, SQL safety, path traversal, or authorization
- HTTP and direct gRPC reaching the same business operation with different
  guards is a first-class question, not an edge case

## Anti-goals

Restated because scope creep is the main risk to a project like this. A separate
repo invites the tool to become a product — it will want a web UI, a plugin
system, CI integration, a rules marketplace. Each is a month producing zero
findings.

The README states this is a personal analysis tool with no stability guarantees.
Hold that line.
