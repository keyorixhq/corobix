# MODULE-SPEC v1.1: addendum to v1 (2026-12-09)

Status: draft, private (corobix-private). Nothing here is published.
Base: `module-spec-v1` (2026-12-08, lives in the Keyorix project docs: `claude/2026-12-08-corobix-module-spec-v1.md`; not yet copied into this repo). This addendum changes or adds only what is listed; every other part of v1 stands.
Source of the added material: `docs/archive/2026-12-06-sagax-era/fuzz-engine-design/DESIGN.md` (design draft of 2026-11-06, written under the old working name; "Sagax" there means this project), `fuzz-engine-v0.1/{PREREG,RESULTS}.md`, `research/RECALL-BENCHMARK.md`, `research/NAME-AND-LANDSCAPE.md`, `reachability-index-shelved/ADDENDUM.md`.
What is NOT verified: the oracle statuses (reuse / adapt / new) below are copied from that design draft and were not re-checked against the current engine code. Competitor facts come from the landscape note of 2026-11-06 and carry its UNVERIFIED marks.

## 1. Where a model may be used (new section; adds to `attribution.proposed_by: llm` in v1 section 4)

Every use is optional, and the tool works with no model at all (deterministic templates, deterministic triage, rule-based classification).

| Step | Model's job | Deterministic guard (must pass or the output is dropped) |
|---|---|---|
| Harness body for hard signatures | write the body | compiles, runs, passes the planted-defect self-check; at most 3 tries |
| Seeds | suggest realistic inputs | must run without crash on the unmodified function; byte-capped |
| Explanation | rewrite facts in plain language | every claim about code carries a citation the tool can resolve (file exists, line in range, symbol on that line); mandatory "ways this could be a false positive" line |
| Classification second opinion | argue for or against the rule result | the rule result stays; disagreement is shown, never applied |
| Fix suggestion | draft a patch | new regression test and the project tests must pass; labelled "suggestion" |
| Dedupe tie-break | judge "same root cause?" when signatures differ | merges only, never hides: merged findings stay listed under the parent |

Never used for: deciding whether to run something, executing commands, reading secrets, sending reports, or any step that has no machine check.

Contract: strict versioned JSON for input and output of every call; anything that fails schema validation is discarded. Confidence is computed by code (reproducibility, reachability evidence, rule clarity), never by asking the model. Per-run token budget defaults to 0 (AI off). Results are cached by content hash; a hard stop at the budget, then the run continues deterministically. Endpoint is any OpenAI-compatible URL, so a local model works (air-gapped). Data-leak stance: before the first call print which classes of data leave the machine and ask once; deny-list for secrets files.

Relation to v1: `proposed_by: llm` is allowed only for the rows above. `finding gate` is unchanged: only a human-confirmed `library_defect` passes.

## 2. Planted-defect self-check for every generated harness (new, general rule)

A generated harness is trusted only after it reports a fault injected into a copy of the target (via `go build -overlay` or a patch) within N seconds from seeds. A harness that cannot see a trivially planted fault is rejected and listed in the "not done" output. E4 (`experiments/e4-planted/pkcs7`, branch `e4-planted-pkcs7`, local, not merged here) is the first measurement of this rule on 16 chained targets; its plants already carry the marker `crbxfz-planted Pxx` and witness inputs.

## 3. Oracle selector and catalogue (new; source status copied from the 2026-11-06 design)

Selector by signature and package facts: always panic / fatal / timeout / bounded allocation; size-dependent cost -> superlinear cost; package imports `C` -> cgo pack; `Marshal`/`Unmarshal` pair -> round-trip and idempotence; two parsers of one format -> sibling differential; newer dependency version exists -> version-differential (opt-in); external reference tool installed -> cross-implementation (opt-in); writes files or dials -> disk and network recorders. Beginners get only the first two rows and see "also available" hints.

Catalogue (18 oracles; status in the 2026-11-06 design):
- reuse: panic/fatal; timeout and bounded allocation (`fuzzguard`); superlinear cost (`fuzzguard/cost`, with its documented limits: skip schemas with refs, allocation counters miss non-allocating loops); network and disk recorders; cgo pack: death classifier, sanitizer recipes, RSS/fd/thread leaks, size sweep / NUL differential / panic-through-C, serial-vs-parallel, signal-handler snapshot (all in `cgofuzz`).
- adapt: version-differential (digest normalisation is hand-written per library); cross-implementation (plugin, tool availability varies); sibling differential (needs candidate-pair discovery); reachability weighting (heuristic ranking only, never a verdict; the earlier experiment passed 2 of 3 rules).
- new: round-trip / idempotence (simple); structure-aware generators per format; surviving-mutant fuzzing (separate tool, not MVP).
Engine today (from v1): panic/timeout from `go test -fuzz`, chained producer+method, parameter types. The rest of the catalogue is backlog; nothing above says it is implemented.

## 4. Lessons from the first deterministic prototype (v0.1, 2026-11-06) as generator regression checks

The v0.1 run against five libraries did not meet its pre-registered rule as written (3 of 5; a tuned second run reached 4 of 5 but does not count). Items worth turning into checks for the current generator (taken from `RESULTS.md`):
- a module that does not build as checked out (missing `go.sum` entry) must produce a clear "tool-caused vs library-caused" verdict, not a raw error;
- `Must*` functions panic on purpose: skip or mark expected;
- map-typed receivers whose zero value is nil crash on any write: the constructor check must cover them;
- a time box that overruns by 50% is a defect (per-target floor plus start-up time must be in the budget);
- round-trip found one real low-severity inconsistency in a mature library. Details are private and not reported; `RESULTS.md` is in the private archive only. Do not copy it anywhere public.

## 5. Evaluation: pre-register, then use the public recall set

`docs/benchmarks/recall-targets.yaml`: 20 verified fixed bugs in public Go libraries (module, vulnerable and fixed version, class, entry point, advisory ids), copied unchanged from the 2026-11-06 benchmark. `harness_reachable` there is a hypothesis from the advisory text, not a result, and no entry has been run. The empty `run` block is filled only from a recorded run.
Rule: write the success rule and commit it before the first run (as v0.1 did in `PREREG.md`), and never tune the rule on its own test set; a run after fixes does not count.
Open: which engine commit, which seeds and which time per target; E4 on pve01 goes first or together, one stop of the rotation for both.

## 6. Human aims, tool checks (principle, from the shelved reachability project)

The earlier project (guard-set `outliers`) found 7.1% of real bugs when it chose targets itself, and the worst finding of a weekend came from 8 functions a person named. The mechanism was right; the automatic targeting was not. For Corobix this fixes the division: the model and rules may rank and propose; a person confirms targets and findings (`finding confirm`, `finding gate`).

## 7. Changed or outdated in the source design

- Name: the design says "Sagax"; use Corobix and `crbx-fz`.
- Open decisions 9.1-9.6 of the design (name, publication timing, contribution model, first-year user) are partly settled elsewhere (corobix-private is the single development place; public corobix is a published mirror; nothing public without an explicit yes) and are not re-opened here.
- Engine: gosentry (Go toolchain fork with LibAFL) is the closest engine competitor per the landscape note; "use it as an optional engine" (`ENGINE=gosentry` in v1 section 5) is undecided and unmeasured.
- Landscape facts date from 2026-11-06; re-verify before any public statement.

## 8. Still open after v1.1

All items of v1 section 5, plus: the converter `crbx-fz.finding/v1` -> KFZ registry; shared `resguard` module; the AI layer is specified here but not implemented, and has no measurement yet; CWE honesty map for the README (source: `archive/.../fuzzaudit/CWE-COVERAGE.md`: automatic coverage of 3-4 categories, 6-8 only with a human-designed check, the rest are explicit non-goals).
