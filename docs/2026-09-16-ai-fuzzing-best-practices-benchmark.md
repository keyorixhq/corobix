# AI-for-fuzzing best practices — benchmark vs. our program

Date: 2026-09-16. Web research to pressure-test our approach + the article against the
current state of the art. Sources at bottom.

## The field's consensus (what "good" looks like in 2025–2026)

1. **LLM = breadth + scaffolding, not a bug oracle.** OSS-Fuzz-Gen uses LLMs to generate
   *harnesses*, then validates them with a machine loop (compile → run → coverage delta).
   The LLM never adjudicates whether a crash is real.
2. **Harness correctness is THE hard problem** — a recognized crisis. FalseCrashReducer
   reports **57–65% of LLM-flagged crashes are infeasible** (harness-induced, not real).
   QuartetFuzz formalizes harness quality as four principles (below).
3. **Crash feasibility = reachable from a PUBLIC entry point.** Both papers: a crash only
   counts if it can be triggered through the library's public API, not internal-only paths
   that bypass validation. Respect preconditions; analyze real callers.
4. **Three machine metrics per harness:** (a) syntax/compiles + no API hallucination,
   (b) crash-free on trivial input (immediate crash ⇒ API misuse, not a bug), (c) **coverage
   delta** vs existing targets.
5. **Target selection = low-coverage-but-high-potential parsers** (Fuzz Introspector).
6. **Structure/grammar-aware input generation** to reach deep code behind validation
   (generate the pathological shape parametrically rather than hope the mutator finds it).
7. **Iterative build-error repair loop** (feed compile errors back).
8. **Fundamentals still apply:** continuous fuzzing, seed-corpus regression in CI, corpus
   preservation/minimization, sanitizers where the language needs them, dep-bump re-fuzz.

## Where we're already aligned or ahead

- **We don't use the LLM as a crash oracle** → we structurally sidestep the 57–65% false-
  positive crisis. LLM writes harnesses; CI/rigs execute; humans design invariants. This is
  the single biggest thing the literature warns about, and our method is *more* conservative
  than most published pipelines. (Strong article point.)
- **Sound-invariant discipline** (only assert the direction that can't false-positive;
  in-wall harness asserts "only the exact signed input verifies") = our version of harness-
  correctness / crash-feasibility. Maps directly to QuartetFuzz P1–P3.
- **In-wall harnessing with a genuine valid fixture** = "respect preconditions / construct
  valid input from real callers" (FalseCrashReducer's constraint-based generation; QuartetFuzz
  P2). We mirror the real handler call path (webauthn.go sites, real ACS flow).
- **Public-entry-point reachability** is already our selection rule (fuzz-coverage-gap.sh
  keeps a candidate only if reachable without a key-gated wall) = P3 / crash feasibility.
- **Threat-model-driven target & invariant choice** = P4 (entry-point adequacy / danger score).
- **Structure-aware amplification** (nestedIndefiniteBER depth/breadth) = grammar-aware input
  generation, verbatim.
- **Coverage-gap target selection** = Fuzz Introspector's low-coverage-high-potential.
- **Go native fuzzing, no libFuzzer/sanitizers** = correct for pure-Go (memory-safe;
  race-aware Guard covers the concurrency angle). Not a gap.
- **CI drift-guard + seed-corpus replay + dep-bump re-fuzz** = the fundamentals.

## Real gaps worth closing (actionable) — STATUS 2026-09-16: all four addressed

1. **Per-harness "reach check" / coverage proof (highest value).** DONE — `scripts/fuzzing/
   harness-acceptance.sh` (PR #1894) proves each in-wall harness covers its post-wall
   functions above a floor; wired as a CI gate (`fuzz-reach`, branch `ci/fuzz-reach-gate`).
   See the empirical result + refinement below.
2. **Coverage-delta as an ACCEPTANCE gate.** DONE — same script prints reach%/sibling%/delta;
   the `--fuzz` mode measures the sibling delta (see caveat below).
3. **Rediscovery/regression validation.** DONE — pkcs7-fuzz `rediscovery_test.go` +
   `archive_rediscovery_test.go`; plus a weekly `@latest` regression monitor on the libs rig
   (`claude/2026-09-16-pkcs7-rediscovery-rig-monitor.md`). keyorix side already had
   `provider_epilogue_test.go`.
4. **Crash-feasibility triage before disclosure.** DONE — `scripts/fuzzing/DISCLOSURE-TRIAGE.md`;
   applied for real to the digitorus defects (both verified fixed against current, 2026-09-16).

## Empirical: reach-check `--fuzz` result (2026-09-16, on vcd-keyorix-fuzz)

Ran `harness-acceptance.sh --fuzz 60s` on the rig (isolated GOCACHE; service untouched).
All three cleared the floor (gate OK), but the sibling-delta was the OPPOSITE of the naïve
"in-wall beats byte-level" hypothesis:

| target | reach% | sibling% | delta | result |
|---|---|---|---|---|
| FuzzOIDCVerifierClaims | 80.0 | 90.0 | **-10.0** | WARN=sibling |
| FuzzParseResponseContent | 100.0 | 100.0 | 0.0 | WARN=sibling |
| FuzzWebAuthnCredentialResponse | 100.0 | n/a | n/a | PASS |

**Interpretation (honest, and it revises an earlier assumption):** line-coverage of the
target function is NOT a good "in-wall beats byte-level" discriminator. The byte-level
`FuzzOIDCVerifierVerify` covers MORE of `Verify` (90%) than the claims soak (80%) — because
its malformed seeds exercise the signature/parse-failure branches that the always-validly-
signed claims harness deliberately never hits. The two are **complementary, not competitive**:
byte-level exercises the parse-error paths; the claims soak hammers the *claim-value* branches
with value diversity that coverage-% can't see (both merely "cover" those lines). SAML is
saturated on both sides (each has a valid seed reaching `extractAssertion`).

**Refined conclusion:**
- The **reach FLOOR** (does the harness reach its post-wall code at all) is the sound, useful
  gate — it did its job (all PASS), and it's what the CI gate enforces. Keep it.
- The **sibling-delta is not a meaningful quality signal**, and a negative delta or WARN does
  NOT mean the in-wall harness is redundant. Candidate cleanup: downgrade `WARN=sibling` to a
  plain informational line (or drop the sibling comparison), so it isn't misread as a defect.
- **Article nuance:** don't claim in-wall harnesses "cover more." Claim they **soak the
  post-wall logic with valid-but-varied inputs a byte fuzzer can't produce past the wall** —
  a qualitative gain (value diversity in the semantic branches), not a line-count gain. This
  is a sharper, more defensible statement than the coverage-delta framing.

## Deliberate differences (not gaps)

- We do NOT put an LLM in the input-mutation loop (semantic-novelty helper fuzzers, embedding
  scoring). We use parametric structure-aware generators instead — more reproducible, no model
  dependency at fuzz time. Consistent with the article's honest "AI for breadth, not magic."

## False positives vs false negatives (2026-09-16, from a founder question)

Declining the AI-as-oracle cuts false positives (the 57–65%) but does leave a false-NEGATIVE
class: semantically-wrong-but-self-consistent output in exercised code that violates no
invariant we wrote. Three mitigations keep the trade favorable: (a) an AI oracle's "recovered"
bugs come bundled with that same 57–65% noise, dominating a solo founder's triage budget;
(b) the biggest recoverable chunk is reclaimed with **sound differential/metamorphic oracles**
(round-trip, independent recount, verdict-integrity) — oracle-like reach without guessing;
(c) the residual gap is the same one any coverage-guided program has, addressable by adding a
differential check, not by lowering soundness. If the AI's upside is wanted, the right seat is
a **non-gating lead generator** (LLM flags "looks off" → a human/differential check confirms),
never the trusted oracle. Fold into the article's limits section.

## Article implications (fold in before publishing)

- Add a short beat: **"harness correctness is the real hard problem"** and that not using the
  LLM as a crash oracle is *why* we avoid the industry's 57–65% false-positive rate. Cite it
  as method, not luck. Strong credibility for the skeptical section.
- Mention the **reach-check** (prove the water cleared the wall) as part of the recipe — it
  closes the one honesty gap a sharp reader would poke at in the water metaphor. Use the
  qualitative framing above (value diversity), not "covers more lines."
- The **false-positive/false-negative** trade (above) is a strong, honest limits beat.
- Frame our invariant discipline in the field's vocabulary (feasibility / public-entry-point
  reachability) so it reads as rigor, not improvisation.

## Sources
- OSS-Fuzz — Fuzz target generation using LLMs: https://google.github.io/oss-fuzz/research/llms/target_generation/
- FalseCrashReducer (false positives in OSS-Fuzz-Gen), arXiv 2510.02185: https://arxiv.org/html/2510.02185v1
- QuartetFuzz / Four Principles Framework, arXiv 2605.21824: https://arxiv.org/html/2605.21824v1
- Hybrid Fuzzing w/ LLM-Guided Input Mutation + Semantic Feedback, arXiv 2511.03995: https://arxiv.org/html/2511.03995v1
- PromeFuzz (knowledge-driven harness gen), ACM CCS 2025: https://dl.acm.org/doi/10.1145/3719027.3765222
- Google structure-aware fuzzing: https://github.com/google/fuzzing/blob/master/docs/structure-aware-fuzzing.md
- Go Fuzzing (official): https://go.dev/doc/security/fuzz/
