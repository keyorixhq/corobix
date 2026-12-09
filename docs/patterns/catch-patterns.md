# Catch patterns: what worked in practice, as engine and module checks

Status: private (corobix-private). Rows marked "built" exist in the engine PR that accompanies this one; the gate `finding gate` does not depend on the review fields.

Status of the rest: draft. Source: `fuzzing-catches-ledger.md` (the private ledger of the fuzzing
program, 2026-09, 13 numbered patterns). Only the generalised patterns are copied. Individual findings, product names,
internal paths, versions and reproducers are NOT copied; they stay in the ledger and the findings registry.

Each pattern has: the rule, why it matters, and what it could become in Corobix (check / oracle / report field /
documentation). "Proposed" means nobody has built it. Nothing below is implemented unless the status column says so.

| # | Pattern | Corobix form | Status |
|---|---|---|---|
| 1 | In-wall bypass invariant | oracle template for signed/verified inputs | proposed |
| 2 | Writing the harness finds bugs before the first run | "state the invariant" step in the module flow | proposed |
| 3 | Verify the root cause with a minimal repro before reporting | `confirm`, pair rule exist; "disprove" line for the disclosure checklist still to add | partly done |
| 4 | Falsify the impact claim (call graph, default config) | `finding review --reach` (record field `review.reach`) | built, engine PR |
| 5 | Crash-consistency fuzzing at every step of a durable operation | oracle `crash-points` (needs a seam in the target) | proposed |
| 6 | Encoding-parity oracle for normalise-then-decide guards | oracle `parity` | proposed |
| 7 | Check documented options before calling it a bug | `finding review --contract-checked` (field `review.contract_checked`) | built, engine PR |
| 8 | A finding on a public branch is a disclosure | publish gate (`ops/publish/deny.patterns`) | done in part |
| 9 | Model the step that fails after it succeeded | fault kind `effect-then-error` | proposed |
| 10 | Concurrency needs a linearizability oracle, not `-race` | oracle `linearizable` (history + sequential model) | proposed |
| 11 | Check the oracle fired for the reason it claims | `finding review --oracle` (field `review.oracle_fired_for_intended_reason`) | built, engine PR |
| 12 | Prove the fuzzer is fuzzing: execs/sec alone lies | check in `selftest` (4 s run, needs new interesting inputs) | built, engine PR |
| 13 | Red-proof the test, not just the code | rule for engine tests: a mutant per assertion (done for `check`) | rule |

## 1. In-wall bypass invariant

Start from a genuinely valid (signed, authenticated, checksummed) fixture so the fuzzer mutates past the check, then
assert that only the exact original input is accepted. Never-panic does not detect an auth bypass; this invariant does.
Corobix form: an oracle template for targets that verify / validate / authenticate: one valid input as the seed, accept
only byte-identical (or documented-equivalent) inputs, report any other accepted input. The valid fixture must come
from a human or the generator; the engine cannot invent a signature.

## 2. Harness construction surfaces bugs before the first run

Four catches came from writing a sound harness, not running it, because stating the invariant forces a precise model of
the library. Corobix form: the module flow asks for the invariant in one sentence before generating the harness. For
talks: the fuzz run hunts the cases nobody reasoned about; the harness work finds the ones somebody can.

## 3. Verify before you report, including your own wrong conclusions

A first diagnosis was disproved by a minimal reproducer that found the real cause. Existing support: `confirm`
(measured repeat), the pair rule (a finding on both the vulnerable and the fixed tree is unrelated), `--newer` and
`--latest` (already fixed upstream). Missing: an explicit "try to disprove" line in the disclosure checklist.

## 4. The impact claim is also a claim

A library bug can be off the default path of its consumers. Before a report goes out, state the blast radius (who
reaches this code, with which configuration) and try to knock it down by tracing the call graph. Proposed report field
`blast_radius` with `reachable_by_default: yes | no | unknown`. Static reachability is the job of the shelved
reachability project (`docs/archive/2026-12-06-sagax-era/reachability-index-shelved/`).

## 5. Crash-consistency at every step of a durable operation

Interrupt a real multi-step operation (write, DB commit, rename, fsync) at each checkpoint through a seam that is nil
in production, then assert recoverability. Apply it to every variant of the operation: the sibling variants were clean
and the one that also mutated the database had the bug. Red-proof both directions (revert the fix; disable only the
recovery step). Corobix form: a hand-wired harness kit (like the cgo kit), not auto-generated.

## 6. Encoding-parity oracle

The same value written several ways (raw, mapped, translated, compat form) must get one verdict from any
normalise-then-decide guard (host allow-lists, path canonicalisation, unicode folding, URL host parsing). The oracle
covers the whole input space, not the seed literals. The fix must also be red-proofed against over-blocking.
Corobix form: oracle `parity` with a user-supplied list of encoders and a decision function.

## 7. Check the documented options before calling it a bug

A round-trip property failed only under the library's documented default and passed with the relevant option on.
Triage rule: before filing, re-test at the current release and with the option the docs name. Proposed report field
`contract_checked` (docs section or option consulted). This is the reason `--latest` exists.

## 8. A finding on a public branch is a disclosure

A harness that fails on unmodified main is itself a disclosure. Third-party write-ups go to the private repo from the
start. Partly enforced by `ops/publish/deny.patterns`; keep the rule in the publish checklist.

## 9. Model the step that fails after it succeeded

Crash injection between completed steps misses "the call applied its effect, then returned an error" (lost reply on a
network file system, fsync error after a full write). Error-cleanup branches are the least tested code in a durability
path. Two harness rules: the atomicity oracle must accept "old state or new state, never a mix" for ambiguous faults,
and a known bug stays in the fuzzer as a narrowly fingerprinted tolerance tied to the finding, never excluded from the
decoder; the fix deletes the tolerance and the fuzzer becomes the regression test.

## 10. Concurrency needs a linearizability oracle

A logical race passed `-race`. Record call and return times and check the history against a sequential model.
Lessons: quarantine known crashers so the soak keeps exploring; hunt the chokepoint, not the call site; the per-PR CI
tier is a real catcher. Corobix form: oracle `linearizable` built on an existing checker library (reuse-first).

## 11. Check that the oracle fired for the reason it claims

A true positive reached through a false path means the oracle still has a blind spot. Before crediting a catch,
re-derive why the oracle fired and write a clean seed that trips it on the intended property alone. A reference decoder
must parse exactly as the production library does. Corobix form: a triage step and a finding field
`fired_for_intended_reason: yes | no | unchecked`.

## 12. Prove the fuzzer is fuzzing

A runner path that silently drops coverage instrumentation looks like a spectacular session: very high execs/sec with
zero new-interesting inputs. Acceptance check for any new runner path: same corpus, same duration, classic vs new,
report both numbers; both sides must show comparable execs/sec and non-zero new-interesting. A target with zero seeds
proves nothing in such a comparison. Corobix form: `crbx-fz selftest` could run the A/B on a bundled planted target.
Related to the planted-defect self-check in section 2 of `docs/spec/module-spec-v1.1-addendum.md`.

## 13. Red-proof the test, not just the code

Every new guard or assertion gets a mutant it must go red against before it is trusted green. Check the test runner's
failure semantics first (a runner that fails a test only on the last command's status swallows earlier assertions;
`t.Error` vs `t.Fatal` in helpers). Rule for engine tests in this repo.

## What was built from this list

- `crbx-fz selftest` now also checks that fuzzing gets coverage feedback (pattern 12): 4 seconds on a branchy function,
  must show new interesting inputs. The unit test covers the blind-run signature (many executions, none new).
- `crbx-fz finding review` stores a person's review in the record (patterns 4, 7, 11): `reach`
  (`default_path`, `non_default_path`, `not_reachable`, `unknown`), `contract_checked`, and whether the oracle fired for the
  intended reason. Optional and additive to `crbx-fz.finding/v1`; only a person sets it; it does not change the gate.
- `crbx-fz check` (the positive-control rule, see `docs/spec/fuzzaudit-mapping.md`).

Still open: the oracles 1, 6, 9, 10 (they need user-supplied pieces and belong to the oracle catalogue in
`docs/spec/module-spec-v1.1-addendum.md` section 3), the "disprove" line in the disclosure checklist of the private
corpus repo (rules 7 and 8 live there), and a sample-based failing-seed lint.
