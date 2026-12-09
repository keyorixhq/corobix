# fuzzaudit to Corobix: what to take, what is already covered

Status: draft, private (corobix-private). Source: `~/proj/fuzzaudit/` (5.2k lines of Go, phase 1: `init`, `check`, `run`; no
public release, license "TBD") and its two design docs, already archived in `docs/archive/2026-12-06-sagax-era/fuzzaudit/`
(`CWE-COVERAGE.md`, `DISCLOSURE-LIFECYCLE-DESIGN.md`). fuzzaudit is the older, hand-harness workflow: the human reads the
dependency and writes the oracle; the tool enforces discipline around it. Corobix generates harnesses. The two meet at the
rules, not the code. Not checked here: whether fuzzaudit's tests pass today.

| fuzzaudit piece | Corobix equivalent today | Proposal |
|---|---|---|
| Rule: every `Fuzz*` has a paired `TestPositiveControl_<Name>` or `Test<Name>_PoC_*` (AST check, `internal/lint/astcheck.go`, one flat package) | Generated harnesses: planted-defect self-check is specified (`module-spec-v1.1-addendum.md` section 2); `selftest` exists for the engine | Port the pairing check as `crbx-fz check DIR` for hand-written harnesses (the cgo kit, user-supplied oracles). The source is 149 lines plus its test; AST, not regex. Needs the license decision first (own code, so only a statement). |
| `init`: scaffold a harness wired to a shared safety-oracle package, `--dir` mandatory, never guesses where to write | `harness` command generates into a directory | Nothing to take; keep "never guess where to write" as a rule. |
| `run`: refuses to run when `check` fails unless `--skip-check`, which is loudly logged | `quick` runs generated harnesses directly | For hand-written harnesses only: same refusal, same loud skip flag. |
| Oracles `FuzzGuard` (timeout) and `FuzzAssertBoundedAllocation` (allocation) | Engine guard (`harness/guard.go.txt`): timeout, measured cost, `confirm` | Already covered: `guard.go.txt` bounds heap, allocation per call and cost growth under repetition (read from its header, not re-tested here). No port. |
| CWE-699 coverage map: what a fuzzer can and cannot find | `docs/archive/.../CWE-COVERAGE.md` | Reuse as the "Honest limits" page (design section 6.4): direct for resource and exception handling; partial for injection, numeric, crypto, state; out of scope for authn/authz, business logic, randomness. Needs a refresh against the current oracle list before publishing. |
| Disclosure lifecycle (`disclose`, `followup`, `escalate`, `patch`): drafts only, no send path, self-hosted, reminders by the user's own timer | `fz.py disclosure-draft` and registry rules 7 and 8 in the private corpus repo (drafting aid, never auto-send) | Same two constraints already hold. Missing pieces are follow-up tracking (deadline, state) and escalate/patch steps; those are registry fields and a `fz.py` report, not a new tool. Not proposed for the engine. |
| Deferred in fuzzaudit: hardcoded-failing-seed lint, exact-version resolution from go.mod, `--control poc` variant, companion Skill | `--newer`, `--latest` and `--against` cover versions | The failing-seed lint is worth keeping on the list: a seed that already crashes the unmodified target makes every run red for the wrong reason (catch pattern 11). |

Decision needed (for Andrei): whether `crbx-fz check` for hand-written harnesses is wanted at all, since the product
direction is generated harnesses. If not wanted, fuzzaudit stays an archive and only its rule (positive control per
target) is kept in the spec.
