# One core, several adapters: how the engine reaches any library, dashdiag and keyorix
Status: design note, 2026-12-16, with the owner's decisions of the same day (section 7). Nothing here is implemented. Labels: **observed** (seen in the sessions of 2026-12-16, with the PRs named), **measured** (a number in `experiments/ai-harness-*`), **guess** (not measured).

## 1. The question
The goal is an AI system that takes a library, builds a fuzzing setup for it and finds defects. Why does the engine not simply do all of it, and why do the targets of keyorix still need hand-built oracles?

## 2. What was observed on 2026-12-16
- **observed**: `internal/fuzzutil/hostile` (the hostile-backend harness of keyorix) fitted the clients that talk to a hostile backend (rotation executors, siem, the CLI against a hostile server). It did not fit the inbound targets: SCIM, the MFA state changes, the MFA reset flow and the licence install path each needed their own model of the state and their own oracle (keyorix PRs on `fuzz/scim-mfa-license-gaps`, `fuzz/mfa-state-change-hostile`, `fuzz/mfa-reset-flow-hostile`, `fuzz/license-cli-path-hostile`).
- **observed**: most of the time on every target went into the oracle, not into the search. Five oracle bugs (false alarms) were found by the fuzzer itself on the gcpsa and MFA targets: JSON field names read case-sensitively where `encoding/json` is case-insensitive, a nameless key not counted against a cap the code counts it against, and similar. A strict oracle that is wrong reports its own strictness as a defect.
- **observed**: the real findings were small (trailing bytes after a JSON body, empty licence installed, non-atomic write). No secret was exposed by any of them.
- **measured** (AI-HARNESS-5, held out): harnesses with oracles written by a model killed 11 of 20 planted defects (AI-4, tuned on mutants) and 0 of 16 (AI-3, first attempt). A model alone does not yet write a trustworthy oracle.

## 3. Principle: the AI proposes, the engine verifies
The engine has no model client, no key and no network (`ops/aiharness` guards this by a test). That is a choice, not a limit: it keeps the thing that decides "this harness is good" independent of the thing that wrote it. The engine already measures a harness without trusting its author: `crbx-fz health` (control run, mutated copies, survivor classes), `crbx-fz plant` (held-out planted defects), `crbx-fz vdiff` (two versions of a module). The model lives in `ops/` and is one command among others.
So "any library" is reached by **generation plus verification**, not by a bigger universal harness: the more general the claim, the more weight must sit on the verifier.

## 4. What is universal (the core) and what is not (adapters)
| Part | Universal? | Where |
|---|---|---|
| Loop: input, oracle, Known entry, red proof of the oracle | yes | engine, `hostile` rules O1-O9 |
| Generic oracles: no panic, bounded work (time, allocation, requests, retries), no leak of a canary, no crash bytes in records | yes | core |
| Differential and round-trip oracles | yes, for libraries | `vdiff`, `fdiff`/focus, round-trip targets |
| Measurement of a harness: health, plant, survivor classes | yes | engine |
| How to drive the code and what a correct state is | **no**, per domain | adapters |

Adapters seen so far (observed): (1) outbound client against a hostile backend; (2) inbound handler with a state model; (3) hostile file system (symlink, FIFO, partial write, dangling link); (4) parser over bytes. A fifth, needed for dashdiag, is a hostile system view (`/proc`-style files and command output); it is a variant of (3) and (4), not a new idea (**guess**).

## 5. Where the AI sits
1. Choose the adapter for a function from its signature and context (extends the oracle selector of `discover`, PR #62).
2. Write the model oracle for that adapter (the part that costs most, see section 2).
3. **Gate**: the harness is accepted only if it builds, passes `health` at or above a threshold, and catches the planted defects on a held-out set (`plant`). A harness that fails the gate is reported as "not worth a harness", which is a valid result (the controls of the first experiment in `ai-harness-generation.md` section 4 test exactly this).
Everything the model writes is untrusted code: compile-only on the Mac, run only in an isolated zone.

## 6. What this changes in the backlog (nothing new is built by this note)
- ENG-AIH first experiment stays as designed; its success table should be reported **per adapter**, so we learn which adapters the model can do (**guess**: outbound client and parser first, stateful inbound later).
- Adapters (1) to (4) already exist as hand-written examples in keyorix; they become the few-shot material and the red-proof templates for the generator. Moving the reusable parts of `hostile` out of keyorix into the engine or a small shared module is a separate step, only after the first experiment says which adapters are worth generating.
- dashdiag and external libraries use the same core. For libraries the differential oracles come first (`vdiff`), because they need no model of the state.

## 7. Decisions of the owner (2026-12-16)
1. **Scope of the proof of concept: Go, with cgo.** Not other languages for now. The whole development stack is Go, so the proof of concept is built and measured where the toolchain and the people are. cgo is in scope; what the engine does today is in `engine/README.md` (`quick --asan`: the Go fuzzer sees only the Go side of a cgo package, so such targets are rebuilt with `go test -asan` and a C memory error is reported as `c-sanitizer`; it refuses instead of silently falling back where the platform has no ASan).
2. **Extensibility is a requirement of the architecture, not a feature of the proof of concept.** C and Java may come later; the design must not make them expensive. Section 8.

## 8. Keeping the door open for other languages
**Observed today**: the Go toolchain is started by about ten engine packages (`run`, `vdiff`, `vdiffplan`, `plant`, `confirm`, `harness`, `sast`, `changed`, `selftest` and `cmd`, found by `exec.Command` in non-test files). There is no single place that says "this part is Go". That is fine for a proof of concept, but it is the thing to fix before a second language, and cheap to fix **now** by not adding more such call sites.
**What is already language-neutral (observed)**: the record formats (telemetry schema 1, the `export-features` rows, the triage and outcome vocabularies, the Known/finding vocabulary), the SAST import (SARIF, `engine/sarif`), the registry rule "never crash bytes", the gate and rig tooling, the AI side in `ops/` (it only sees a signature, types and doc comments and returns text).
**What is language-specific and would sit behind a seam** (the list is the work for a second language, not a design to build now):
1. Target discovery and signatures (`discover`, `target`): what is a fuzzable function, how are its types described.
2. Build and run of one fuzz target: command line, time budget, coverage, how a crash is reported and replayed.
3. Replay and minimisation of an input on a build (also used by `vdiff` with two versions).
4. Patching for `health` and `plant` (copies with a defect): the patches are textual, the "does it still build" check is not.
5. Sanitizer and memory modes (`--asan` today).
6. Package and dependency model for `vdiff-plan` (Go modules today).
A language would implement one small interface for items 1 to 6 and reuse everything else. The candidates are the usual ones for the target language: libFuzzer or AFL++ with sanitizers for C and C++, Jazzer for Java (**guess**, not evaluated here).
**Rules to follow from now on, at no cost**: (a) a new engine feature does not call the Go toolchain directly, it goes through the existing run/build helper of its package or a new shared one; (b) records and reports never contain a Go-only notion without a neutral name (package path is an example to watch); (c) the AI side keeps the adapter name and the language as explicit fields of a plan, so a second language is a new value, not a new format.
**Not decided here**: when the seam is extracted (recommendation: when the first C or Java target is actually wanted, not before; the three rules above keep that move small).

3. **Recommendations accepted** (owner, 2026-12-16 21:28): the shared parts of `hostile` move out of keyorix **after** the first ENG-AIH experiment, not before; the language seam of section 8 is extracted when the first C or Java target is wanted, until then the three rules of section 8 apply; the first experiment reports its success table per adapter.

## 9. Still open for the owner
1. Which model, spend limit and isolated zone for the first experiment (not decided; the experiment does not start without it).
