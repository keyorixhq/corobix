# Sagax-era documents (archived 2026-12-06)

These were local-only files on the founder's laptop (no git history). They are kept here as written, with the old names, so nothing is lost. Current names: the Go fuzzing engine "Sagax" is now **corobix / crbx-fz**; code lives in `keyorixhq/corobix` (public). Do not rename the text in these files.

Two different projects were both called "Sagax". Do not mix them up:

| Directory | What it is | State |
|---|---|---|
| `fuzz-engine-v0.1/` | README, `PREREG.md` (pre-registered success rule) and `RESULTS.md` of the Go fuzzing engine v0.1 | The rule was not met on the first run (3 of 5 libraries; 4 of 5 after fixes, which does not count). Code backup: `keyorixhq/sagax-fuzz-archive` (private). To be integrated into corobix as `engine/`. |
| `fuzz-engine-design/` | `DESIGN.md`, design draft of 2026-11-06 | Source for the engine integration; superseded in part by `docs/2026-11-17-ai-guided-security-review-architecture.md` and the project docs `2026-12-06-sagax-fuzz-cgofuzz-integration-into-corobix-design` / `...-crbx-fz-naming-ids-isolation-decisions`. |
| `reachability-index-shelved/` | A different, shelved project: a reachability index for adversarial security review of Go services (README, ARCHITECTURE, COMMANDS, DECISIONS, EXPERIMENT, ROADMAP, ADDENDUM) | Shelved. Its lessons are already summarised in `docs/lessons-from-sagax-review.md`. |
| `research/` | `NAME-AND-LANDSCAPE.md` (name check and landscape, 2026-11-06; name search finished), `RECALL-BENCHMARK.md` and `benchmark.json` (the original, with a note that mentions private notes) | The cleaned public copy of the benchmark is `bench/recall/` in the public corobix. |
| `fuzzaudit/` | `CWE-COVERAGE.md`, `DISCLOSURE-LIFECYCLE-DESIGN.md` from the one-commit `fuzzaudit` prototype | Prototype is not carried over; ideas to mine. Code backup: `keyorixhq/fuzzaudit-archive` (private). |

Not archived here: `sagax-private/` (a note and a verification script about a BurntSushi/toml bug; unfixed findings belong in the private `fuzz-corpus` registry, where it is already KFZ-2026-161) and `sagax-scratch*` (benchmark logs, 17 MB).
