# Mutation campaign tooling (2026-09), kept as a reference for a future `gomu` module

Status: reference tooling, NOT wired into the engine. Copied from
`fuzz-archive/2026-09-19-mutation/tooling/` (scripts only; the manifest and result CSVs stay in the archive because
they name product files and lines).

What it did: 836 text-level mutants over a Go repo (6 operators: comparison-flip, negate-condition, drop-err-guard,
off-by-one, bool-return-to-constant-true/false; see `mutate.py`), each applied through `go build -overlay` (no working-tree edits),
run in three stages: unit tests, seed corpus of the covering fuzz targets, timed fuzz. A second pass re-ran every
survivor, timeout and error on a quieter machine (`triage_reverify.py`); 25 of 221 changed category, so single-run
timeouts must not be counted as kills.

Result of that campaign (private summary): 773 of 820 applicable mutants detected, test efficacy 94.3%.
Three later experiments to improve fuzzing with mutation feedback were dropped under a frozen 20-point bar.

Files:
- `mutate.py`: classify lines and produce a mutated file; pure text, deliberately simple and auditable.
- `gen_manifest.py`: build the list of (file, line, operator, package, covering fuzz targets).
- `run_mutant.sh`: one mutant through one stage via overlay; prints KILLED / SURVIVED / TIMEOUT / BUILD_FAIL / NOT_APPLICABLE.
- `process_one.py`: resumable driver for one mutant (done-marker plus result row).
- `triage_reverify.py`: re-run non-kill outcomes, record flips.

Changes against the archived originals (2026-12-09): no hard-coded paths or hosts (see Use); `driver.sh` is a new
small rewrite because the original driver was not kept; `run_mutant.sh` works without GNU `timeout` (macOS), because
the original silently reported every mutant as KILLED there. Checked on a toy module: KILLED, SURVIVED, TIMEOUT and
NOT_APPLICABLE came out right; BUILD_FAIL and the fuzz stages (2 and 3) were not exercised; `triage_reverify.py`
(remote rig over ssh) was only syntax-checked.

Use (all paths come from the environment, defaults in brackets):
- `MUT_HOME` [directory of the scripts]: where the scripts live and where work, results and the Go cache go.
- `GO` [`go`], `GOCACHE` [`$MUT_HOME/gocache`]: Go binary and build cache.
- `MUT_REMOTE_USER` [`$USER`], `MUT_REMOTE_HOME` [`~/mut-work`]: only for `triage_reverify.py` on a remote rig.
- One run: `gen_manifest.py` writes the manifest, then `driver.sh REPO BASE_DIR MANIFEST RESULTS_DIR [K]` runs K mutants
  at a time and can be restarted (done-markers). Rows land in `RESULTS_DIR/rows/*.csv`.
- Output of `run_mutant.sh` for stage 1: `KILLED` (tests failed), `SURVIVED`, `TIMEOUT`, `BUILD_FAIL`, `NOT_APPLICABLE`.

Known limits before reuse:
- Test-cache growth was about 10 GB per hour on the build rig; a cache janitor was needed (disk filled once).
- Text-level mutation has no type check: 16 of 836 mutants failed to build and are excluded from the rate.
- Timeouts depend on machine load; use the two-pass rule above.

Why it is here: the `gomu` item in `docs/2026-11-18-mutation-testing-resumable-runs-backlog-mutd.md` and the
module design (`docs/archive/2026-12-06-sagax-era/fuzz-engine-design/DESIGN.md`, oracle "surviving-mutant fuzzing")
need a starting point and the lessons above. The reuse-first decision (use `gomu`, not write another mutator) still
stands; these scripts are the working example of the staged, resumable run around it.
