# Mutation campaign tooling (2026-09), kept as a reference for a future `gomu` module

Status: archived reference, NOT wired into the engine, not tested here. Copied unchanged from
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

Known limits before reuse:
- Absolute paths (`/home/andrei/mut-work/...`) and host names are hard-coded in every script; parametrise first.
- Test-cache growth was about 10 GB per hour on the build rig; a cache janitor was needed (disk filled once).
- Text-level mutation has no type check: 16 of 836 mutants failed to build and are excluded from the rate.
- Timeouts depend on machine load; use the two-pass rule above.

Why it is here: the `gomu` item in `docs/2026-11-18-mutation-testing-resumable-runs-backlog-mutd.md` and the
module design (`docs/archive/2026-12-06-sagax-era/fuzz-engine-design/DESIGN.md`, oracle "surviving-mutant fuzzing")
need a starting point and the lessons above. The reuse-first decision (use `gomu`, not write another mutator) still
stands; these scripts are the working example of the staged, resumable run around it.
