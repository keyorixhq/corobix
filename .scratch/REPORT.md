# EENG4: parity gate for ENG-RIG-3

## Readings (nobody answered)
- `--entries FILE` is read as the engine's `results.tsv` of `crbx-fz plant --mode seeds --entries` (the "engine's results for the same entries"); `--bash-results DIR` reads `DIR/results.tsv`.
- The real oracle-health output format is only in keyorix, not in this repo (no fixture, no script here). Per the task, that part is STOPPED: the bash side is a neutral `id<TAB>word` file, and the real converter/fixture is left open (see LEFTOVERS). Tested on invented fixtures only.
- Allowlist is `--allow FILE` (`id<TAB>reason`), optional.

## Already on main vs done now
| Design step | State |
|---|---|
| Unified outcome vocabulary + map | on main: `engine/outcome` (outcome.go, outcome_test.go) |
| `plant --mode seeds`, marker/WRONG-MARKER, skip/heavy | on main: `engine/plant/seeds.go`, `skip.go` (+ tests) |
| entries.d read-only adapter | on main: `engine/entries`, `engine/plant/entries.go`, `crbx-fz entries` |
| Parity gate command | done now: `engine/parity`, `crbx-fz parity` |
| Runbook | done now: `docs/runbooks/parity-run.md` |
| Step 4 (runner wrapper) | not done by design (decided after the gate) |

## Changed
`engine/parity/{parity.go,parity_test.go}`, `engine/cmd/crbx-fz/{paritycmd.go,paritycmd_test.go,main.go}`, `engine/README.md` (one row), `engine/INVARIANTS.d/parity-gate-reads-two-files.md`, `docs/runbooks/parity-run.md`.
Table: same / different / only-in-bash / only-in-engine (only non-same rows printed, counts on top); exit 0 clean, 1 difference not allowlisted or stale allowlist row, 2 bad input (unknown word, duplicate id, short row, allowlist row without reason; diagnostics never echo file text).

## Test tails
Red proofs (mutating `Compare`, files in .scratch/red*.txt):
- allowlist ignored: `--- FAIL: TestAllowlistCoversOnlyWhatItNames`, `--- FAIL: TestCleanWhenAllSameOrAllowed`
- stale rows not reported: `--- FAIL: TestStaleAllowRowFails`
- only-in-engine not detected: `--- FAIL: TestAllFourCases`
Green (restored code): `ok engine/parity`, `ok engine/cmd/crbx-fz`, `ok engine/outcome`. Full `go test ./...` (engine/): 26 packages ok, no FAIL/panic (.scratch/all.txt).

## Does NOT verify
Correctness of either run or of the bash-to-neutral converter; detail text, markers, timing; heavy/fuzz/health; that real oracle-health words beyond the nine in `outcome.Table` appear. A clean gate on invented fixtures says nothing about real parity.

## LEFTOVERS
- A real small oracle-health output (about 10 entries: DETECTED, MISSED, SKIP, KNOWN-BLIND) from keyorix, and the converter to the neutral form with a test (TODO-ISSUE, no issue number verified).
- The parity run itself: owner's yes + GATE=ALLOW on pve01.
- BACKLOG ENG-RIG-3 row not edited (reconcile after the run).
EENG4 DONE
