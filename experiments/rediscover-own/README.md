# rediscover-own: benchmark set of our own fixed first-party defects

Private (keyorixhq/corobix-private). Set + recipe only: no fuzz, health or mutation run,
no harness executed, no model call. Protocol: `PROTOCOL.md` (pre-registered, draft).

| file | purpose |
|---|---|
| `build_set.py` | reads the registry, selects, resolves fix PR -> merge commit -> parent, checks feasibility, writes `set.tsv`, `excluded.tsv`; with `--build` also runs `go build ./...` per vulnerable parent and a `go test -c` compile of the harness (compile + link only, nothing is executed) |
| `prs.json` | merge commit of each fix PR (from `kgh pr view`; gh cannot run inside the sandbox). Hashes are re-verified against the clones |
| `build.json` | cache of build / harness-compile results per parent and per row |
| `set.tsv` | one row per selected record: status, reason, hashes, harness, oracle, `reach_marker` |
| `excluded.tsv` | first-party active records not selected, with the reason |
| `pin.sh <id>` | checks out the vulnerable commit into a scratch dir and prints the hash |
| `pin-verified.txt` | `pin.sh` output for all 18 feasible rows |
| `marker_hit.py` | parses a Go coverprofile and says whether a `reach_marker` was hit (self-test only so far) |

Only ids, classes, dates, hashes, PR numbers, file paths and line numbers are stored: no
registry prose, no crash bytes, no reproducer contents.

## Re-run

    kclone keyorix keyorix-ro; kclone fuzz-corpus; kclone keyorix-sdks      # read-only inputs
    python3 -I build_set.py --registry <fuzz-corpus>/registry/findings --keyorix <keyorix-ro> --sdks <keyorix-sdks>
    python3 -I build_set.py ... --build --pins <ws>/tmp/pins                # slow: ~20 parents, compile only
    ./pin.sh KFZ-2026-103                                                    # needs REDISCOVER_KEYORIX / REDISCOVER_PINS or ./keyorix-ro, ./tmp/pins

Inputs used: fuzz-corpus `3e51dad0028116dfb81e427d4fe6dfa89c1e7d47`, keyorix
`7b02ddef064407b794c6811ca01934b402b566bc`. If a registry record gains a fix PR, add its
merge commit to `prs.json` first.

## Result (2026-12-19)

Registry now has 240 records (the brief's 170 is out of date): first-party and active = 86
(source fuzz 29, differential 8, review 13, dast 2, empty 34; 54 with `fix_prs`, 58 with
`dates.fixed`, 17 with `crashers`, all 86 with `repro`). Selected (fuzz or differential,
merged fix PR) = 34; excluded = 52 (49 other source, 3 without a merged fix PR: KFZ-2026-060,
-097, -115). Status of the 34: **18 feasible**, 13 needs-harness-rebuild, 3 infeasible.
Of the 18, 11 can separate search engines (9 fuzz targets, 2 differential tests); 7 are
fixed regression tests.

Feasible means: the fix PR resolves, the parent commit builds with `go build ./...`
(cli module separately), the harness named in the record exists at the parent or is copied
unchanged from the fix commit and compiles at the parent (`go test -c`), and the class has
an observable oracle (column `oracle`). It does NOT mean the harness has been seen to fail
at the vulnerable commit: that is the first server-day check.

## Rows that need a harness rebuild before they can run (13)

Copy-in does not compile at the vulnerable commit because the fix added production hooks
or helpers the harness uses (error line in `reason`): KFZ-2026-047, -050 (k8ssync helper),
-094 (encryption recovery method), -096 (encryption fault hook), -098, -099, -105
(connect helpers), -100 (needs a module, porcupine, not in go.mod at the parent), -102
(faultops depends on a package added later).
Harness not in the repo at either commit, only in the private corpus or not named in the
record: KFZ-2026-067, -104, -121, -124 (`fix_added_test_funcs` lists the tests the fix PR
added, as a starting point). Rebuilding means porting the harness to the old API, which
changes the harness: such rows are a different experiment from the 18 and are not mixed in
without an amendment.

Infeasible (3): KFZ-2026-057, -058, -059 (Python/Java/Node SDK differentials in
keyorix-sdks, not a Go module, no Go oracle).

## Caveats (not done / limits)

- `pin.sh` ran in archive mode here (the sandbox cannot create `.git/config`, so no
  `git worktree`): the printed hash is the pinned commit read back from `.pinned` and the
  tree hash is taken from the source clone. On the server `pin.sh` uses `git worktree add`
  and prints a real `git rev-parse HEAD`.
- Parent = first parent of the fix PR's merge commit. For rows with two fix PRs (KFZ-2026-101)
  the earlier PR's parent is used.
- `reach_marker` is a heuristic from the diff (first non-import hunk in the package the
  record names). Rows with `marker_conf=shared-pr` (044, 045, 046, 048, 107, 108, 122)
  share a fix PR with siblings and the marker may belong to a sibling defect.
- `harness_kind=fixed-test` rows have a deterministic oracle; they say nothing about
  fuzz engines.
- Oracle classification by class name is a table in `build_set.py` (`ORACLES`); it was not
  validated by running anything.
- Postgres is needed at run time for the differential rows (063, 065, and 064's pagination test).
- Not done: any run, any server work, any model call; no instrumentation of the vulnerable
  trees; the cost table (needs the server price, `DECIDED BY ANDREI`).
