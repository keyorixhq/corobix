# Go Magma gap rows (GO-MAGMA-3)

Rows for the eight bug classes where PR #169 (`experiments/go-magma/`, branch `go-magma-1/manifest`) and GO-MAGMA-2
(`experiments/go-magma/registry-rows/`) are thin. The class quotas were fixed before any search result was recorded:
`QUOTAS.md`. Searches: `SEARCH-LOG.md`. Research and TSV only: nothing was fuzzed, no harness or test was run.

## Files

| file | content |
|---|---|
| `QUOTAS.md` | the eight classes, quotas, usable-row rule, exclusion rule, dedup rule |
| `SEARCH-LOG.md` | every query and source, including the sources not searched |
| `gap-seeds.tsv` | the hand-made input of the builder: ids, fix commit, our class labels (no resolved data) |
| `gap-candidates.tsv` | one row per candidate, the same 28 columns as #169 `candidates.tsv`, in the same order |
| `gap-extra.tsv` | extra columns keyed by `id`: `class_gap`, `oracle_needed`, `oracle_effort`, `duplicate_of`, `fix_year`, `std_row`, `note` |
| `gap-excluded.tsv` | rows that fail a usable-row rule, with the reason (`id`, `ref_ids`, `reason`) |
| `known-keys.tsv` | fix hashes and advisory ids already in #169 and GO-MAGMA-2 (dedup input of the builder) |
| `build_gap_rows.py` | resolves parent, dates, licence, reach marker, compile-only build; writes the three TSVs |
| `verify_gap_rows.py` | the checks listed in its docstring; `--selftest` plants a duplicate id and expects it to fail |

## Putting the three row sets together

`gap-candidates.tsv` has the same header as #169 `candidates.tsv`, so the files concatenate with no column mapping:

```
head -1 experiments/go-magma/gap-rows/gap-candidates.tsv > merged.tsv
tail -n +2 <(git show origin/go-magma-1/manifest:experiments/go-magma/candidates.tsv) >> merged.tsv
tail -n +2 <(git show origin/go-magma-2/registry-rows:experiments/go-magma/registry-rows/candidates-registry.tsv) >> merged.tsv
tail -n +2 experiments/go-magma/gap-rows/gap-candidates.tsv >> merged.tsv
```

(`merge_candidates.py` of GO-MAGMA-2 does the same for its own rows; this directory adds no merger so that no file of another
PR is edited.) Ids cannot collide: #169 uses `GM-nnn` and `GM-Xnn`, GO-MAGMA-2 uses `GMR-…`, these rows use `GG-nnn`; `verify_gap_rows.py`
checks that no id, fix commit or advisory id of a row here appears in the other two sets.

Use `status` to pick rows: `feasible`, `feasible-modinit` and `feasible-toolchain` are usable; `reserve` is usable but over the
class cap of 10; `excluded` and `infeasible-build` are not (see `gap-excluded.tsv`). `feasible-toolchain` marks the `std` rows,
which cannot be built here and are counted as usable as in #169. `split` is `-`: the split assignment of #169 is not applied
here, a merged manifest should run #169's `assign()` over the merged file.

Columns that carry the same meaning as in #169 are filled the same way: `fix_commit` and `vulnerable_parent` are full hashes
(`fix^1`, so for a merge fix the first parent), `reach_marker` is `file:line` in vulnerable-parent coordinates, `visibility` is
`undecided` for every row, `fix_on_branch` is `yes:<branch>` or `yes:tag-<tag>` (a released version, for a backport commit).

## Class mapping to #169's vocabulary

No new value was added to #169's `class` or `oracle` vocabulary. The eight gap classes live only in `gap-extra.tsv`
(`class_gap`); the #169 `class` and `oracle` columns carry the nearest existing value:

| class_gap | name | `class` (#169) | `oracle` (#169) | `oracle_needed` |
|---|---|---|---|---|
| 1 | round-trip / idempotence / normalisation | logic | property | `round-trip` |
| 2 | differential | differential | differential | `differential` |
| 3 | crypto logic, test vector | logic | property | `test-vector` |
| 4 | injection sinks | logic | property | `property` |
| 5 | races / atomicity | race | property | `property` |
| 6 | arithmetic overflow / conversion | arith | property | `property` |
| 7 | time / expiry / replay | logic | property | `property` |
| 8 | fail-open / error mapping | logic | property | `property` |

`oracle_needed` names the check a harness has to implement (`crash` is allowed but no row needs it). `oracle_effort` is
`S` (up to 2 person-hours), `M` (up to 8), `L` (up to 16); it is an estimate from the fix diff and the public API at the
parent, nothing was run to measure it. `stratum` is `concurrency` for class 5 and `input` for the rest, as in #169.

## Rebuild and verify

```
python3 experiments/go-magma/gap-rows/build_gap_rows.py --cache <cache-dir> --scratch <scratch-dir>
python3 experiments/go-magma/gap-rows/verify_gap_rows.py --cache <cache-dir>
python3 experiments/go-magma/gap-rows/verify_gap_rows.py --selftest --cache <cache-dir>
```

The builder needs network access to the public repositories and runs only `git`, `go mod init/tidy -e`, `go build` and
`go vet` (compile-only, `CGO_ENABLED=0`, `GOTOOLCHAIN=local`) in scratch copies of the vulnerable parents. It never runs
`go generate`, tests or scripts of those trees. `build.log` (not committed) records what it did.

## Data hygiene

Identifiers only: ids, URLs, commit hashes, file paths, class labels in our words. No crash bytes, no exploit input, no text
copied from advisories. The fuzz-corpus registry is not a source. No issue, comment or contact with a third party was made.
