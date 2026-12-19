# Go Magma: registry-derived rows

Private. Rows for the Go Magma manifest that come from our own fuzz registry (`keyorixhq/fuzz-corpus`, read-only)
instead of from public advisories. This directory is separate from PR #169 (`experiments/go-magma/`) and does not
edit any of its files. Selection rules: `SELECTION-REGISTRY.md` (committed before any row).

It holds identifiers only: registry ids, URLs, commit hashes, paths, sha256 and class labels in our words. No crash
input, input content, private advisory text or reporter correspondence is stored here.

## Files

| file | content |
|---|---|
| `SELECTION-REGISTRY.md` | rules, eligibility, what never becomes a row |
| `registry-seeds.tsv` | the 25 seeds the builder starts from |
| `build_registry_rows.py` | resolves parents, licences, reach markers, release tags, duplicates, compile-only builds |
| `candidates-registry.tsv` | 25 rows, same 28 columns in the same order as #169's `candidates.tsv` |
| `registry-extra.tsv` | columns that #169 does not have, keyed by row `id` |
| `dashdiag-status.tsv` | status of every DashDiag record considered (fixed, partial, no fix) |
| `negative-controls.tsv`, `build_negative_controls.py` | inputs that look like findings but are not defects |
| `verify_registry_rows.py` | checks, with `--selftest` and a red proof |
| `merge_candidates.py` | concatenates with #169 and recomputes class cap and split |

## Concatenating with #169's `candidates.tsv`

Row ids are `GMR-A01..A14` (source A, upstream) and `GMR-B01..B11` (source B, DashDiag); #169's ids are `GM-...`, so
there is no id clash. Columns match one to one: `candidates-registry.tsv` has exactly the header of #169's
`candidates.tsv` (`verify_registry_rows.py` fails when it does not). To merge:

    python3 -I merge_candidates.py --go-magma <dir with #169 candidates.tsv and build_candidates.py> --out merged.tsv

What the merge does and does not do:

- Rows are appended; `split` is cleared and recomputed with #169's own `assign` (imported from its builder), so the
  class cap (40 percent of the input stratum) and the 40/60 dev/held-out split by id hash stay #169's rules.
- Our rows have `found_by=corobix`. The summary prints class counts with and without them (circularity).
- Rows with status `duplicate` stay in the file and are never counted. None of the 25 is a duplicate today.
- #169 rows parked as `reserve` for the class cap are given back to the pool before re-assigning (`--keep-reserve`
  turns that off). The builder does not keep their former `feasible-*` status, so they come back as `feasible`.
- `registry-extra.tsv` is not merged; join it on `id` when you need eligibility, tag, entry point or notes.

## If #169's schema changes in review

- Column added, removed or renamed in `candidates.tsv`: the header check in `merge_candidates.py` and
  `verify_registry_rows.py` fails on purpose. Fix by editing the column list in `build_registry_rows.py` (one `COLS`
  list and the places that fill the column), rerun it with the command in the file header, then rerun the verifier.
  `registry-extra.tsv` is unaffected unless the new column duplicates one of its columns.
- Value vocabulary changed (for example class names or status words): edit the mapping in `registry-seeds.tsv` for
  `class` and rerun; the extra file keeps our original labels in `registry_class`.
- Selection rule changed (cutoff date, class cap, split seed): nothing here encodes them except the post-cutoff flag
  (fix date on or after 2026-07-01) in the builder and the verifier; the cap and split come from #169's code.
- #169 merged with a different file location: pass the new directory to `--go-magma`.

## Eligibility for publication

`public-eligible` only when the fix is in a released tag (module-aware: nested modules use their own prefix) or the
project has no releases and the fix is on the default branch, public evidence exists, and the maintainer did not ask
for a hold. Otherwise `not-eligible` with a reason from a fixed list. Every row has `visibility=undecided`; this
directory decides nothing about publishing.

## Checking

    python3 -I verify_registry_rows.py --registry <fuzz-corpus clone> --cache <bare clones> --p169 <candidates.tsv>
    python3 -I verify_registry_rows.py --registry <fuzz-corpus clone> --cache <bare clones> --selftest

The verifier reads files and git only. It fails when a committed file equals a registry crasher by sha256, contains
its bytes, holds a long hex or base64 blob, or names a registry id that is not a row, control or status entry.
`--never-rows FILE` (a file outside the repository) lists ids that must not appear anywhere.

## Licences

Row metadata is ours. Upstream code is not copied; licences of the upstream projects are recorded per row (MIT,
BSD-2-Clause, MPL-2.0). Redistributing upstream source or fix diffs is a separate decision under each licence.
