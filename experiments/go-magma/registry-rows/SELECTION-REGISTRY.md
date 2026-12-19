# Go Magma: registry-derived rows, selection rules (fixed before any row is written)

These rules are committed before `candidates-registry.tsv`, `registry-extra.tsv` and `negative-controls.tsv`
exist. They extend `../SELECTION.md` of PR #169 (branch `go-magma-1/manifest`); they do not change it.
A later change to a rule needs its own commit with the reason, and every row it moves is listed in that
commit message.

The registry is `keyorixhq/fuzz-corpus` (`registry/findings/KFZ-*.json`), read-only for this work. Rows
here come from three sources:

| source | what | goes to |
|---|---|---|
| A | defects we found in third-party Go libraries that the maintainers fixed | `candidates-registry.tsv` (source `registry-upstream`) |
| B | fixed defects of DashDiag (our own public tool) | `candidates-registry.tsv` (source `registry-dashdiag`) |
| C | false-positive records, as negative controls | `negative-controls.tsv` (not manifest rows) |

## What is in scope

**A (upstream).** A registry record is a candidate only when all of these hold:

1. `scope` is `upstream` and `disposition` is `active` (records marked `not-reportable` or `duplicate`
   are not candidates).
2. `dates.fixed` is set, and the fix is a commit in the public repository of the module (resolved with
   git, see "Resolving a row").
3. Public proof exists: a public advisory (GHSA with visibility `public`, GO id, CVE), a public issue, or
   a public pull request that names the defect (`public_proof`, `advisory[].visibility == "public"`).
4. The record is not one of the registry records the brief for this session marks as never-a-row (local
   only findings). These and every record without public proof or without a fix are only counted in
   `README.md`; their ids and details are not written anywhere in this directory.

**B (DashDiag).** Records whose `module` contains `dashdiag`. A row needs a fix that is verified from the
git history of `keyorixhq/dashdiag`: the fix commit changes the code the record names. The registry state
alone is not enough. A record whose fix state is not known is looked up in the public history; the result
is `fixed` (row), `not-fixed` or `unknown` (listed by id and registry state in `dashdiag-status.tsv`, no
exploit detail, no row).

**C (controls).** DashDiag records with `disposition == false-positive` (registry classes
`false-positive`, `oracle-too-strict`, ...). The list is re-derived from the registry by
`verify_registry_rows.py`, not trusted from the brief.

Keyorix (first-party) false-positive records are not in scope here: Keyorix is not a Go Magma target and
its records name internal harnesses.

## Eligibility for a later public export

Every row gets `visibility=undecided`. Nothing here is published; a later export session decides what
is published, and publishing always needs Andrei's explicit yes. For orientation each row also gets an
`eligibility` of `public-eligible` or `not-eligible` in `registry-extra.tsv` (Andrei, 2026-12-19: there
is no delay period). `public-eligible` needs all three:

1. **Released fix.** The fix commit is contained in a released, tagged version
   (`git tag --contains <fix>` is not empty, the tag looks like a release version), or the project has no
   releases at all and the fix is on the default branch.
2. **Public evidence.** A public advisory, issue or pull request (rule 3 above).
3. **No hold.** The maintainer did not ask for a hold (`hold_requested=no`, from the registry record's
   notes and channel; `unknown` is treated as `not-eligible`).

Anything else is `not-eligible` and `eligibility_reason` says why (`no-release-yet`, `hold-requested`,
`no-public-evidence`, `fix-unresolved`).

## Class labels

`../SELECTION.md` defines the class set: `panic`, `resource`, `arith`, `differential`, `logic`, `leak`,
`deadlock`, `race`, `other`. No class is added. Registry classes map as follows (the registry class stays
in `registry-extra.tsv` as `registry_class`):

| registry class (examples) | manifest class | oracle |
|---|---|---|
| `panic-*`, `panic-parser`, `panic-nil-deref`, `panic-index-slice-out-of-range`, `panic-malicious-server` | `panic` | `panic` |
| `dos-memory*`, `memory-amplification`, `unbounded-prealloc`, `unbounded-recursion`, `quadratic-allocation`, `unbounded-retry-loop` | `resource` | `oom` (allocation or recursion bound) or `timeout` |
| `algorithmic-complexity` | `resource` | `timeout` |
| `arithmetic-overflow`, `width-mismatch` | `arith` | `property` |
| `parser-differential`, `matcher-differential`, `logic-differential`, `differential` | `differential` | `differential` |
| `roundtrip-*`, `codec-asymmetry`, `layout-property-violation` | `logic` (stated property: encode then decode returns the input) | `property` |
| `validation-gap`, `functional-bug`, `fail-open*`, `terminal-escape-injection`, `replay-false-ok` | `logic` (wrong accept/reject, missing check, stated property) | `property` |
| anything else | `other`, and the reason is written into `registry-extra.tsv` | `property` |

A row whose real behaviour differs from the registry class gets the label of the behaviour at the fix
(the fix diff decides) and `registry_class` keeps the registry word. The class cap of `../SELECTION.md`
(40 percent of the feasible input rows) is not applied in this directory. It is recomputed over the
whole list when the files are concatenated (see `README.md`).

## Several registry records fixed by one commit

Distinct registry records can be fixed by one upstream commit. Each record stays its own row (different
defect, different oracle, different harness), the rows share `fix_commit` and `vulnerable_parent`, and
`registry-extra.tsv` lists the siblings in `shares_fix_with`. This differs from `../SELECTION.md`, where
the same fix as another row is a `duplicate`; there the second row would be the same defect, here it is
not. Reports count both rows and also the number of distinct fix commits. A fix commit shared with a #169
row is a duplicate (next section).

## found_by, source, visibility, stratum

- `found_by` is `corobix` for every registry row (our own engine, harnesses and sessions). The
  `registry-extra.tsv` column `our_target` names the fuzz target or harness path that found it.
- `source` is `registry-upstream` (A) or `registry-dashdiag` (B).
- `visibility` is `undecided` for every row (see above).
- `oss_fuzz_project` is `yes` only when a project directory of google/oss-fuzz carries the repository's
  name and its `project.yaml` names the repository as `main_repo`. This was checked by project directory
  name only: the `main_repo` of directories with other names was not read.
- `stratum` is `input` and `trigger` is `input`: the registry has no schedule-triggered upstream defect.

## Duplicates with PR #169

A registry row duplicates a #169 row when either holds:

1. The row shares an advisory id (GHSA, GO, CVE) or an issue/PR reference with a #169 `ref_ids` entry, or
2. The row's fix commit equals a #169 `fix_commit` (full hash, or the same upstream PR merge).

Detection is done by `verify_registry_rows.py` (it reads #169's `candidates.tsv` from a path given on the
command line, or from `git show origin/go-magma-1/manifest:...`). A duplicate keeps its row, gets
`duplicate_of=GM-xxx` in `registry-extra.tsv` and `status=duplicate` in the row file, and is **not**
counted in any total, class count or split. #169's own list of registry ids (`own-upstream-ids.tsv`)
is a join list by KFZ id, not a duplicate source: it names records, not rows.

## Circularity note (read before using the results)

These defects were found by our own engine, harnesses and sessions. A fuzzer or harness generator that
re-finds them is measured on **regression and recall on our own finds**. It is not independent evidence
of discovery power, because the targets, oracles and input shapes that found them were ours, and the
fix shows up in our own regression seeds. Every analysis that includes these rows therefore reports two
numbers: with the registry rows and without them (rows with `found_by=corobix` removed). The same holds
for the negative controls: they measure how an arm behaves against oracle mistakes we already corrected.

## Resolving a row

- The fix commit and the vulnerable parent come from git history of the public repository, from the
  public PR or advisory the registry names. `fix_commit` is the commit on the default branch that landed
  the fix; `vulnerable_parent` is `git rev-parse <fix>^1`. Anything that cannot be resolved without
  guessing is written `unresolved`, with the reason in `registry-extra.tsv`.
- `reach_marker` is derived from the fix diff (first changed non-test `.go` line in parent
  coordinates), as in #169's builder.
- `post_cutoff_2026_06` is `yes` when the fix date is on or after 2026-07-01 (the cutoff of #169's
  builder). Registry rows are mostly after the cutoff, which is why the circularity note matters.
- `licence` is the SPDX id read from the licence file at the parent. `builds` is a compile-only
  `go build` of the marker's package in a scratch export (CGO_ENABLED=0, GOTOOLCHAIN=local). Nothing from
  a third-party tree is run: no tests, no `go generate`, no scripts, no Makefiles.

## Rule: nothing from the registry beyond identifiers

The registry holds crash inputs and private notes. This directory holds only: KFZ ids, URLs, advisory
ids, commit hashes, file paths and class labels in our words. It never holds crash bytes, input contents,
private advisory text, private channel details or reporter correspondence. Inputs for the controls are
referenced by registry path and sha256 only. `verify_registry_rows.py` checks this (sha256 of every
registry crasher against every committed file, and a blob pattern check).
