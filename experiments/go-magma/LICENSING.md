# Go Magma: licences, what is stored, and publication

## What the manifest holds, and why only that

The files in this directory hold only identifiers and our own labels:

- repository URLs, commit hashes (fix and vulnerable parent), advisory ids (GO, GHSA, CVE), issue and pull-request numbers
- file:line reach markers, which are computed from the fix diff and stored as a path and a line number only
- class, oracle and found-by labels in our own words
- one SPDX licence id per row

Nothing else is copied: no third-party source, test inputs, crash inputs, advisory prose or issue text. The reasons:

1. **Licences.** Rows come from projects under Apache-2.0, BSD, MIT, MPL-2.0 and others, and two research
   artifacts (GoPie, GoBench) carry no licence file at all, so we hold no rights to their content. A list
   of public identifiers is facts, not copied expression. It needs no licence from the projects.
2. **Safety.** Crash inputs and trigger details for real defects stay out of version control, even when
   the fix is public. Some users still run the vulnerable versions.
3. **Reproducibility.** Anyone with the identifiers can rebuild the same rows with `pin.sh` from the
   upstream repositories. Nothing else is needed.

The `licence` column is computed by `build_candidates.py` from the LICENSE/COPYING file at the vulnerable
parent, and re-checked by `verify_manifest.py`. The value `none-file` means the repository has no
licence file at that commit. Such a row can still be used privately as a benchmark target, but its code
must never be redistributed. `unknown` means a licence file exists and its text did not match a known
licence; read it by hand before anything is published.

## Private rows

Rows from REDISCOVER-OWN-DEFECTS-1 and the upstream records of our registry are `visibility=private`.
Here they are referenced by id only (`own-upstream-ids.tsv`, KFZ ids). Their module names, fix details
and inputs live only in keyorixhq/fuzz-corpus, following the rule that third-party defects we found never
go public. They are joined into a run by id on the run host and never written back into this repository.

## Publishing the manifest (Andrei decides)

Nothing here is public. Publishing (for example as a benchmark list next to a paper) would need all of
the following:

1. **A decision by Andrei** on whether to publish, and in what form: the full table, or the public rows only.
2. **Public rows only.** Every `private` row and every KFZ id is removed.
3. **A licence check per row.** Rows with `none-file` or `unknown` keep only their identifiers, and any
   harness written for them is published only if it contains none of their code.
4. **Delay policy** (below), applied row by row.
5. **No inputs.** Harnesses may be published under our licence. Trigger inputs are not published, and
   the replay gate is re-run by whoever uses the list.

## Delay policy for fixes that are not yet widely deployed

A row is published only when all of the following hold:

- the fix has been in a tagged release of the module for at least 90 days, and
- a public advisory or the public issue has existed for at least 90 days, and
- for the Go toolchain, the fix is in a supported Go release (not just on `master`).

Rows that do not yet meet this stay in the private table. Today this mostly means the rows with
`post_cutoff_2026_06=yes`. A row with an open embargo or a non-public report is never a candidate in the
first place (SELECTION.md inclusion rule 2).
