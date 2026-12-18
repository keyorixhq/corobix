# Runbook: bump-check, did a go.mod bump change behaviour on the inputs we keep?

`crbx-fz bump-check` is the AFTER-the-bump use of vdiff. For a change of go.mod it lists the modules whose version
changed, maps each to the fuzz targets that exercise it (`vdiff-plan` code), and replays the kept inputs of every such
target on the old and on the new tree (`vdiff-sweep` code, `vdiff --focus`). A difference is **a lead for a person to
read, not a finding**; it does not say which version is right. Nothing here has been run on a real library: the tests use
invented fixture modules.

## 1. Usage

```sh
# two go.mod files ...
crbx-fz bump-check --old-gomod old.go.mod --new-gomod new.go.mod \
    --conf scripts/fuzzing/targets.conf --inputs KEPT --trees TREES --out bump-out --md
# ... or read go.mod at two git refs (local `git show`, no fetch): REF..REF2, or REF (new = HEAD)
crbx-fz bump-check --git-diff origin/main --repo . --conf scripts/fuzzing/targets.conf --inputs KEPT --trees TREES --out bump-out
```

| flag | meaning |
|---|---|
| `--old-gomod`, `--new-gomod` / `--git-diff REF[..REF2]` (`--repo`, `--gomod-path`) | the two go.mod files, or two refs |
| `--conf`, `--budget`, `--libs`, `--ids` | as in `vdiff-plan` (targets.conf, BUDGET.tsv, target to library, target to discover id) |
| `--inputs DIR` | `DIR/<target id>/` holds the kept inputs of a target |
| `--trees DIR` | module cache layout (`example.com/lib@v1.2.0/`); `$(go env GOMODCACHE)` or a directory you filled with `go mod download` beforehand. A missing tree is **never fetched**, it is `tree-missing` |
| `--out DIR` | new or empty; gets `bump-check.json`, `bump-check.md`, `targets/<target id>.json` (one record per target) |
| `--md` (default) / `--json` | what goes to standard output |
| `--fail-on-diff` | exit 1 when a module is in the state `differs` (a gate; off by default) |
| `--row-budget`, `--focus-max` | as in `vdiff-sweep` |

Exit 0 whatever was found (also `differs`), 1 only with `--fail-on-diff`, 2 when the tool fails (usage, unreadable file,
unknown git ref, `--out` not empty, replay refused). A replay runs third-party code on a rig and needs the owner's yes and
`GATE=ALLOW`; a run in which nothing has to be replayed (all trees missing, no inputs) needs no gate.

## 2. How to read the table

One row per module whose version changed (direct and indirect; `Kind` is the new go.mod's mark `// indirect`):

| column | meaning |
|---|---|
| Old → New | versions in the two go.mod files (a downgrade is listed too; the replay is always old = pinned tree, new = other tree) |
| State | `differs`: at least one kept input behaves differently. `no-diff`: replayed, no input differs. `tree-missing`: the old or the new tree is not under `--trees`. `no-inputs`: targets exist, none has kept inputs. `error`: the replay failed, timed out, discover found no function for the target, the library is replaced in go.mod, or the versions are not comparable (the row says why). `no-targets`: no fuzz target exercises the library, so nothing can be replayed |
| Targets checked | targets actually replayed |
| Inputs replayed / Differing inputs | counts over those targets |
| Changed functions reached | `reached of changed`, summed over the targets: of the functions whose text differs between the trees, how many a kept input runs through (statement coverage of the old build) |

The second table is one row per target with the 12-digit SHA-256 prefixes of the differing inputs and the kinds of
difference (`old-fails-new-returns`, `old-returns-new-fails`, `result-differs`; vdiff's own class names carry a verdict
and are not used). To see the input behind a digest, replay by hand with `vdiff --focus` (see `vdiff-sweep.md`, section 2).
Modules only in one go.mod are listed under "Added" / "Removed": nothing to compare.

`differs` with `0 of N` changed functions reached is possible (a changed constant, type or variable is not a function) and
`no-diff` with a high `reached` is normal: the input reached changed code and behaved the same.

## 2b. Lessons of the first real run (2026-12-18, digitorus/pkcs7 bump of 2026-12-16)

- `--trees` must be **writable copies**: the replay writes `.crbx-fz` into both the old and the new tree. A module cache
  (`$(go env GOMODCACHE)`) is read-only, so the run ends with state `error` ("replay outcome: error"). Fill a directory
  with `go mod download` and `chmod -R u+w` it (or copy the two trees), then point `--trees` at it. The proposed CI step in
  section 4 must do the same.
- The **target id** that names the input directory under `--inputs` is not the fuzz function name but
  `<package path with / replaced by ->__<FuzzName>`, for example `github.com-digitorus-pkcs7__FuzzPKCS7Parse`; `--libs` and
  `--ids` use the same id. With plain names the state is `no-inputs`.
- Result of that run: `no-diff` on 330 kept inputs (four targets), but **0 of 16** changed functions reached; after 20 minutes of
  fuzzing the new version (73 new inputs, one target) again `no-diff`, **0 of 4** reached. A `no-diff` with a low reach is
  weak evidence: the changed code is not exercised by the inputs. Read the last column before the state.

## 3. Limits

- Only inputs we **already keep** are replayed, and only a difference on such an input is seen. A new branch, a new
  function or a new accepted format in the new version is invisible here; so is a change no kept input exercises.
  Seeing those needs fuzzing old and new together, live: see `docs/design/2026-12-18-dualv1-part2-live-differential-fuzzing.md`
  (DUALV1 part 2, not built).
- The mapping of a target to a function is by name (`FuzzXxx` to `Xxx`, or `--ids`); a pointer or struct result is compared on
  the result word alone (vdiff's own limit).
- `no-diff` is not "safe": it says the kept inputs behave the same on the two trees.
- The check does not read release notes, advisories or the module's own tests.

## 4. PROPOSED CI step for keyorix (NOT added anywhere; the owner decides)

```yaml
# PROPOSAL, not installed. Informative, never blocks (unless --fail-on-diff is added by the owner).
on:
  pull_request:
    paths: ['go.mod']
jobs:
  bump-check:
    runs-on: [self-hosted, rig]          # replays third-party code: isolated zone only
    env: { GATE: ALLOW }
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - name: trees (the only network step, and it runs before the check)
        run: go mod download all         # fills $(go env GOMODCACHE)
      - name: bump-check
        run: |
          crbx-fz bump-check --git-diff "origin/${{ github.base_ref }}" --repo . \
            --conf scripts/fuzzing/targets.conf --budget scripts/fuzzing/targets.d/BUDGET.tsv \
            --inputs "$KEPT_INPUTS" --trees "$(go env GOMODCACHE)" --out bump-out --md > bump-comment.md
      - name: comment
        run: gh pr comment "${{ github.event.pull_request.number }}" --body-file bump-comment.md
```

`KEPT_INPUTS` is the directory of kept inputs per target id (the `vdiff-feed` output or the registry's corpus export).
Everything in the comment is counts and digests; no input is quoted.
