# Go Magma: ground-truth manifest for Go fuzzing (private, identifiers only)

A Magma-style list of real, fixed Go defects. Each row has a pinned vulnerable commit, a reach marker
from the fix diff and an oracle, so that fuzzers and harness generators can be compared on *reaching*
and *triggering* known bugs. Our own defects (REDISCOVER-OWN-DEFECTS-1 and our registry's upstream
records) join by id as `visibility=private` rows. Nothing in this directory has been run against a harness.

| file | what |
|---|---|
| `SELECTION.md` | inclusion and exclusion rules, committed before the list |
| `seeds.tsv` | hand-curated identifiers and our labels (class, oracle, found-by), plus seed-level exclusions |
| `build_candidates.py` | resolves parents, licences, harness presence, reach markers, compile-only builds and the split |
| `candidates.tsv` | the manifest (output of the builder) |
| `excluded.tsv` | every excluded or infeasible row with its reason (`reserve` rows stay in `candidates.tsv`, SELECTION.md amendment 1) |
| `own-upstream-ids.tsv` | ids of our registry's fixed upstream records (private join) |
| `pin.sh <id>` | exports the vulnerable parent by hash, prints HEAD and tree, compile-only check |
| `verify_manifest.py` | independent re-check of hashes, parents, licences, on-branch fixes and markers |
| `pin-verified.txt` | saved output of `verify_manifest.py` and `pin.sh` for the feasible rows |
| `PROTOCOL.md` | protocol skeleton, linking to `../rediscover-own/PROTOCOL.md` |
| `LICENSING.md` | licences, why only identifiers are stored, publication and delay policy |

## Rebuild

```sh
# from the workspace root; caches and scratch exports go to ./tmp (untrusted third-party data)
python3 -I corobix-private/experiments/go-magma/build_candidates.py --ossfuzz-repos tmp/ro/go_repos.txt
python3 -I corobix-private/experiments/go-magma/verify_manifest.py
corobix-private/experiments/go-magma/pin.sh GM-006
```

The builder and pin.sh run only `git`, `go mod init/tidy`, and compile-only `go build` / `go vet`
(CGO_ENABLED=0, GOTOOLCHAIN=local). They never run `go generate`, tests, harnesses, scripts or Makefiles
from the cloned projects.

## Source inventory (exact queries, re-runnable)

The queries below were run on 2026-12-19 from the sandbox. The list of Go projects in OSS-Fuzz
(`go_repos.txt`) is the `main_repo` of every `projects/*/project.yaml` with `language: go` in a
`--depth 1` clone of google/oss-fuzz.

| source | query | result | used |
|---|---|---|---|
| Go vulndb (golang/vulndb, `data/reports`) | `rg -l -i fuzz data/reports` | 24 reports | 16 say the bug was found by fuzzing; 3 only list Fuzz* symbols (found-by unstated, harness exists); 5 are word matches (`not-fuzz-related-match`) |
| golang/go issues | GitHub search `repo:golang/go is:issue is:closed "found by fuzzing" created:>=2021-06-01` | 72 | sampled std and x/* rows |
| | `repo:golang/go is:issue is:closed oss-fuzz created:>=2021-01-01` | 94 | |
| | `repo:golang/go is:issue is:closed fuzz created:>=2025-06-01` | 114 | post-cutoff candidates |
| | `repo:golang/go is:issue is:closed "found by fuzzing" created:<2021-06-01` | 7 | |
| golang/go and x/* commits | `git log -i -E --grep='oss-fuzz\|ossfuzz\|found (by\|via\|with\|using) (go-)?fuzz\|go-fuzz'` on golang/go | 31 commits | fix-commit resolution |
| go-fuzz trophies (dvyukov/go-fuzz README) | links in the "Trophies" section | 402 links, 275 into golang/go | third-party rows GM-018..031 |
| go-fuzz-corpus README | same | (subset of the above) | none new |
| GHSA | aliases of the vulndb rows (GHSA ids are recorded per row) | n/a | cross-reference only |
| OSS-Fuzz: google/oss-fuzz-vulns | `vulns/*` directories ∩ Go projects in OSS-Fuzz | 357 directories, 0 Go projects | excluded (`not-go`) |
| OSS-Fuzz: Go project list | `projects/*/project.yaml` with `language: go` | 154 projects, 152 GitHub repos | `oss_fuzz_project` column |
| OSS-Fuzz tracker, OSV API | issues.oss-fuzz.com, bugs.chromium.org, api.osv.dev, OSV GCS bucket | not reachable from the sandbox (managed network allowlist) | gap, see below |
| gosentry / go-panikint (trailofbits) | READMEs and GitHub search | no published list of fixed bugs; one public overflow report is an open PR | excluded |
| GoPie (ASE 2023 artifact) | `bug.md` | 14 links for the 11 bugs | 9 merged fix PRs, GM-047..055; 2 unmerged |
| GFuzz (ASPLOS 2022 artifact) | `asplos-artifact` branch, bug sheet | 62 rows public (Kubernetes 43, Docker 19), of 184 claimed | excluded: no fix commits in the artifact |
| GoBench (CGO 2021) | GoReal 82 bugs, GoKer 103 kernels | GoReal pins the fix merge commit; GoKer is synthetic | GoReal sample GM-056..061; GoKer excluded |
| our registry (keyorixhq/fuzz-corpus) | `registry/findings`, upstream, active, fixed | 21 records | KFZ ids only, `own-upstream-ids.tsv` |

**OSS-Fuzz reproducibility.** OSS-Fuzz Go reproducers are known to replay unreliably (timeouts,
OOMs, and libFuzzer-in-Go differences). SELECTION.md rule 7 therefore gates every row on 5 of 5
replays at the parent and 0 of 5 at the fix, and keeps timeout and OOM rows in the separate class
`resource`.

**COIN-style refresh.** Feasible for two sources: a script that diffs `golang/vulndb` reports and
`golang/go` closed issues (the queries above, filtered by `created:>=<last refresh>`) and appends
seed rows with the advisory date, so `post_cutoff` rows keep arriving. It is not feasible from the
sandbox for OSS-Fuzz, because the tracker and OSV are unreachable. On the server it would be a monthly
`git pull` of oss-fuzz-vulns plus an OSV query by ecosystem `Go`. Class labels and the found-by field
stay manual (about 5 minutes per row).

## Concurrency stratum

GoPie and GoReal rows are blocking bugs and goroutine leaks (`trigger=schedule`). They are never
mixed into input-fuzzing comparisons (SELECTION.md). Neither artifact carries a licence file, so only
identifiers are referenced. Both artifacts found their bugs by perturbing schedules, not by plain test
runs. The public GoPie artifact does not say how many of its 11 bugs a plain `go test -count=N` run
would show (the paper is not reachable from the sandbox). Measuring it means running third-party tests,
which is a server-day step (PROTOCOL.md section 8) and not done here.

## Known limits of the columns

- `harness_at_vuln` records whether the repository has any go-fuzz or native fuzz harness at the parent,
  not whether one covers the marker's package. Large repositories (kubernetes, istio) show `gofuzz` for
  that reason.
- `tests_typecheck` is `go vet` of the marker's package: `vet-findings` are vet warnings, not type errors.
- `feasible-modinit` rows build against today's dependency versions; a trigger may depend on the
  historical ones.
- The split is computed over the selected rows only; `reserve` rows get a split when they re-enter.
