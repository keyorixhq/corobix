# Building the "snapshot as of creation" (triage-gt/1)

Tool: `registry/eval/build_snapshots.py` (plan / replay / assemble / selftest). Inputs: `gt_labels_v1.tsv` (65 rows: id,
verdict, cause, label_source, weak, note; label_date is 2026-12-10 for all, set by `assemble`), `gt_functions_v1.tsv`
(id, function name as written in the 2026-12-10 review; blank where the review gives a title), and the records
inventory TSV (id, found, module, scope, issue or `-`, `repro.private_path`) which is **not** in git (see below).
Output: `triage-gt-v1.jsonl` (goes to the data repo, as `README.md` says) and the side file `snapshots-meta.jsonl`
(commit, `commit_basis`, `status`, scrubbed log; never inside a case).

## 0. Before you start: the inventory file you gave me has cut paths

In `records-inventory.tsv` the `repro.private_path` column is cut at **70 characters** in 60 of 65 rows
(e.g. `.../internal_connect/FuzzAWS`). The tool copes: it resolves a cut path by unique directory prefix against
`--private-root` and takes the function name from `gt_functions_v1.tsv`. A prefix that matches more than one directory
gives status `no-input`. If you can, re-export the inventory with full paths. The inventory itself is not committed
(ids, dates and paths only, but the repo README says the real records live in the data repo).

## 1. issues.json (31 intake issues)

The 31 issue numbers in the inventory: 123 129 152 153 154 162 164 165 166 178 179 188 191 194 198 201 205 220 224 226
229 230 232 245 254 255 256 263 267 270 (162 appears twice, 30 distinct). Set `ISSUE_REPO=<owner>/<repo>` to the repo
the rig opens intake issues in (the `ISSUE_REPO` of fuzz-runner.sh), then:

```
cd "$WORK"   # any scratch dir outside the repo
cut -f5 records-inventory.tsv | grep -E '^[0-9]+$' | sort -un > issue-numbers.txt
python3 - <<'PY'
import json, subprocess
nums = [l.strip() for l in open("issue-numbers.txt") if l.strip()]
out = {}
for n in nums:
    body = subprocess.run(["gh", "api", "repos/%s/issues/%s" % (__import__("os").environ["ISSUE_REPO"], n), "--jq", ".body"],
                          capture_output=True, text=True, check=True).stdout
    out[n] = body
json.dump(out, open("issues.json", "w"))
PY
```

**Known gap (check this before trusting `exact`).** The issue template in `fuzz-runner.sh` (line 1463) prints the line
"Reproduce on a checkout at this commit:" followed by a `go test` command, **without a commit hash**. If the issues were
opened with that template, no commit can be extracted; the tool then falls back to `approx` and says so in `plan`
("issue #N given but no commit found in its body"). `extract_commit` takes a hex word of 7-40 characters (with at least
one digit, or 40 long) from the marker line or the five lines after it, ignoring `go test` lines. Run `plan` with
`--issues issues.json` and look at how many records come out `exact` before spending rig time.

## 2. plan (read-only, no Go needed)

```
python3 registry/eval/build_snapshots.py plan --inventory records-inventory.tsv --labels registry/eval/gt_labels_v1.tsv \
  --repo-root /path/with/keyorix-and-dashdiag-checkouts --issues issues.json --private-root /path/to/private-crasher-store \
  --write-meta snapshots-meta.jsonl
```

`--repo-root` holds `keyorix/` and `dashdiag/` clones with `origin/main` fetched (or pass `--repo keyorix=PATH`). The
repo is chosen by the project directory of the stored path (`crashers/dashdiag/...` -> dashdiag), else the inventory
module. Per record: function, stored-input path and how it resolved, chosen commit, and `exact (issue #N)` or
`approx (last origin/main commit before <found+1> 00:00 UTC)` (`git rev-list -1 --before`). `--write-meta` appends a
`status: planned` line with `commit_basis`; `replay` writes its own line, and the latest line per id wins.

## 3. replay (on a rig with Go and a keyorix/dashdiag checkout)

Run on a rig that has both checkouts, Go, the module cache (the replay is `go test` at an old commit and may need
modules from the cache; set `GOFLAGS=-mod=mod` / `GOPROXY` as the rig usually does) and the private crasher store.
`vcd-keyorix-fuzz` has 5.4 GiB free: the tool **refuses to start with less than 3 GiB free** on the work dir or the
Go cache dir (exit 2, nothing written), and removes the worktree and its private `GOCACHE` in a `finally` block after
every record. Use a fresh Go cache dir per run (`--gocache`, default `$TMPDIR/gtsnap-gocache`); it is emptied record by record.

```
export TMPDIR=/var/tmp/gtsnap GOMAXPROCS=2
for id in $(cut -f1 registry/eval/gt_labels_v1.tsv | tail -n +2); do
  nice -n 10 python3 registry/eval/build_snapshots.py replay --inventory records-inventory.tsv \
    --repo-root /path/with/checkouts --issues issues.json --private-root /path/to/private-crasher-store \
    --record "$id" --meta snapshots-meta.jsonl --timeout 300
done
```

One record at a time keeps peak disk to one worktree plus one build cache. In a fresh `git worktree` at the commit the
tool copies the stored input to `<pkg>/testdata/fuzz/<Func>/<sha256 hex>` and runs
`go test -count=1 -run '^<Func>$/^<hash>$' ./<pkg>` with a hard timeout (process group killed). Expected duration:
each record is one cold build plus one seed run, a few minutes (timeout 300 s each), so 65 records are roughly 2-4 hours,
dominated by cold builds of old commits; `no-input` and `no-commit` records finish at once. Re-run only the ones you need
with `--record ID...`. Nothing is run by `plan`, `assemble` or `selftest`.

Only the file's sha256 (`input_hash`) is kept; the side file holds the scrubbed output tail (`log_scrubbed`), never the input.

## 4. assemble

```
python3 registry/eval/build_snapshots.py assemble --meta snapshots-meta.jsonl --labels registry/eval/gt_labels_v1.tsv \
  --out triage-gt-v1.jsonl
python3 registry/eval/triage_gt.py validate triage-gt-v1.jsonl --no-synthetic
```

`assemble` scrubs again, parses the oracle (`O<digit>/name`, `oracle: name`, `BOUNDED-WORK`, else the function name) and
the budgets (`name=number` pairs whose name ends in budget, ceiling, limit, bytes, factor, ratio, max, ops, ms, ns),
validates every case with `triage_gt.validate_case` (leak scan included) and writes nothing if anything is flagged.
A record with no side-file entry carrying an `input_hash` and a function (`no-input`, or never replayed) makes
`assemble` fail, listing the ids; `--allow-missing` writes the rest and prints the omitted ids (they are not in the file).
A case needs an `input_hash`, so those records cannot be built; they are never given an invented hash.

## 5. status values (side file)

| status | meaning |
|---|---|
| `ok` | the input failed (`--- FAIL`, panic or fatal error) at the commit; scrubbed tail kept as `log_excerpt` |
| `no-repro` | the build succeeded and the run passed (or matched no test): the case is kept with `log_excerpt` = `(no failure output could be reproduced at the creation commit)`, oracle = function name, budget `{}` |
| `build-fail` | build or setup failed, or the package directory is absent at that commit: same placeholder |
| `timeout` | exceeded `--timeout`: same placeholder |
| `no-commit` | the commit (exact or approx) is not in the checkout, or no checkout was given, or `git worktree add` failed: same placeholder; the case's `commit` is the chosen sha or `unknown` |
| `no-input` | (added; not in the brief) stored input not found, ambiguous prefix, or function unknown: **no case can be built** |

`no-repro`, `build-fail`, `timeout` and `no-commit` snapshots are **kept** with the fixed placeholder and flagged in the
side file; they are not dropped. Count them: `assemble` prints how many cases carry the placeholder and how many have
`commit_basis=approx`.

## 6. What this does NOT verify

- **`approx` is a guess.** For `commit_basis=approx` the real build was probably a later or earlier commit (the rig
  builds from its own checkout, not "main at midnight"). Such records may fail to reproduce (`no-repro`) only because the
  commit is wrong, and then a snapshot with the placeholder says nothing about whether the original failure was real.
  They are flagged in the side file, never silently dropped.
- Even with `ok`, the reproduced output is that of a replay today on this rig, not the original run's log: the line
  format, timing and load-dependent failures (the review's UNK cases: cold process, CPU starvation, disk full) are not
  reproduced by a single warm `go test` of one input. `exact` only means the issue named a commit, not that it is the
  commit that built the failing binary.
- The scrubber is the repo's `fz_scrub.scrub` plus extra rules (quoted literals, `go test fuzz v1` blocks, hex runs of 16+
  bytes unless `sha256:`). It cannot remove an input fragment printed as plain text (a decimal number list, a word). The leak scan is
  the validator's: by key name and by cause/disposition words; a paraphrase of the review passes.
- Oracle and budget parsing are patterns, not a model of each harness; an unparsed oracle becomes the function name and
  budgets stay `{}`.
- Labels come from the 2026-12-10 review as written (the weak flag and label_source rules were applied literally); the
  tool does not re-check any label.
- The commit hash in an issue is not checked to be the failing build, only that it exists in the checkout.
