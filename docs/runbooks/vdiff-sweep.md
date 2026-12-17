# Runbook: vdiff over the dependencies of a module (selection, focus, sweep driver)

A difference found by vdiff is a lead for a person to read, not a finding: it is not counted by the recall
benchmark and is not added to the registry. The real sweep is a measurement: it needs the owner's yes and
`GATE=ALLOW`. Nothing in this runbook has been run by the session that wrote it; the commands are what the owner
would type.

## 1. Choose the targets (reads files; offline except `--live`)

```sh
# newer versions: from a file (offline) ...
crbx-fz vdiff-plan --conf scripts/fuzzing/targets.conf --budget scripts/fuzzing/targets.d/BUDGET.tsv \
    --module /path/to/module-checkout --newer-list newer.txt --inputs /path/to/kept-inputs --json > plan.json
# ... or the same plan as TSV, newer versions asked from the go command (USES THE NETWORK, module proxy):
crbx-fz vdiff-plan --conf scripts/fuzzing/targets.conf --module /path/to/module-checkout --live \
    --inputs /path/to/kept-inputs > plan.tsv
```

- `newer.txt` is the output of `go list -m -u all` run in the module (lines like `path v1.2.0 [v1.3.0]`), or
  lines `path<TAB>pinned<TAB>newer`.
- `--inputs DIR` holds one directory per target id (`DIR/<target id>/`) with the kept inputs; the plan only counts
  the files. A row with `kept_inputs` `no` has nothing to replay.
- A target whose package is not under its library's path (the usual case when the fuzz target lives in the module
  under test) needs a row in `--libs FILE` (`target id<TAB>library module path`); `skipped` in the JSON says
  which targets had no library.
- Rows are sorted by target id; the same files give the same bytes.

### Make the plan runnable (`--trees`, `--ids`, `--newer`)

`TREES` is a directory in module cache layout (`example.com/lib@v1.2.0/...`; `$(go env GOMODCACHE)` works, or a
directory you filled with `go mod download` beforehand: that download is the only network use and is yours to do).

```sh
crbx-fz vdiff-plan --conf scripts/fuzzing/targets.conf --module /path/to/module-checkout --newer \
    --trees TREES --inputs /path/to/kept-inputs [--ids ids.tsv] --json > plan.json
```

- `--newer` takes, for each library, the newest RELEASE (no pre-release, no pseudo-version) found as a directory in
  `TREES` (or in `go env GOMODCACHE` when `--trees` is absent) instead of `--newer-list`/`--live`; it reads directory
  names only and never uses the network. Exactly one of `--newer-list`, `--newer`, `--live`.
- `--trees` resolves every row: the fuzz function `FuzzXxx` of `targets.conf` is mapped to the function or method `Xxx`
  of the same package, found by `discover` in the PINNED tree, and the row carries `run_id` (the id `vdiff --target`
  takes; TSV gets a `run_id` column). A row that cannot run (no pinned tree, no match, ambiguous match) moves to
  `skipped` with the reason. If `FuzzXxx` exercises another function, give `--ids FILE` (`target id<TAB>discover id`).
  The match is by name; that the fuzz function really calls that function is not checked.

## 2. Replay one row by hand (a measurement: owner's yes and `GATE=ALLOW` first)

For a row `target / library / pinned / newer / run_id` with kept inputs:

```sh
crbx-fz vdiff --target RUN_ID --input /path/to/kept-inputs/<target id> --against TREES/<library>@<newer> \
    --focus [--focus-max 200] --json TREES/<library>@<pinned> > vdiff-<target id>.json
```

Exit 0: no difference, 1: differences (leads), 2: usage or build error. The replay runs with `GOPROXY=off`.
`--focus-max N` (default 200, 0 = no cap) bounds the coverage runs of `--focus` (one test process per input): the
differing inputs are measured first, then the rest by name; a cut is reported (`focus.capped_inputs`, a note, stderr).

## 2b. The sweep: one command for the whole plan

```sh
# 1. look first: prints what would run, runs and writes nothing, needs no GATE
crbx-fz vdiff-sweep --plan plan.json --trees TREES --inputs /path/to/kept-inputs --out sweep-out --dry-run
# 2. the real run (OWNER'S YES + GATE=ALLOW, on the rig, isolated zone)
GATE=ALLOW crbx-fz vdiff-sweep --plan plan.json --trees TREES --inputs /path/to/kept-inputs --out sweep-out \
    --row-budget 15m [--focus-max 200] [--newer]
```

- One row at a time, in plan order, each as a child process (own process group) killed when `--row-budget` runs out;
  the row is then recorded as `timeout` and the sweep goes on. The child runs with `GOPROXY=off`; the sweep never
  passes `--latest`. `--newer` compares with the newest version in the module cache instead of the plan's newer tree.
- Without `GATE=ALLOW` a real run is refused (exit 2) before anything runs; `--dry-run` is not refused.
- `sweep-out/<target id>.json` is the result record of a row: outcome (`no-difference`, `differences`,
  `nothing-to-compare`, `error`, `timeout`, `no-inputs`, `no-tree`), counts, counts per class, the 12-digit digests of
  the differing inputs, reach and focus counts, a hash of the report. It holds NO input, input name, crash or panic text,
  and the child's stderr is dropped. A row with a record is skipped on the next run (delete the record to redo a row).
- Exit 0 all rows recorded, 1 a row ended in `error` or `timeout`, 2 usage, unresolved plan, unsafe target id, refused run.
- A record that says `differences` is a lead for a person: read the replay by hand (section 2) to see which input.

## 3. Read the output

- `differences` is ordered: inputs that reach changed functions first (`reaches_changed`), then by input name.
  Without `--focus` the order is by input name only.
- `focus.funcs` lists changed / removed / added functions of the library; `reached_by` is the number of kept
  inputs that reach each changed or removed function. An added function has no reach (the pinned build lacks it).
- `focus.unmeasured_inputs` counts inputs whose process ended before a coverage profile was written.
- Reach is a hint for the reading order. A difference on an input that reaches no changed function is still a
  lead (a changed variable or type is not listed as a function).
- `focus.sampled_inputs` / `capped_inputs` say how many inputs the coverage runs covered and how many the cap left out.
- Inputs appear by file name and a 12-digit SHA-256 prefix, never by content.

## 4. Shared corpus and the nightly driver (DUALV1; built, never run on real libraries)

```sh
# one target: pool the kept inputs of both versions, keep those that reach changed code
crbx-fz vdiff-feed --target ID --corpus pinned=/corpora/T/pinned --corpus newer=/corpora/T/newer \
    --against /trees/T/newer --out /corpora-shared/T/shared --json /trees/T/pinned > feed-T.json
crbx-fz vdiff --target ID --input /corpora-shared/T/shared --against /trees/T/newer --focus --json /trees/T/pinned

# the night: dry run first (prints the steps, runs nothing) ...
crbx-fz vdiff-night --plan plan.json --trees /trees --corpora /corpora --out /corpora-shared [--ids ids.tsv] [--shard I/N]
# ... then the real run (a measurement: the owner's yes, then GATE=ALLOW)
GATE=ALLOW crbx-fz vdiff-night --plan plan.json --trees /trees --corpora /corpora --out /corpora-shared --run --json > night.json
```

- Layout: `/trees/<target id>/{pinned,newer}` are the two checkouts of the library, `/corpora/<target id>/{pinned,newer}`
  the kept inputs of each version (what `quick --keep` or the fuzz runs leave).
- `plan.json` is `vdiff-plan --json`. A row without kept inputs, a missing tree or an id that is not one path element
  is `skipped` with the reason; a row where no input reaches changed code is `no-reach` and is not replayed.
- The summary lists the statuses and the differences summed by class. A difference is a lead for a person, not a finding.
- Not built (they touch keyorix infrastructure): the `-next` sibling modules and their weekly sync, the allowlist
  row, the 70/30 budget split.
