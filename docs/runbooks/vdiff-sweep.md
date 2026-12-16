# Runbook: vdiff over the dependencies of a module (first half: selection and focus)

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

## 2. Replay one row (a measurement: owner's yes and `GATE=ALLOW` first)

For a row `target / library / pinned / newer` with kept inputs, check out the library at the pinned version
(`pinned tree`) and at `newer` (`newer tree`) and run, from the engine build:

```sh
crbx-fz vdiff --target ID --input /path/to/kept-inputs/<target id> --against /path/to/newer-tree \
    --focus --json /path/to/pinned-tree > vdiff-<target id>.json
```

`ID` is the id `crbx-fz discover` shows for the function under test (not the targets.conf id). Exit 0: no
difference, 1: differences (leads), 2: usage or build error. The replay runs with `GOPROXY=off`.

## 3. Read the output

- `differences` is ordered: inputs that reach changed functions first (`reaches_changed`), then by input name.
  Without `--focus` the order is by input name only.
- `focus.funcs` lists changed / removed / added functions of the library; `reached_by` is the number of kept
  inputs that reach each changed or removed function. An added function has no reach (the pinned build lacks it).
- `focus.unmeasured_inputs` counts inputs whose process ended before a coverage profile was written.
- Reach is a hint for the reading order. A difference on an input that reaches no changed function is still a
  lead (a changed variable or type is not listed as a function).
- Inputs appear by file name and a 12-digit SHA-256 prefix, never by content.
