# Pre-registration: v0.1 success rule

Written and committed **before** Sagax was run on any real library. The commit
that adds this file is the timestamp. Results go in `RESULTS.md`, including
failures. If the rule is changed after results are known, the change is listed
at the bottom under "Amendments" and the original rule's verdict is still
reported.

## What is being tested

The claim in DESIGN.md: a developer with no fuzzing background can run two
commands in a library checkout and get working, verified harnesses and a
bounded fuzz run, with no false alarms.

## Disclosure of what already ran

During development Sagax was run on a 40-line toy module (`sample`, two
functions, one planted bug). Two defects in Sagax itself were found and fixed
there before this rule was written: a cost-oracle false positive (noisy
allocation counters) and a harness that handed functions a slice with spare
capacity (a bug that reproduced in one run and not in the next). The
planted-defect library of `sagax selftest` is written after this file. No real
library has been run.

## Procedure

For each library below, at the latest tagged release:

1. `git clone` the repository to an empty directory, check out the tag. No edits.
2. `time (sagax init && sagax run --time 2m)` on the MacBook Air, `GOMAXPROCS=2`
   (set by Sagax itself), one library at a time, nothing else heavy running.
3. Record: wall time, targets found, harness status counts, findings.

Libraries (pure Go, parsing or decoding input): `gopkg.in/yaml.v3`,
`github.com/BurntSushi/toml`, `github.com/fxamacker/cbor/v2`,
`github.com/yosida95/uritemplate/v3`, `github.com/tidwall/gjson`.

## Per-library success (all four must hold)

- **S1 time:** `init` plus `run --time 2m` finishes in under 10 minutes wall
  clock.
- **S2 harness:** at least one target ends with status `validated` (compiled,
  starting inputs run clean, planted-defect check seen), with no manual edit.
- **S3 clean run:** the run phase executes at least one validated target for
  its full budget without a Sagax-caused error (a result of `error`, a harness
  that stops compiling, a watchdog trip on the starting inputs).
- **S4 no false positive:** every finding Sagax reports is reproduced by a
  hand-written Go test calling the public API with the saved input (checked by
  me, outside Sagax) and shows the behaviour the finding claims. A finding that
  does not reproduce standalone, or whose cause is the harness or an oracle
  misjudging documented behaviour, is a false positive.

## Overall rule

Success if **at least 4 of the 5** libraries meet S1-S4, **and** `sagax
selftest` passes: every planted defect is caught with the right class and every
control stays silent (zero false positives on controls).

Anything short of that is reported as failure of v0.1, with which condition
failed.

## Not claimed

- That Sagax finds bugs in these libraries. Finding none is the expected and
  acceptable outcome of a 2-minute run.
- That the ranking picks the best targets (not measured here).
- Anything about cgo or macOS-specific behavior.

## Amendments

None.
