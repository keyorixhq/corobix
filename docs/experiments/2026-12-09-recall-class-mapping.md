# Recall benchmark: class mapping (engine class → benchmark class)

Written 2026-12-09, **before run 2**. Run 1 (see `2026-12-09-recall-run1-result.md`)
showed that comparing a finding with a bug needs a rule fixed in advance, so this
table is the rule. It is not changed after run 2 starts; a change goes into a
new file with a date.

Engine classes are the constants in `engine/triage/classify.go`. Benchmark classes
are the free-text `class` fields of `recall-targets.yaml` (copied from the 2026-11-06
archive, not edited).

## Table

| Engine class | Benchmark class it can match | Match kind |
|---|---|---|
| `panic-index` | panic (out-of-bounds read), panic (index out of range), panic (slice bounds out of range), panic (slice out of bounds) | exact |
| `panic-index` | plain "panic" | exact (the benchmark text is less specific) |
| `panic-other`, `panic-nil` | plain "panic" only | exact |
| `panic-nil`, `panic-other` | any "out-of-bounds"/"index"/"slice" panic | no match (counts as a different bug) |
| `stack-overflow` | stack overflow / infinite recursion, stack overflow (fatal) | exact |
| `timeout` | hang (infinite loop), hang (infinite loop, 100% CPU) | exact |
| `superlinear-cost` | hang (infinite loop), cpu-or-memory (resource exhaustion) | **near**: reported separately, never counted as a hit automatically |
| `out-of-memory`, `unbounded-allocation` | memory (amplification), cpu-or-memory (resource exhaustion) | exact |
| `oracle-mismatch` | none of the 20 | no match |
| `unclassified` | none | NEEDS HUMAN: never counted by a script |

## Counting rule for run 2

A target is a **hit** only if all of these hold:

1. a finding on the vulnerable tree whose class has an *exact* match for the target;
2. no finding of any class on the fixed tree for the same target, or each such finding
   is checked by a person and recorded (it is not silently ignored);
3. a person looked at the vulnerable-tree finding and its location is in the code the
   fix changed (or the reason it is not is written down).

A **near** result (class `superlinear-cost` on a hang target) is listed in its own
column. It does not enter the recall number. If it is later checked and turns out to
be the same bug, that is stated as a post-hoc reading, not as a hit.

Targets that did not compile or were not run are `not_run`, in the denominator only
as "reachable but not run" and never as misses.

## What this table does not claim

- It does not claim that the engine can find these classes in general; it only
  says which findings may be compared with which bug records.
- The mapping of `superlinear-cost` is the one most likely to be argued about:
  the engine reports cost growth, the old record says "infinite loop". Hence
  "near", not "exact".

## Targets in scope for run 2 (reachable per the static check)

| Target | Symbol | Benchmark class | Engine classes that match exactly |
|---|---|---|---|
| B04 | ssh.ParsePublicKey | panic | `panic-index`, `panic-other`, `panic-nil` |
| B07 | language.ParseAcceptLanguage | panic (out-of-bounds read) | `panic-index` |
| B08 | html.Parse | hang (infinite loop) | `timeout` (near: `superlinear-cost`) |
| B09 | tiff.Decode | panic | `panic-index`, `panic-other`, `panic-nil` |
| B10 | xz.NewReader | hang (infinite loop) | `timeout` (near: `superlinear-cost`) |
| B11 | gjson.Get | panic (slice bounds out of range) | `panic-index` |
| B19 | xpath.Compile | hang (infinite loop, 100% CPU) | `timeout` (near: `superlinear-cost`) |
