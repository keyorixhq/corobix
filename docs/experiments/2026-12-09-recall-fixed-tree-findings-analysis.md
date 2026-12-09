# Recall run 2: the two findings on fixed trees (B08, B19)

Date: 2026-12-09. Done on the Mac, nothing run on pve01. Inputs: kept crashers from
`/mnt/data/recall1/trees/{B08,B19}/fixed/**/.crbx-fz`, the library trees in `~/proj/recall-bench`.

## Short answer

Both findings are real superlinear CPU cost in the library, reproducible by a scaling test, and
**present identically on the vulnerable tree**. Neither is the bug recorded for that target.
They are not false positives and not hits.

## B08, golang.org/x/net/html, `html.Parse` (fixed tree = x/net 2021-05, commit 37e1c6a)

- Recorded bug: CVE-2021-33194, an infinite loop. Not found by the engine in either run.
- Kept inputs (39 and 41 bytes): `<nC7707></p>` and `0<A0><lZ></ul>`. Each passes on replay, 5 of 5 runs, 0.00 s.
  The engine's guard does not run the input once; it repeats it x times and fits cost against size.
- Scaling test (input repeated, best of 3, CPU time per doubling):
  - fixed tree: x3.5 to x4.5 per doubling from 100 to 1600 repetitions (quadratic), allocation x2 (linear);
  - vulnerable tree: the same, x3.5 to x4.1;
  - x/net v0.63.0 (latest in my module cache): growth stops, cost plateaus near 2.6 to 4.9 ms from about 400 repetitions.
- Upstream: html.Parse quadratic parsing is CVE-2025-47911 / GO-2026-4440, fixed in x/net v0.45.0. The plateau on v0.63.0 is consistent with that fix covering these inputs. I did not diff the code, so "same root cause" is a reading, not shown.
- Consequence for run 1: the `superlinear-cost` on B08's **vulnerable** tree (13 s) was this same quadratic behaviour, not the recorded infinite loop. It must not be read as a near-hit for CVE-2021-33194.
- `file:line` in the finding (parse.go:2343) is the call into `ParseWithOptions` inside `Parse`, the entry point, not the place where time is spent.

## B19, github.com/antchfx/xpath, `xpath.Compile` (fixed tree = v1.3.6)

- Recorded bug: infinite loop in boolean expression evaluation (GHSA-65xw-vw82-r86x), reached through Evaluate/Select, not through Compile.
- Kept inputs (40 and 44 bytes, both invalid XPath): `$a!$\x80%#[[[` and `$A!%\x1eX!%[[\x1e`. Both pass on replay.
- Scaling test, error path of `Compile`: x3.7 to x3.9 per doubling from 160 to 640 repetitions (quadratic), allocation not following.
- v1.3.5 (vulnerable tree): the same, x3.6 to x3.9. The behaviour exists before and after the fix.
- Root cause not found (a short CPU profile was too small to be useful). No newer xpath version was available to compare. Not reported upstream; I have not checked whether it is known.

## What this changes

1. **S2 as written ("zero findings on fixed trees") is the wrong test.** A finding on the fixed tree that also exists on the vulnerable tree says nothing about the fix. For run 3 the pre-registration should compare pairs: same finding signature on both sides = unrelated to the recorded bug, reported separately. I am not changing S2 for run 2 after the fact; run 2 stays "not met", with this explanation next to it.
2. **Vulnerable-tree findings need the same pair check** before they count: run 1's B08 finding would have looked like a near-hit and was not.
3. **Fuzzing variance is visible**: B19's quadratic exists on both trees, but the engine reported it on the fixed one only (60 s each). B08 likewise differed between run 1 and run 2.
4. **Engine gap, cause not found**: on pve01 the B08 fixed finding was classed `unclassified` (NEEDS HUMAN); the same target and time on the Mac gave `superlinear-cost` at the same location. Both binaries were built from the same commit (0f334c9); the Mac run was a single 60 s run. I did not trace it.

## Not done

- No report to x/net or antchfx/xpath. B08 is already a published CVE; B19 not checked.
- The B08 infinite loop (CVE-2021-33194) and the B19 infinite loop are still unfound by the engine in 60 s runs.
