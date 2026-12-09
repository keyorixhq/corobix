# Recall benchmark: run 2 result

Date: 2026-12-09, pve01, rotation stopped for the runs and restarted after each batch
(log: `/root/libsfuzz-paused-for-measure.txt`). Rules: `2026-12-09-recall-run-prereg.md`
and `2026-12-09-recall-class-mapping.md` (written before this run).

Engine: `crbx-fz 0.1.0-dev` built from branch `harness-lang-compat` (commit `0f334c9`,
sha256 prefix `e5b6139f1a258ec5`). 60 s per target and side, `GOMAXPROCS=2`, gate ALLOW before every start.
Raw output: `docs/benchmarks/recall-run2/`.

## Result

| Target | Symbol | Harness built (vuln / fixed) | Findings on vulnerable tree | Findings on fixed tree |
|---|---|---|---|---|
| B04 | ssh.ParsePublicKey | yes / yes | none | none |
| B07 | language.ParseAcceptLanguage | yes / yes | none | none |
| B08 | html.Parse | yes / yes | none | `unclassified`, NEEDS HUMAN, parse.go:2343 |
| B09 | tiff.Decode | yes / yes | none | none |
| B10 | xz.NewReader | yes / yes | none | none |
| B11 | gjson.Get | yes / yes | none | none |
| B19 | xpath.Compile | yes / yes | none | `unclassified`, NEEDS HUMAN, xpath.go:140 |

## Against the pre-registered rules

- **S1 (harness builds on all 7 reachable targets): met**, 7 of 7 on both sides. In run 1 it was 3 of 7.
- **Hits under the counting rule: 0 of 7.** No finding on any vulnerable tree. The recall number for this setup is 0/7 at 60 s per target.
- **S2 (no findings on fixed trees): not met.** Two fixed trees (B08, B19) report an `unclassified` finding. The engine marks them NEEDS HUMAN. I have not analysed them yet, so I do not call them false positives or real bugs.

## What this does and does not say

- 0/7 is for 60 s on one core pair per target. It is not a statement about the engine's ability to find these bugs given more time. Run 1 found an unconfirmed `superlinear-cost` on B08's vulnerable tree in 13 s; in run 2 the same target gave nothing on the vulnerable tree in 63 s. Fuzzing is not deterministic here, so one run per target cannot be compared run to run.
- The B08 crashers from run 1 do **not** reproduce by replay: 3 saved inputs, each run against both trees' harness with plain `go test`, all pass (`recall-run2/xreplay-b08.txt`). So the run-1 B08 findings are neither confirmed nor refuted by replay.
- 13 of the 20 targets are not reachable at all (static check). The 7 are those the engine can aim at today, not a sample of the 20.

## Conditions that were not the same for all targets

- B04 and B11 failed in the first batch of run 2 (not_run: module lookup disabled by `GOPROXY=off`). My note after run 1 said `-mod=vendor` would fix it. **That was wrong**: the harness is a separate module and does not see the tree's `vendor/` (checked: same error on the Mac with an empty module cache). On my Mac they only ran because its module cache held the dependency files. I copied the needed dependency graph files for x/net, x/sys, x/text, x/crypto and tidwall/* into `/mnt/data/recall1/modcache` and re-ran just B04 and B11 in a second batch (about 2 min later, rotation stopped again). Their first-try files are kept as `*.try1`.
- B07, B08, B09, B10, B19 ran in the first batch with the default module cache; B04 and B11 in the second with `modcache`. The script now sets `GOMODCACHE` from `$BASE/modcache` if it exists and accepts `TARGETS` from the environment. The `-mod=vendor` lines from commit `c721332` are removed in the follow-up commit.

## Next steps (not done)

1. Look at the two fixed-tree findings (B08 parse.go:2343, B19 xpath.go:140) by hand and record the verdict.
2. A longer run (for example 10 min per target) on the 7 targets, as a separate pre-registered experiment, to separate "needs more time" from "cannot find".
3. Decide how to treat the 13 unreachable targets (generator work), separately from recall.
