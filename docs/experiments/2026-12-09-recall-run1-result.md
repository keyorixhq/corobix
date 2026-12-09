# Recall benchmark, step 3: result of run 1 on the 7 reachable targets (2026-12-09)

Private (corobix-private). Rules and targets: `2026-12-09-recall-run-prereg.md` (committed before the run, commit 1f563ce). Engine `crbx-fz 0.1.0-dev` from `engine-chain` at 5ee8c8a, linux/amd64 (sha256 prefix 07a50b897d00a428, same on Mac and pve01), Go 1.27.4, pve01, `GOMAXPROCS=2`, `nice 10`, `GOPROXY=off`. One run per target and side, no retry. Run window 01:42:36-01:52:51 Madrid (rotation stopped for it and restarted by the script). Raw output: `docs/benchmarks/recall-run1/`.

## Per target

| id | side | outcome | detail |
|---|---|---|---|
| B04 | vuln, fixed | **not run: setup error (mine)** | `go.mod` says `go 1.11`, so `vendor/` is not used automatically; package load tried the network and `GOPROXY=off` refused. The tree prep did not set `-mod=vendor`. Not an engine result. |
| B07 | vuln | **not run: engine defect** | generated harness `crbxfz_guard_test.go:225` uses an underscore in a numeric literal (needs go 1.13); module is `go 1.11`, so the harness does not compile. |
| B07 | fixed | ran 60 s, no finding | `go 1.17` module, harness compiled. |
| B08 | vuln | ran, 1 finding | class `superlinear-cost`, rating POSSIBLE VULNERABILITY, `parse.go:2321`, signature `superlinear-cost:no-frames:html.Parse`; 13 s wall. |
| B08 | fixed | ran, **1 finding** | class `unclassified`, rating NEEDS HUMAN, `parse.go:2343`, signature `unclassified:no-frames:html.Parse`; 7 s wall. |
| B09 | vuln, fixed | ran 60 s each, no finding | |
| B10 | vuln, fixed | **not run: engine defect** | same harness compile error as B07 (module is `go 1.12`). |
| B11 | vuln, fixed | **not run: setup error (mine)** | same cause as B04 (`go 1.12`, vendor not used). |
| B19 | vuln, fixed | ran 60 s each, no finding | |

## Against the pre-registered rules
- **S1 (harness generated and validated on all 7 vulnerable trees): not met.** 3 of 7 vulnerable trees ran (B08, B09, B19). B07 and B10 failed on an engine defect (Go-version-dependent syntax in generated code). B04 and B11 failed on my tree preparation.
- **S2 (zero findings on the 7 fixed trees): not decided.** One fixed tree (B08) produced a finding. It is rated NEEDS HUMAN, not a vulnerability, and it is not yet established whether it is a false positive, a different real issue, or the same input reproduced. Cross-replay of the kept crashers against both trees was prepared (`xreplay.sh` on the host) but the pve01 gate said DENY (86/90 C), so it has not run. Until it does, B08 must not be reported as a hit or as a clean fixed side.
- **S3 (found / 7, per class):** no confirmed hit. B08 is a candidate on the vulnerable side but its class on the engine side (`superlinear-cost`) is not the benchmark's class (hang, infinite loop), and the fixed side also reported. B09 (panic) and B19 (hang) ran and found nothing in 60 s.
Prediction check: B04 expected a miss (chain needed), it did not run at all, so the prediction is untested. Hang detection: the engine did report something on a hang-class target (B08), under another class name.

## Findings about the engine (the useful part of this run)
1. Generated harness code needs Go 1.13+ (underscored numeric literal in `crbxfz_guard_test.go`) and fails on modules whose `go.mod` says 1.11 or 1.12. Of the 7 reachable targets, 4 have such a directive (B04 1.11, B07 vuln 1.11, B10 1.12, B11 1.12): old libraries are exactly what the benchmark contains. Fix belongs in the engine (emit syntax valid for the module's language version, or pass `-lang`), then re-run.
2. `quick` loads packages through the module graph and does not use `vendor/` for modules below `go 1.14` unless `-mod=vendor` is set; an offline host needs the flag. The run script should set `GOFLAGS=-mod=vendor` when `vendor/` exists.
3. The recorded B08 class pair (`superlinear-cost` / `unclassified`) shows the rating-class vocabulary of the engine does not map one-to-one onto the benchmark's classes; the rule "class must match" needs a mapping table written before the next run.

## What this run does not show
Nothing about the 13 unreachable targets, nothing about longer budgets, nothing about B04 and B11 (not run), and no recall number: the denominators are not comparable until S1 holds.

## Next (not started)
1. Cross-replay B08 crashers on both trees when the gate allows.
2. Fix the two preparation/engine problems above, then run 2 on the same 7 targets, reported as a separate run (a run after fixes does not replace run 1).
3. Write the class mapping (engine class -> benchmark class) before run 2.
