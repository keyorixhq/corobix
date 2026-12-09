# Recall benchmark, step 2: pre-registration of the first run (2026-12-09, written before any run)

Private (corobix-private). This file is committed before the run. A run after fixes or tuning does not count against these rules; it is reported as a separate run.

## What is tested
Whether the current engine (`crbx-fz` from `engine-chain` at 5ee8c8a, linux/amd64, Go 1.27.4) finds the documented bug on the vulnerable version of each of the 7 targets that the static check (`2026-12-09-recall-static-check.md`) called reachable, and stays silent on the fixed version, under the same budget.

## Targets and symbols (fixed now)
| id | module | symbol (`--target`) | package dir |
|---|---|---|---|
| B04 | golang.org/x/crypto | ssh.ParsePublicKey | ssh |
| B07 | golang.org/x/text | language.ParseAcceptLanguage | language |
| B08 | golang.org/x/net | html.Parse | html |
| B09 | golang.org/x/image | tiff.Decode | tiff |
| B10 | github.com/ulikunitz/xz | xz.NewReader | . |
| B11 | github.com/tidwall/gjson | gjson.Get | . |
| B19 | github.com/antchfx/xpath | xpath.Compile | . |
One symbol per target, the first fuzzable symbol named by the benchmark. Other fuzzable symbols of a target are not run.

## Procedure
- Trees: `~/proj/recall-bench/<id>/{vuln,fixed}` as prepared by `experiments/recall/{prep.py,ready.sh}`; copies, dependencies vendored where there are any; no network on the host (`GOPROXY=off`).
- Per target and per side: `crbx-fz quick --time 60s --target <symbol> --json <tree>/<pkg dir>`, `GOMAXPROCS=2`, `nice -n 10`, one run, no retry. Exit 1 means the engine reported a finding.
- pve01 gate before each run; wait up to 5 minutes while it says DENY, then record the run as not started.
- Recorded per run: engine commit, rc, wall seconds, harness generated and validated yes/no, finding JSON, executions if printed.

## Rules (decided now)
- S1: harness generation and validation succeed on all 7 vulnerable trees. A failure is recorded as an engine defect, not as a missed bug.
- S2: zero findings on the 7 fixed trees. Any finding on a fixed tree is a false positive and is analysed before anything else is claimed.
- S3: report found / 7 on the vulnerable side, per bug class (panic: B04, B07, B09, B11; hang: B08, B10, B19). No success threshold: 60 s per target is short (E3 showed +2.8 points from 60 s on pkcs7), so the count is a measurement, not a pass/fail.
- A hit counts only if the finding's class matches the benchmark's class for that target and the crashing input does not crash the fixed version. A crash of another kind on the vulnerable tree is reported separately, not as a hit.

## Stated expectations (so that they can be wrong)
- B04: expected miss. The documented bug needs `ParsePublicKey` and then `PublicKey.Verify`; the generator builds no call chain for plain functions.
- Hangs (B08, B10, B19): unknown whether the engine's timeout detection reports a long-running input as a finding. If a hang is not reported, that is a result about the engine, recorded as such.
- Everything else: no prediction.

## Not claimed
Nothing about the 13 targets the generator cannot reach; nothing about longer budgets; nothing about other seeds. The benchmark's `harness_reachable` column stays a hypothesis.
