# Fuzzing backlog: one list for Corobix and Keyorix fuzzing

Reconciled 2026-12-18 against GitHub (keyorix, corobix-private, fuzz-corpus) and the harness backlog. This is the only fuzzing backlog. `~/proj/prompts/BACKLOG.md` keeps the Keyorix product roadmap and points here for fuzzing; `~/proj/BACKLOG-GENERAL.md` has no fuzzing items; the `br-test/fuzz-*` BACKLOG.md files are copies of the keyorix one. Old sections 1 and 2 (long branch and session histories) moved to `docs/BACKLOG-ARCHIVE-2026-12-18.md`.

Every row says which repo gets the PR. Nothing public (upstream issues, comments, disclosures) without the owner's explicit "da".

## 1. Waiting for the owner

| Item | Repo | What is needed |
|---|---|---|
| ENG-SAST-EVAL (Cisco ai-deep-sast vs our confirmed bugs) | corobix-private | API key made by him with a provider-side spend limit; never pasted into chat |
| First AI-guided harness experiment (AIH, real model calls) | corobix-private | amount (about 50 EUR as orientation), where the isolated zone lives (proposal: new unprivileged LXC on pve01), then his "da" |
| MEASUREMENT-DAY 2026-12-18 on Scaleway EM-B212X-SSD (fr-par-2, server `keyorix-measure-day`, delivered 2 x Xeon E5-2640 v3, 16 cores, 251 GB): runbook `docs/runbooks/measurement-day.md`; in progress. Ran: calibration at the start (microbench spread under 0.5 %). First ENG-3 target `configspace.ParseModel` unusable (control fails: superlinear-cost on unchanged code), `auditverify.ParseRetentionAnchorValue` used instead. Open: ENG-1V, PD2, timing (waits for TIMING-MEASURE-1), calibration at the end; the server is deleted only on the owner's word | corobix-private | |
| ENG-1V: `health --callees` end to end on h02, h04, h08, h15, h19 | corobix-private | an isolated runner; the Scaleway server is gone (no servers in any zone on 2026-12-18), so this needs the LXC above or a new Scaleway server on his "da" |
| ENG-13 / ENG-11 / ENG-12 real runs | corobix-private | his "da" (+ GATE=ALLOW), isolated zone for generated code |
| LICENSE-1 lawyer review of FSL-1.1-ALv2, then ENG-PUBLISH | corobix-private | not started; nothing published before |
| Upstream filing: gotenv quadratic StrictParse, go-redis OOM from declared bulk length, go-yaml (YG2, C1 control chars), pro-bing, go-sdk, cbor F2 | third-party | decision per item; drafts exist |
| keyorix #5637 (LICENSING.md wording, HOLD) and #5689 (ADR-061 amendment) | keyorix | wording / review |
| Cloud account for mutation runs (MUTD-3, weekly mutation off pve01), Scaleway startup programme | keyorix | startup-programme account |
| R0.9: rotate or disable DB role `difffuzz` | keyorix lab | his action only |
| jsonparser reminder 2026-12-23; CAL-1 enforce flip not before 2026-12-26; jsonschema #304 maintainer reply | various | dates |
| dashdiag hostile system-view adapter | dashdiag | deferred by him |
| OSS-FUZZ-APPLY-1 | keyorix | WAIT until Keyorix has users |

## 2. Running now (2026-12-18)

- AIH-RECALL run 4 on pve01 (22 rows x 2 sides x 3 reps x 10 min), then AIH-E4 (planted pkcs7 defects, 16 patches), then ESEED2 (token seeds, offline measurement), chained by waiter scripts in `/mnt/data/wave8`. Pre-registrations are in the project docs of 2026-12-17.
- keyorix PR #5715 (aws-iam client and revoke checks) in review; EFSAML1 (JWKS and SAML email, #5607 item 1) is built on pve01 and still needs Mac verification and a PR.
- Open PLANT-1 PRs #5143-#5154 in keyorix are DO NOT MERGE planted-defect carriers, kept on purpose.
- FLAKE-DIAG-1 (read-only diagnosis of #5679 and #5642) in the harness; report goes to `~/proj/prompts/reports/`.

## 3. Still to build (confirmed open on 2026-12-18)

| Item | Repo | Notes |
|---|---|---|
| PD2 resume: 14.6 more clean worker-hours of `FuzzStorageBackendDifferentialV2` (7-minute chunks, CT 270, cached 3,294-entry corpus) to reach the 20 h negative-result target | keyorix | needs pve01 gate and his "da"; low priority |
| HANDLER-ORACLE-1 (queued in the harness 2026-12-18, independent of HARDMUT-1): recount and add generic oracles for the top 10 uncovered operations; ORIGINAL ROW: Handler fuzzing with generic oracles: attach non-5xx, OpenAPI validity, canary-secret and REST/gRPC parity oracles to the authzdiff operations that still have no oracle family (V5 rank list, 134 uncovered operations at the last count) | keyorix | agent sessions, code only; start after HARDMUT-1 so the benchmark exists; first re-count what is still uncovered |
| Queued 2026-12-18 in the harness: ORH-COVERAGE-3 (oracle-health entries for up to 8 more targets), FUZZ-HARNESS-GAPS-1 (CANARY-TOK1 + HW-ROLLBACK1); on pve01 after ESEED2: ERCONV1 (converter from oracle-health output to the parity gate's `id<TAB>word`, ENG-RIG-3) | keyorix / corobix-private | code only; the parity run itself needs the owner's yes and the gate |
| TIMING-MEASURE-1: dudect-style timing measurement tool for PAT/token/MAC/password compares and pre-auth lookups, with null and positive controls, plus a runbook (queued in the harness 2026-12-18); the real measurement runs later on a dedicated Elastic Metal server | keyorix | order/delete the server only on the owner's word |
| SSO-STATE-AUDIT-1: table of SAML/OIDC/SSO flow steps x hostile-IdP behaviours, which are covered by a fuzz target (docs only, queued in the harness 2026-12-18); NOT COVERED cells become rows here | keyorix | candidate product findings go to the owner, not fixed in the session |
| Result analysis of run 4 and E4, result docs for talks | project docs | thresholds are pre-registered |
| ESEED2 verification and PR | corobix-private | after its run |
| ENG-CLEAN: `health` leaves the killing input in `testdata/fuzz` and later copies see it as a seed | corobix-private | reproduced 3 of 3, no fix found on main |
| ENG-3 scaling measurement, ENG-TELEM-2 beyond T3, ENG-RIG-3 later steps, ENG-PLANT-2 leftovers | corobix-private | see section 5 |
| Hostile `kx` fuzz targets not yet plantable by oracle health: FuzzKeyLifecycleProcess, FuzzConcurrentOpsLinearizable, FuzzSoakOperationSequence, FuzzCanaryRouteSweep, FuzzUpgradeMigration*, FuzzCrossReplica*, FuzzScheduleInterleavings, FuzzStorageIface*, FuzzCrossDialect, FuzzNoREC, FuzzTLP | keyorix | status from 2026-12-04 list; some may have been added by the oh-batch stack since, re-check before picking |
| BUMP-CHECK (ETBUMP1): `crbx-fz bump-check`, vdiff of old against new version for the libraries a go.mod change touches, on the inputs we already keep; Markdown table for a PR comment, digest-only, non-blocking (leads, never called regressions). Queued 2026-12-18 on the pve01 engine queue after ETGATE1 | corobix-private | the CI step in keyorix is only proposed in the runbook; the owner decides |
| DUALV1 part 2: live differential fuzzing of old and new version of a library in one process | corobix-private / keyorix | design note only (in ETBUMP1); build selectively (pkcs7, saml, jwt first) after the first bump-check results show replay is not enough |
| CANARY-TOK1, HW-ROLLBACK1 (queued as FUZZ-HARNESS-GAPS-1), DUALV1 (waits for a trigger: a library pinned back on purpose; nothing to do today, `vdiff` already covers the x1-vs-x2 differential) | keyorix | not urgent |
| ENG-9, ENG-GOMU, MUTD-1/2/3 | corobix-private / keyorix | not urgent, MUTD blocked on cloud account |

## 4. Closed or confirmed done since 2026-11-20 (verified on GitHub 2026-12-18)

The old section 1 listed these as "pushed, PR on his word" or "open"; all are merged in keyorix unless noted.

- V5EXT5 #4526; V5-EXT-AUTHZDIFF-1 (ports V5EXT6..9) #4787; V9 nightly strict gate #4564 (+ verification #4782); PBG1 #4774; PBG2 #4792; libknown1-3 #4529, #4527, #4528; AI-T2 #4784; AI-T3 #4781; T2 protobuf grammar mutator #4773; K12 timing invariants #4772; DEPMATRIX1 #4778; KFZFIX1 #4541; WA1 COSE re-encode #4540; JF4 #4408; V7 egress parity #4791; V3 KEK lock split and V3-KEYLIFE-1 (confirmed on main).
- Oracle health: ORH-1, ORH-2, ORH-3 #4769, ORH-NIGHTLY-1 #4762 (nightly on pve01), ORH-FIX-1 blind spots, TARGETS-MARKERS-LINT-1 (commit 72d231f055).
- FAULT-IO-1 #4745; KEYCOMMIT-1 #4742; KEYCOMMIT-2 #4752; SOAK-1 #4749; RESTORE-XVER-1 #4795; SQLITE-DEK-EPOCH-1 #4764; migrate hostile-source #4144; I1 multi-process PG races #4364 and report #4488; RESGUARD-PAR-1 #4783.
- corobix-private #77, #79, #80 merged; no open PRs there.
- fuzz-corpus: 0 open issues.
- PERF-FIX-4 / fuzz seeds v2: stale (done, #3219). Scaleway `heldout-bench` server: no longer exists.

## 4b. Branches missing on GitHub: checked on pve01 and the Mac (2026-12-18)

None of these branches exist on GitHub any more (keyorix, fuzz-corpus, corobix-private all return 404), but the commits are still in the clones on pve01 (`/mnt/data/oh/rt110` and siblings, `/mnt/data/wave6/pd2-repo`) and, for P7T2, in the Mac's fuzz-corpus clone. Result:

- LS0-LS6 pkcs7 library-surface pilot: content is already on keyorix main (LS5-DECISION.md, the INV-LIBCONF-pkcs7-* invariants, decrypt_pkcs7 harnesses). Nothing to do.
- V5EXT7/8/9 (11-13 commits each): superseded by V5-EXT-AUTHZDIFF-1 #4787, which ported them. Nothing to do.
- SG1 (`fuzz/sg1-field-weighted-mutation`, 30b6256f6) and SG2/G3 (`fuzz/sg2g3-milestone-pruning-experiment`, 8e0d5480d): negative-result experiments, marked DROP. Write-up collected into project docs 2026-12-18; branches stay on pve01 only, no PR.
- PD2 backend-diff scale campaign (`fuzz/pd2-backend-diff-scale`, 41089b6d0, local also in `/mnt/data/wave6/pd2-repo`): one commit, only `.scratch/REPORT.md` and run logs. Report collected into project docs 2026-12-18 (`claude/2026-12-18-pd2-...`). NOT a finished negative result: 5.42 of 20 clean worker-hours, see section 3.
- P7T2 pkcs7/timestamp re-run (`fuzz/p7t2-rerun-pkcs7-timestamp`, a002ed72d, fuzz-corpus clone on the Mac): 10 chunks x 480 s, about 88M execs, 0 findings. Collected into project docs 2026-12-18; closed. Suggestion from the report: weekly rotation slot for the four heaviest targets.
- I5 long soak and K8K11 scope verification: verification only, never had a commit. Closed as "confirmed, nothing built" (Postgres soak leg was skipped; SOAK-1 #4749 covers the harness).
- Local-only third-party drafts LIBKNOWN4 (azcore), LIBKNOWN5 (smithy-go), YG2 (go-yaml): never public.

## 5. Engine and fuzzer items (carried over from the old section 3; statuses are as written there and were not re-verified row by row except where sections 1-4 say otherwise)

| Id | What | Priority | Notes |
|---|---|---|---|
| ENG-5 | `crbx-fz health`: classify survivors (equivalent / reachable but unobserved / not reached, using coverage) so the 35 distinct AI-4 survivors need no manual read | done on branch eng-health/survivor-classes-1 (class on top of #81 reach) | first of the engine items; order below is the working order; brief SESSION-ENG-SURVIVORS-1 (stacked on #80) |
| ENG-CLEAN | `health` left the killing input in `testdata/fuzz`, so later copies saw it as a seed | DONE, on main (`health/corpus_test.go` `TestCopyOrderDoesNotChangeVerdicts`, verified 2026-12-16; wrongly listed as open on 2026-12-18 and corrected the same day) | remaining: re-measure the AI-HARNESS-3/4 health numbers after the fix (a run: needs the owner's yes and the gate) |
| ENG-2 | Planted defects in the engine: apply patches like AI-HARNESS-5 P01-P20 and report the kill rate as one command (today `experiments/ai-harness-5/*.sh`) | done (`crbx-fz plant`, on main); leftovers (ENG-PLANT-2) also done | makes held-out runs repeatable; needed to measure ENG-10/11; brief SESSION-ENG-PLANTED-1 |
| ENG-PLANT-2 | Leftovers of `crbx-fz plant` (cache carry-over, rerun on harness-error, `undefined:` handling, env scrub) | DONE, on main (verified 2026-12-16; guards `TestFuzzCacheIsCleanPerRun`, `TestRerunOnHarnessError`, `TestSeedOutcome`, `TestHarnessEnvironmentIsScrubbed`) | none |
| ENG-EXP | `crbx-fz export-features` (one row per kept crashing input, no bytes) | done in draft PR #84 | |
| ENG-10 | SAST stage (gosec / Semgrep / CodeQL) as a candidate source into the triage loop | design and wiring done (`docs/design/2026-12-16-sast-candidate-source.md`, `engine/sast`, `crbx-fz sast-import`); measurement on real scanner output is the owner's run | measure on the planted defects: which SAST sees, which only fuzzing sees. Idea from the NDC Security workshop agenda (Feb 2027) |
| ENG-11 | LLM post-processing of SAST output (drop false positives, show the data path) with more code context around the finding | tool done, on main (verified 2026-12-16): `ops/sastllm` (`run`, `eval`, `--passes N`, `--model-env`), PR #98; tested with a fake model only, no real model called | the measurement on planted defects (FP/FN) needs a real model: the owner picks model, key and spend limit |
| ENG-12 | Comparison SAST vs LLM review vs fuzzing on one defect set | tool done, on main (verified 2026-12-16): `ops/compare` (reads the outputs of `sast compare`, `sastllm eval`, `plant` and a review file; runs nothing) | needs the real inputs from ENG-10/ENG-11 runs and a review file; material for the talks |
| ENG-SAST-EVAL | Measure an open-source AI SAST tool against our confirmed bugs: ai-deep-sast (Cisco, Apache-2.0; fast scan = Semgrep + local 8B triage, deep scan = tree-sitter + frontier LLM through an OpenAI-compatible API). Question: does the deep scan find any of the maintainer-acknowledged bugs (pkcs7 KFZ-2026-001/002/003, saml 006/007, go-redis 080, azcore 009) in the vulnerable versions, where Semgrep and gosec find none? Order: pkcs7, saml, go-redis `internal/proto` only, azcore last | should be done, postponed by the owner 2026-12-12 | the fast scan is triage-class like `ops/sastllm` and cannot find new bugs, so only the deep scan answers the question. Needs from the owner: an API key with a spend limit set in the provider console (proposed ceiling 25 USD in total; the tool has no hard cap, so the run is stopped by hand at the ceiling) and his "да". Public libraries only, never keyorix code. Free indexing already checked (pkcs7 ~200 functions, saml 412, azcore 842, go-redis 5727 whole). raptor (executes generated code) only on pve01 in an isolated zone after a separate "да" and `GATE=ALLOW`. Results feed ENG-12 |
| ENG-7 | Features-only export of runs (hash, length, class, oracle, time, defect id), never crash bytes | should be done | registry rule: no crash bytes in reports; brief SESSION-ENG-EXPORT-1 |
| ENG-3 | `--jobs N` for `health`/`quick` | code done on main (pool, flags, private harness dirs, order and signal tests; 2026-12-17: per-unit TMPDIR, `--private-cache`, `quick --telemetry`, byte-identical-report test); the scaling measurement is not done | measurement of scaling: after the 2/4/8-core scaling test on the Scaleway run (2026-12-11) |
| ENG-8 | Run telemetry in the engine (execs/s, time to kill, CPU/memory) | done (PR #86): per-copy metrics in `crbx-fz health` | today only the Scaleway driver script collects it |
| ENG-TELEM-2 | Run telemetry for every rig: `engine/telemetry` (schema 1: `manifest`, `host.jsonl`, `events.jsonl`, `results.jsonl`), `crbx-fz record -- CMD`, `record report`, `--telemetry` on `plant` and `health` | T1-T3 done (PR #88); checked 2026-12-11 on main (Mac: full tests) and on pve01 (Linux sampler, report); remaining: T4 `gate.sh` on the same sampler, T6 bash writer for keyorix `fuzz-runner.sh` and oracle-health (must pass the golden vector in `engine/telemetry/testdata`), outcome words to the unified vocabulary (ENG-RIG-3), host sampling on macOS not planned | corobix side is finished for now; T4 queued 2026-12-18 as ETGATE1 on the pve01 engine queue (gate-v2.sh, not deployed by the session); T6 queued as TELEM-T6-1 in the Mac harness (keyorix bash writer, golden vector) |
| ENG-RIG-2 | `crbx-fz targets` reads keyorix `targets.conf` (`pkg|FuzzFunc|fuzztime`) and `BUDGET.tsv` (read only) | done in a draft PR; checked on the real keyorix files: 459 targets, 0 warnings | step 2 of the one-rig plan |
| ENG-RIG-3 | Unify oracle-health (bash) and `plant`: `plant --mode seeds`, marker check and WRONG-MARKER, skip/heavy, entries.d adapter, parity gate on the same entries | steps 1-3 built on main (`engine/outcome`, `engine/plant` seeds/entries, `engine/entries`, `engine/parity`, `crbx-fz parity`; checked 2026-12-17: tests green); open: a real oracle-health output sample plus converter to `id<TAB>word`, then the owner's parity run | answers recorded in the design doc (keyorix `targets.d` stays the source; dashdiag after keyorix; first parity run on pve01 with his yes and GATE=ALLOW); step 4 (runner wrapper) is decided only after the parity gate |
| ENG-9 | Minimization time in `quick` as a setting | not urgent | measure first; `health` already runs without minimization |
| ENG-13 | Remediation with verification: a patch counts only if the harness failed before it and passes after | tool done, on main (verified 2026-12-16): `ops/remediate`, tested with a fake model only | runs generated code: real runs only in an isolated zone, with the owner's yes; no real model called yet |
| ENG-1V | Check `health --callees` end to end on a real harness (h02, h04, h08, h15, h19) on the isolated runner | should be done | PR #80 is unit-tested only |
| ENG-AIH | AI-generated harnesses for hard signatures | step 1 machinery done, on main (verified 2026-12-16): `ops/aiharness` (plan, reply extractor, text safety check, stages, audit record, report; engine-has-no-model-client guard), fake model only; the first experiment (design note section 4: 20 functions, one fixed Sonnet-class model, up to 3 attempts; success at least 10 of 20, stop below 6, limits are guesses) is not run | needs the owner's choice of model, spend limit and isolated zone; generated code is untrusted: run only in isolated zones, compile-only on the Mac. AI-HARNESS-3/4/5 are the first measurements |
| ENG-GOMU | Mutation testing via gomu (not gremlins: its diff mode is broken) | not urgent | last in the agreed order |
| AIH-HELD | Held-out analysis of AI-HARNESS-5 against the pre-registered thresholds | done 2026-12-11 (Scaleway, single run, 60 s fuzz): AI-4 killed 11 of 20 (0.55), fitted-to-mutants by the pre-registered rule (criterion 3); AI-3 0 of 16 (post-hoc repair of the toml control: 0 of 20); the 9 AI-4 survivors repeated twice with no flips; Decrypt and VerifyWithOpts only 1 kill each | results in `~/proj/work/AI-HARNESS-5/scaleway-run1/RESULT.md` and `scaleway-run2/RESULT2.md`; re-measure health numbers after ENG-CLEAN; server deleted |
| AIH-E4 | E4: planted pkcs7 defects against the engine chain harnesses (PKCS7 16 patches ready, not run) | should be done | needs the owner's "да" and `GATE=ALLOW` on pve01, or run on the isolated Scaleway server |
| AIH-RECALL | Recall benchmark run 4 | should be done | runs 1-3 done; needs the owner's "да" and gate |
| ENG-PUBLISH | Engine release prep: findings of the publish check (2026-12-08) and the lawyer review LICENSE-1 | should be done | nothing public without the owner's explicit "да" |
| DUALV1 | Fuzz both the pinned and the latest version of a library (x1/x2): `-next` module, allowlist row, x1-vs-x2 differential, 70/30 budget | not urgent, should be done | trigger: first library pinned back; allowlist is empty today. Write-up in the Keyorix project docs, `2026-11-20-fuzzer-backlog-dual-version-fuzzing-DUALV1`. 2026-12-10 (VDIFF-SMOKE-1): the x1-vs-x2 differential part is done by `crbx-fz vdiff` (replay of kept inputs, smoke-tested offline on four libraries, stable, no false alarm). 2026-12-17 (EDUAL2): built, offline-tested on invented fixtures, never run on real libraries: the shared corpus feeder (`crbx-fz vdiff-feed`), the nightly driver (`crbx-fz vdiff-night`, dry run by default, `--run` needs `GATE=ALLOW`) and the fuzzed version in the finding record (`library_version`, mapped at registry intake). Still open: the `-next` sibling modules and their weekly sync, the allowlist row, the 70/30 budget split. vdiff compares results only for plain values: a pointer or struct result (`*Config`, `*PKCS7`) is compared on the result word alone |
| CANARY-TOK1 | Give `FuzzCanarySecretLeakage` a rejected token that is itself a canary: a revoked PAT or session (or a real canary token with one character changed) presented in `tokenFor`, so an echo of a rejected token on the 401 or in the log is seen | should be done | found 2026-12-01 by an oracle-health plant (`server/middleware/auth.go`, 401 "Invalid or expired token" echoing the token): MISSED, because the harness's "garbage-token" is the fixed string `garbage-not-a-real-token`, not a canary, so the scan cannot tell it was echoed. Not a product bug; a harness blind spot. Once fixed, re-add the plant as an oracle-health entry (`http-canary-invalid-token-echoed`). Related: the harness never sends a request that reaches the update handler's error log as a non-admin (the route gate stops it first), so a value logged there is unreachable by design |
| HW-ROLLBACK1 | Give `FuzzBackupRestoreRoundTrip` a rolled-back restore: back up, advance the audit chain, back up again, then restore the OLDER archive over the newer host and require the refusal that the witness and the archive's embedded high-water mark exist to produce | should be done | found 2026-12-01 by an oracle-health plant (`server/admin/backup.go` `readAuditHighWater` returning an empty mark): MISSED, because the round trip only restores into a fresh directory, so a backup that records no high-water mark passes every oracle. Not a product bug; a harness gap. Once fixed, re-add the plant as `admin-backup-highwater-dropped` |

## 6. Follow-ups from findings and triage

- Carried over from the 2026-12-11 working session (taken from my own session notes, **not re-verified**): fuzz-corpus #362 (KFZ-2026-235), #359, #361, #358, #355; #348 id collision; keyorix #5408; VDIFF-SWEEP-1 (tooling complete on the branch eng-vdiff/sweep-driver-1, not yet merged: `vdiff-plan --newer/--trees/--ids`, `vdiff --focus-max`, `crbx-fz vdiff-sweep`; runbook docs/runbooks/vdiff-sweep.md; the sweep itself is NOT run and needs the owner's yes and GATE=ALLOW; open: the kept-input directories per target and the TREES download are the owner's to provide); AI-triage improvement items that need the owner's decision; reminders: jsonschema #302 on 2026-12-17, jsonparser on 2026-12-23. Check each against GitHub before acting and replace this line with one row per item.
- Registry: add records (or append to KFZ-2026-153) for cb1 F2 (colliding `map[any]any` keys) and the js1
  `Validate` stack-overflow finding. A follow-up to the cbor maintainer about F2 only on Andrei's word, same private
  channel, not a public issue.
- ~~dashdiag: apply the DS1-F4 and F6 fixes; decide NET1-F1~~ — checked 2026-11-21: all three already applied
  on `origin/main` via commit `dc8bca4` (2026-11-17, "DS1 last-wins/strict-parse fixes; mcp: close NET1-F1
  symlink escape (#1206)", confirmed ancestor of main tip `6a31497` via `git merge-base --is-ancestor`): DS1-F4
  (`checkLoginDefsField` in `internal/cis/rules.go` now takes the LAST matching assignment and rejects
  missing/non-numeric values and `PASS_MAX_DAYS -1`), DS1-F6 (`parseProcStart` in
  `internal/baseline/since_deploy.go:386` now bound-checks `startTicks/100` against
  `math.MaxInt64/int64(time.Second)` before the duration conversion), NET1-F1 (`dsd mcp`'s 5 path inputs now
  routed through an `*os.Root`-confined open, `cmd/mcp.go`). Remaining open: upstream reports for pro-bing and
  go-sdk (not yet filed).
- Upstream filing decisions: go-redis OOM from an unguarded declared bulk length; go-yaml v4 C1 control
  characters (check the registry first, a comment was drafted 2026-11-16).
- ~~Harness fixes proposed 2026-11-15~~ — checked 2026-11-21, both already applied on `origin/main`:
  `server/authzdiff/harness_test.go`'s REST (line ~207) and gRPC (line ~233) legs both carry the
  `(#118.)` rate-limiter-as-n/a fix; `authcache_differential_fuzz_test.go` has
  `acdMaxBcryptOpsPerKind`/`acIsBcryptHeavyOp` plus `#119` regression tests. Nothing to do.
- 2026-11-27 check on upstream silence: goxmldsig #209/#210, charmbracelet/x #1046/#1026/#1037 (scheduled task set).

## 7. Infrastructure and operations decisions

- Scaleway: voucher EUR 77.41 (2026-12-11); balance in the console 76.70 EUR on 2026-12-18 (the billing API's discount list is empty and does not show it; account abeshkov@keyorix.com), project `keyorix-bench`, `scw` configured on the Mac; apply to the Scaleway startup programme (owner wants a 1-year API key for that). Runs of generated code go only to the isolated server or fz-runner: no secrets on it, SSH only from the owner's IP, outbound closed, `GOPROXY=off`.
- pve01 gate: no benchmark or fuzz runs without `GATE=ALLOW` from `gate.sh` (it denies at temp_avg >= 86 or temp_max >= 90; a 2-core fuzz load trips it within 1-2 minutes). Heavy or long runs go to Scaleway.
- Harness `watchdog/MODE` was `drain` when this was written in November; on 2026-12-18 it is `mix` with 4 slots (`watchdog/GO-SLOTS`) and sessions go through `watchdog/READY.txt`; `libsfuzz.service` on pve01 stays stopped.
- `libsfuzz` (pve01): keep off. Decide: run only in a night window (22:00 to 03:30 Madrid, `Nice=15`,
  `PARALLEL=2`, `CPUQuota=200%`, away from the DAST window) and make `gate.sh` count it.
- Weekly pin sync: launchd job on the Mac (Monday 09:17) opens one PR in corobix; after a merge, run
  `deploy/deploy.sh libs-extra` (and `libs`).
- Keep pve01 to 3 or 4 parallel sessions; fuzz in foreground chunks of at most 540 s.

## 8. Not building, and what would change that

Reviewed 2026-12-18 after the harness became much cheaper to build with. Writing code is cheaper now; validating it is not (pve01 thermal gate, one session at a time, owner review). A "no" moves to the backlog only when there is a named class of defects the current tools miss (measured on the hard-mutant benchmark from HARDMUT-1), the cost is bounded, and the protocol is fixed before measuring.

Not building (permanent):
- Firmware/kernel fuzzing; hardware/data-sensitive fuzzing; GUI or browser-driven fuzzing of the SPA.
- Fully autonomous fuzz-triage-patch-merge agents. A human signs off every merge and disclosure.
- LLM as the only severity verdict. An LLM severity proposal on top of deterministic evidence, with human sign-off, is built (AI-T1).
- Fuzzers without any oracle that only look for panics (Recovery middleware hides them, so they are noise). Handler fuzzing with generic oracles is NOT in this list, see section 3.
- Generic byte fuzzing of stdlib parsers (Google covers them; nothing found in 2.7 h). Fuzzing Keyorix's own use of them stays (V2, V4, done).

Not now, revisit on a trigger:
- Hybrid symbolic/concolic execution for Go: no mature Go tool, a research project. Cheaper substitutes first: token seeds (ESEED2), libFuzzer engine with CMP tracing (G1), an LLM in place of a solver. Trigger: the hard-mutant benchmark shows hard mutants blocked by magic-value comparisons.
- Protocol state-machine inference (automata learning of the other side's behaviour): pointless where Keyorix controls both sides (CLI/SDK to server; the model is known). SAML/OIDC/SSO is NOT in that class: the IdP is the other side and we do not control it, but it is covered by about 30 Keyorix targets (parsing, XSW, algorithm confusion, hostile JWKS and discovery, provenance, linking, first-federation race). What may be missing is the flow STATE across steps under a hostile IdP (replay, unsolicited response, foreign state/nonce, code reuse); SSO-STATE-AUDIT-1 (2026-12-18) builds that coverage table. Learning automata stays out until a protocol appears that we neither control nor already parse ourselves.
- Side-channel-guided fuzzing (feedback loop driven by timing): blocked by hardware, not code (pve01 is hot and shared, timing noise). K12 stays a calibrated one-off. Plan decided 2026-12-18: first a one-off dudect-style measurement (TIMING-MEASURE-1 builds the tool, with null and positive controls) on a dedicated bare-metal server (Scaleway Elastic Metal, hourly, about 0.09 EUR/h for the smallest range); order and delete only on the owner's explicit word. The same tool can be re-run on the provider VMware VM as a coarse second opinion. A timing-feedback fuzzer is built only if the measurement finds a leak.
- SG1, SG2/G3, keyorix #4041: see the entries below; retry on the hard-mutant benchmark.

Added 2026-12-18 (decided or measured since the old list):

- EGEN1 (generator-shape coverage of the benchmark): cancelled 2026-12-18. Its premise ("the engine statically reaches 7 of 20") was stale; run 3 fuzzed all 22 rows. Real levers are time and repeats (run 4), seeds (ESEED2), oracles, AI-guided harnesses.
- SG1 field-weighted sampling of the authzdiff case space: dropped 2026-11-20, 0 of 5 plants reached the 1.5x bar (1.00-1.05x), because 97 percent of cases were already high weight. Revisit only with a different signal.
- SG2/G3 milestone-predicate pruning: dropped 2026-11-21, 10/10 vs 10/10 kills. Not a verdict on the idea: the mutant was killed by the seed corpus before fuzzing started. **Revisit after HARDMUT-1** on the frozen list of hard mutants (seed-surviving, fuzz-killed in 20-80 percent of trials).
- keyorix #4041 authz tuple novelty feedback: no measurable effect; same revisit rule as SG2/G3.
- Dictionary-based token knowledge for Go native fuzzing: not possible (the engine has no dictionary support); token knowledge reaches the fuzzer only through seeds (ESEED2).
- Third-party defect drafts (LIBKNOWN4, LIBKNOWN5, YG2): never public without the owner's explicit "da"; kept local only.

