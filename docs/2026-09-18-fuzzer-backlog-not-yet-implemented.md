> **Open items now live in `BACKLOG.md` (short list, reconciled 2026-11-20). This file is history and reasoning; do not track open items here.**

# Fuzzer backlog (2026-09-18, status reconciled 2026-11-18)

Everything from the frontier plan (`2026-09-17-novel-fuzzing-frontier-and-breakthrough-ideas`),
the specced index (`2026-09-17-next-fuzzers-specs-index`), and the deferred/follow-up notes.

Discipline for anything picked up here (unchanged): differential / metamorphic / bounded-work /
fail-closed oracles only (assert the non-false-positing direction), red-proof every invariant before
trusting green, `scripts/fuzzing/targets.d/` conf per new keyorix target (dashdiag discovers),
DCO `-s` + no attribution, scope to the actual call path. Any real find: adversarial verify, then the
FINDING workflow (write-up + reproducer, human review), never a silent auto-fix. Reproducer bytes and
fuzz seeds for third-party or candidate-security findings go to the private fuzz-corpus `crashers/`
tree, never into a public PR.

**See also** `claude/2026-11-17-ai-guided-security-review-architecture.md` — the broader architecture
for a post-fuzzing "AI-guided continuous security review" system (semantic understanding, target
selection, triage, exploitability, reproduction, PoC/regression-test generation, patch validation,
coordinated disclosure prep), built on AI-T1–T4 below plus `fuzz-harness` and
`keyorix-audit-tooling` — including two silently-broken signal sources (DAST on pve01 since
2026-09-23, fuzz-harness continuous rotation on both vCD boxes since 2026-09-18) found while writing
it. **The DAST half was repaired on 2026-11-18, see the first update below.**

## Update 2026-11-20 (evening): V9GATE + K8K11 pve01 sessions, push sweep, v5ext3 confirmed stale duplicate

Two short unattended pve01 sessions, launched alongside the already-running `fixpve` conflict-resolution
session (host stayed well under gate.sh thresholds throughout — 65-69C, load ~1.4, 27G mem free):

- **V9GATE** (`fuzz/v9-nightly-strict-gate`): closed backlog item V9. Found `osOracleTypedError`'s "every
  error body is leak-free" property is proven only via the deterministic `TestOSFErrorMapperCensus` census
  test, not via `FuzzOpenAPIStateful`'s fuzzed corpus — two separate mechanisms, not one. No nightly-cadence
  CI wiring existed for the strict gate; proposed one at `docs/fuzzing/v9-nightly-strict-gate.workflow.yml.proposed`
  (not enabled). Full analysis at `docs/fuzzing/v9-status.md` on the branch. Committed, pushed 2026-11-20
  (sha `0595dbcd2`), no PR yet.
- **K8K11**: closed backlog items K8 and K11 with red/green proof rather than assertion. `FuzzAuditCompleteness`
  (K8) and `FuzzOwedAuditRevocations` are confirmed SEPARATE mechanisms (completeness vs. revocation-path fault
  tolerance); K8's oracle fires on a planted best-effort-audit-write regression. `FuzzKEKRotationCrashConsistency`
  (K11) covers passphrase rotation only (7 crash points); `FuzzCombineKEK` (Shamir) and `internal/rotation`'s
  dynamic-credential rotation fuzzers are unrelated and out of K11's scope. K11's data-loss oracle fires on a
  planted pending-salt regression. Both CLOSE, scope confirmed, no commit needed (verification only).

Separately, swept every pve01 session directory for git state never pushed to the real
`github.com/keyorixhq/keyorix`, because several clones' configured `origin` turned out to be another local
clone or the `/mnt/data/keyorix-main.git` mirror rather than GitHub — `git status`/`ahead-of-upstream` against
those gives a misleading "ahead" count. Checked every session against the real GitHub ref directly
(`git ls-remote` / explicit fetch from `https://github.com/keyorixhq/keyorix.git`):

- Already on GitHub, no action needed: `pbg2`, `depmatrix1`, `v5ext6b` (= current tip of
  `fuzz/v5-authz-model-extension-6`; the separate `v5ext6` clone is just a stale earlier checkout of the same
  branch, superseded), `kfzfix1`, `v5ext4`, `v5ext5`, `wa1`, `ait3` — local commit is an ancestor of (contained
  in) the current GitHub tip in every case; the branch has since moved further ahead on GitHub itself.
- Genuinely never pushed, pushed now (branch created, no PR): `v9gate` (`fuzz/v9-nightly-strict-gate`),
  `v5ext7` (`fuzz/v5-authz-model-extension-7`, from the 2026-11-20 12:45 Madrid batch alongside wa1/yg2),
  `pbg1` (`fuzz/pbg1-protobuf-grammar-grpc`), `libknown1` (`fuzz/libconformance-known-classes`), `libknown2`
  (`fuzz/azurekv-bounded-work`), `libknown3` (`fuzz/awssm-bounded-work`). Spot-checked all six for AI
  attribution lines before pushing — none found. Pushed via the operator's own `id_ed25519` key (authenticates
  as `aibeshkov`), since each clone's local `origin` could not push (HTTPS with no credential helper, or a
  local-path remote).
- `v5ext2` (`fuzz/v5-authz-model-extension-2`) is also genuinely unpushed, but deliberately left alone: its
  content likely overlaps #4522 (same as the v5ext3 finding below) and needs a human check before pushing, to
  avoid creating a duplicate/competing branch.
- **`v5ext3`** (`clean/v5ext3`, target branch `fuzz/v5-authz-model-extension-3`): 7 local-only commits, never
  pushed. Confirmed by direct file diff against #4522's current GitHub tip that this is a **stale duplicate,
  not missing work, and strictly behind, not merely different**: `internal/core/access_review_campaign.go`
  diffs empty (byte-identical). `server/authzdiff/ops_v5ext3_test.go` differs only in that GitHub's tip
  already uses `slices.Contains` where the local pve01 draft still has the older manual-loop equivalent —
  GitHub is the more-modernized side, nothing to port from local. `internal/core/actor_active_entrypoints_test.go`
  differs because GitHub's tip has an *extra* test case (`AssignUserRole`, with a comment tying it to
  ERRMAP-TAILS-NOV-4) that the local draft never had — GitHub is more complete, not less. Checked the diff
  direction explicitly both times rather than assuming "differs = needs reconciling"; nothing to apply either
  way. **Do not push.** Noted in `BACKLOG.md` section 1 so this isn't re-investigated.

## Update 2026-11-20: DUALV1, fuzz both the pinned and the latest version of a library

Status: **backlog, not urgent, should be done.** Full write-up: `2026-11-20-fuzzer-backlog-dual-version-fuzzing-DUALV1.md`
(in the Keyorix project docs).

- **Problem:** library L is shipped at x1, upstream has x2, and we cannot upgrade because of another dependency.
- **Decision:** fuzz both. x1 (shipped) is the primary target, about 70% of the budget, because it is what customers
  run. x2 (latest) gets about 30% in short runs: every x1 finding must be replayed on x2 before an upstream report,
  x2-only bugs are the forecast for upgrade day, and a differential x1-vs-x2 harness finds regressions and silent
  behaviour changes.
- **To build:** a `-next` sibling of each standalone target module (`targets/libs-extra-next`) kept on latest by the
  weekly sync; an allowlist row (reason + review date) in `scripts/pin-drift-allowlist.tsv` for the pinned x1; the
  x1-vs-x2 differential harness; a shared corpus; the fuzzed version recorded in each KFZ record.
- **Check first:** why x2 cannot be adopted (`replace`, backport fork, or upgrading the blocking dependency often
  removes the problem).
- **Trigger:** the first library that really gets pinned back. Today the allowlist is empty: `targets/libs` and
  `targets/libs-extra` were bumped to keyorix main on 2026-11-20 (corobix PR #41, merged), with a weekly sync job on
  the Mac (Monday 09:17).

## Update 2026-11-19: SieveFuzz comparison — reachability-pruning idea for target selection (SG2)

Prompted by a naming-collision check (Andrei was weighing "Sieve" as a candidate internal name)
that turned up **SieveFuzz** — Srivastava, Nagy, Hicks, Bianchi, Payer, "One Fuzz Doesn't Fit All:
Optimizing Directed Fuzzing via Target-tailored Program State Restriction" (ACSAC'22, EPFL/C4DT;
`github.com/HexHive/SieveFuzz`). Dormant since ~2022-23 (31 stars, clang-9/Docker/gllvm/SVF stack,
one target per config, no multi-target support) — not a live competitor, but worth checking for
technique, since the naming collision is exactly in this project's niche.

**What it actually does ("tripwiring"):** AFLGo/BEACON-style directed fuzzers compute a continuous
distance-to-target score for every execution and mutate toward reducing it — expensive, and it
wastes budget on paths from which the target is provably unreachable. SieveFuzz instead runs a
whole-program static reachability analysis (SVF over LLVM bitcode) once, up front, to mark code
regions from which the declared target function is provably unreachable, then instruments a runtime
check that kills an execution the moment it enters one of those regions — a negative/pruning signal,
not a positive/scoring one. Reported gains (their benchmark, not independently verified here): ~47%
more consistent bug-triggering, ~117% faster, up to 99x test-case throughput vs AFLGo/BEACON/AFL++.

**Doesn't port as a tool** — LLVM+SVF has no Go equivalent, and B2/reachgen already does SAST-guided
target *selection* (which sink to fuzz), not continuous distance-to-target scoring, so there's no
AFLGo-style cost here to begin with. But the *shape* of the idea — pruning is the missing negative
half of what's already additive-only here — is a genuine, cheap gap:

- Everything in B2/reachgen and the git-hotspots/mutation-hotspots ranking (architecture doc's
  "Target selection" capability row) is additive: rank or select targets more likely to matter.
  Nothing here actively discards an execution that has already proven itself unable to reach the
  thing being tested for, the way SieveFuzz's tripwire does.
- **SG2** (new, speculative, same bar as SG1 — must show a measurable effect over plain mutation on
  the planted-defect suite (I4) or get dropped, same bar #4041 and SG1 are held to): add a
  pruning/early-termination signal alongside the Locus-style milestone-predicate idea already
  deferred as part of the Go-native directed-fuzzing gap (G3) — not via LLVM/SVF, but reusing the
  reachability facts `reachgen`/`sinkmap` already compute (`RANKED-TOP40.md`'s per-site
  reachability). Concretely: once a milestone predicate for the current input is already provably
  false, stop the exec early instead of only scoring progress after the fact (today nothing here
  stops early on a dead path; `go test -fuzz` runs the input to completion regardless).
- Needs its own name distinct from this project's existing "tripwire" term (`gosentry
  --panic-on=pkg.Func`, which signals *reaching* a target, not *failing to reach* one) if SG2 is
  ever written up next to SieveFuzz, to avoid confusing the two opposite senses of the same word.
- Parked under G3 (directed fuzzing, not yet picked up) until G3 itself is picked up — SG2 is an
  extension of that gap, not a new standalone one.

Same note as AI-T1–T4 below: if G3+SG2 are ever built, they generalize into Sagax/Corobix's own
roadmap (a Go-native directed-fuzzing capability with a pruning signal, not keyorix-specific) rather
than staying keyorix-coupled from the start.

## Update 2026-11-18: V5 authz extension (V5EXT..V5EXT6), core guards, DAST repaired, pve01 forgotten-work check

This section supersedes the V5 rows and "still open" items 4 of the 2026-11-16/17 updates below, and
the "fix DAST first" note above. Everything below was verified on 2026-11-18 (GitHub, pve01, CT 221).

### V5 authorization completeness (authzdiff reference model)

Bound into the cross-layer differential (`server/authzdiff`), one branch per step, each stacked on the
previous one:

| Step | Branch | Binds | State |
|---|---|---|---|
| V5EXT, V5EXT2, V5EXT3 | `fuzz/v5-authz-model-extension-3` | risk-exception approve/delete, break-glass revoke, access-review attest/revoke, campaign decide/close, break-glass review, bulk-secret ops (REST 105/212 at V5EXT3) | **PR #4522 open**, supersedes #4491 (closed 2026-11-18 after checking nothing was lost: `riskexception.approve` is already bound on main by V8b, `.scratch/REPORT.md` and the `root@pve01` identity from the review are not in the new branch) |
| V5EXT4 | `fuzz/v5-authz-model-extension-4` | `bulk.rotate`, `mfa.stepup`, 8 SCIM operations; core guards; matrix freshness test | **PR #4523 open**, stacked on #4522 (retarget to main after #4522 merges) |
| V5EXT5 | `fuzz/v5-authz-model-extension-5` (`516ee411d`) | `mfa.activate`, `mfa.disable`, `mfa.recovery-codes.regenerate` (new principal `pkMFAEnrollee`, model field `pendingMFARequired`); `mfa.enroll` covered by the structural guard `TestMFARouteGatesPresent` only (no `authEncryptor` in test mode) | pushed, **no PR yet** (PR only on Andrei's go). Strict sweep green, full suite green (452 s), no vulnerability or candidate findings |
| V5EXT6 | `fuzz/v5-authz-model-extension-6` | in progress on pve01 since 2026-11-18 22:50 Madrid, report `/mnt/data/wave8/out/v5ext6-REPORT.md`: (1) `requireActorActive` guards for `ActivateMFA`, `DisableMFA`, `RegenerateMFARecoveryCodes` with red/green proof, (2) a `PreconditionFailed` outcome in the model so waiver `known-12` can be retired, (3) `mfa.enroll` with a test `authEncryptor`, (4) share write ops and bulk env-copy if time remains | running |

Independent: `fix/test-env-root-and-worktrees` (two env-dependent test groups failing outside CI),
**PR #4524 open**.

**New finding class: core entry points that did not refuse a suspended acting account.** The
differential's `TestCoreRefusesSuspendedActor` needs every core-enforced operation to have a checked
case. Fixing it exposed real gaps and the decision (owner, 2026-11-18) was: guard in core *and* keep the
transport check, so a future caller that bypasses the transport cannot degrade the protection.
- 8 entry points bound in V5EXT2/V5EXT3 now call `requireActorActive` (PR #4522).
- `BulkRotateSecrets` takes the acting user ID (signature change) and refuses an inactive account;
  `RequestProjectAccess` and `GrantSecretACL` refuse one too (PR #4523). Red/green proved for
  `BulkRotateSecrets`.
- The three MFA self-service operations do not call `requireActorActive` yet; V5EXT5 judged that
  "by design" (transport-enforced) and the owner chose to add the guard anyway: V5EXT6 item 1.
- **Root cause of why the gaps were hidden:** the derived columns of `matrix.json`/`MATRIX.md` were
  stale (`coreEnforced` is derived from `core_refusal != "none"`). `TestMatrixIsCurrent`
  (`server/authzdiff/matrix_derived_fresh_test.go`) now regenerates both and fails on any byte
  difference (skipped with `-short`). `TestCoverageAllIsCurrent` still guards `COVERAGE-ALL.md`.

**Waiver `known-12`** (18 mapping-gap cases: the three MFA ops answer HTTP 400 when the account state
does not allow the operation, the model says `Denied`, `restOutcome()` maps 400 to `Other`). Not a
security defect. Tracking issue **#4525**. Decision: keep HTTP 400, retire the waiver by adding
`PreconditionFailed` to the model (V5EXT6 item 2), with a planted defect proving the oracle still
catches a real divergence on these operations.

**Still unbound after V5EXT5/V5EXT6:** share write ops, bulk env-copy, schedule/classification/restricted-access
(candidates for V5EXT6 item 4 or V5EXT7); `/auth/mfa/verify` mid-login (needs a mid-login principal);
MFA reset request ops (`users.write`, dual-control; model missing); break-glass activation/approval,
impersonation sessions (semantics not in the reference model); WebAuthn (needs an external authenticator).

### DAST on pve01 (CT 221 `keyorix-dast`) — repaired 2026-11-18, results pending

State on 2026-11-18: the stack had been in a restart loop (exit 78, ~900 restarts) and every scan since
2026-11-16 died in seconds with `exit=1 sha=unknown`; last successful run 2026-09-23.
- **Cause 1 (product, already fixed on main):** non-password key providers refused to boot when a
  vestigial `salt_path` was set (#4395) and an absolute `dek_path` without `salt_path` broke the DEK lock
  path (#4396). Both closed by PR #4504 (merged 2026-11-18). The DAST checkout was one day stale (commit
  before the merge). `refresh-src.sh` rebuilt it at `1e20910e1` (contains #4504); the stack now survives
  restarts on a volume that has `data.key` without `kek.salt` (3 restarts in a row, `RestartCount=0`).
- **Cause 2 (config):** current main binds loopback only by default, so the docker-published port reset
  connections. Added `server.http.host: "0.0.0.0"` to `/opt/keyorix-dast/keyorix-dast.yaml`.
- **Cause 3 (config):** `security.require_mfa` is secure-by-default (ADR-112), so
  `provision-testuser.sh` failed with `MFAEnrollmentRequired`. Added `security.require_mfa: false` for
  the throwaway stand; `dast-viewer` test user re-provisioned.
- Volumes were recreated (throwaway data). Backups of the previous configs: `keyorix-dast.yaml.bak-20261118-*`.
- **Not yet verified:** a full scan. First scheduled runs after the repair: ZAP API 04:00, ZAP auth
  04:30, nuclei 06:00 Madrid on 2026-11-19; a check is scheduled for 07:15 (heartbeat.log, cron.log,
  new SARIF/ZAP JSON, issues created by `create-issues.sh`).
- **Drift:** `/opt/keyorix-dast` scripts and config are not tracked in the repo; they exist only in the
  CT. Open decision: put them under `scripts/dast/` on a branch.
- Schedule (Madrid): nuclei daily 06:00; ZAP API Mon/Wed/Fri 04:00 plus authenticated pass 04:30; ZAP
  full spider Sundays 04:00; heartbeat check daily 12:00.

### pve01 load, `libsfuzz`, and the gate

- `libsfuzz.service` (continuous third-party-libs rotation: `fuzz-runner.sh`, `PARALLEL=4`, nice 0) was
  running and was **not counted by `gate.sh`** (dev_sessions and pd2_procs showed 0 while load5 sat at
  5.5 and temperatures at 89–91 C). It blocked the MFA fuzzer-design session for about two hours.
  Stopped on 2026-11-18 21:20 Madrid (not disabled); the gate went to ALLOW within minutes (58–70 C).
- Its yield: 5 targets, 10 runs each, **zero findings**; saturation growth over 10 runs: SAML 16,
  XASN1 1, XASN1Differential 0, Etree 10, WebAuthnCredentialResponse 273 (the only live one).
- **Open decision (Andrei):** run it only in a night window (proposed 22:00–03:30 Madrid, `Nice=15`,
  `PARALLEL=2`, `CPUQuota=200%`, not overlapping the DAST window 04:00–07:00) and move saturated targets
  to a weekly re-run; also make `gate.sh` count it.
- Unknown owner: a `claude -p` session `fixpve` (`/root/work/fixpve/BRIEF.md`) is running on pve01 and was
  not started from this workflow; it was not touched.
- Related: `claude/2026-11-18-fuzz-lane-consolidation.md` (vCD box: uncontained duplicate lane
  retired, systemd runner kept).

### "Forgotten on pve01" check (2026-11-18)

- The 10 "only on pve01" branches of the 2026-11-15 inventory: all merged (2026-11-16 closure doc).
- **h6** (third-party DB drivers): harness merged as #4158 (2026-11-13, `fuzz/thirdparty-h6`, 0 commits
  ahead of main); a "wip rescue" PR #4466 was closed because its test code is superseded by main's later
  pgx/mysql harnesses; the report half, which exists nowhere else, is **PR #4494 open** (one file,
  `docs/fuzz/h6-thirdparty-db-drivers.md`, 262 lines, mergeable and clean, no review yet). Needs merging.
- **i6** (restore older versions): merged as #4156 (`fuzz/restore-older-versions`, 0 commits ahead of
  main). Closed.
- `v5` authz extension: was "not pushed" in the 2026-11-13 handoff; now pushed (see above).
- Not reconciled in this pass: JF4 (`fuzz/jf4-jsonschema-differential`) and PD2
  (`fuzz/pd2-backend-diff-scale`) results from wave6 (the 2026-11-17 note says "not yet reported";
  logs under `/mnt/data/wave6/out/`), PBG1/PBG2, FSPG, AIT3. FS1 (#4417, PostgreSQL dm-flakey power cut:
  91.7 min, 478 cuts, strict mode 0 losses, standard-mode negative control loses data by design) and DS1
  (dashdiag #1207, no new target) are documented in `claude/2026-11-17-fs1-ds1-postgres-powercut-reachgen-prs.md`;
  their PR state was not re-checked today.

## Update 2026-11-17 (part 2): SSDLC fuzzing research — gap analysis against novel techniques

Read a research survey on where fuzzing-for-SSDLC is heading in 2026 (semantic/data-state feedback,
SAST-directed fuzzing, multi-step/multi-target directed fuzzing, state-machine learning, differential
semantic fuzzing, and a 12-area AI layer: target generation, target repair, mutation direction,
constraint solving, semantic input generation, crash triage, vulnerability reproduction,
exploitability analysis, PoC generation, crash→regression-test, patch generation+validation,
autonomous agentic fuzzing). Checked each technique the survey calls "novel" against what's actually
on `origin/main` for both products (not just names — read `server/faultops`, `server/authzdiff`,
`scripts/fuzzing/{sinkmap,reachgen,autofuzzgen}`, `registry/fz_triage.py`) before writing anything
below as either "already have it" or "real gap."

### Already built, often ahead of what the survey calls novel — no new work needed here

- **Data-state / semantic-state feedback.** The survey's VSDFuzz-style idea (fuzz for new *data
  states*, not just new coverage edges) is exactly what `server/faultops` already does, and more
  rigorously: `FuzzStorageFaultOperations` et al. don't just vary bytes, they vary *which storage call
  fails, at which point in an operation sequence*, with per-entry oracles (`oracle_a_by_design`,
  `effect_then_error_exclusion`, `owed_audit_oracle`, `consume_first_oracle`) that encode exactly the
  kind of domain-specific "is this data state acceptable" judgment the survey treats as research-stage.
  Nothing to add here beyond closing the PG gap already tracked above (I2/fs1).
- **SAST → directed fuzzing (the survey's Lyso/B2 idea).** Built: `scripts/fuzzing/sinkmap` (SAST
  sink discovery, three harnesses, SINKS.tsv) and `scripts/fuzzing/reachgen` (reachability-ranked
  third-party call sites, `RANKED-TOP40.md`, 496 funcs / 131 untrusted) turn static findings into
  fuzz targets automatically — this is the "SAST finding → fuzz objective" pipeline the survey
  describes as cutting-edge, already in CI.
- **Auto-generated fuzz targets (AI #1 in the survey).** `scripts/fuzzing/autofuzzgen` does this for
  small parsers today (non-LLM, template-based); an LLM-driven version is a refinement, not a new
  capability (see SG2 below).
- **Multi-step / stateful security fuzzing.** `server/authzdiff` (model + swarm + sequence ops,
  `seq_swarm_test.go`, `ops_v8_test.go`) and `FuzzCoreOperationSequence` already fuzz operation
  *sequences* against an independent reference model — the survey's login→grant→token→rotate→revoke
  example is essentially what authzdiff and the faultops op-sequence harnesses already do.
- **Differential / differential-semantic fuzzing.** Extensively built (T1 family: SX1, DF1, DP1, JW1;
  JF4 now in progress for jsonschema/v6 vs google/jsonschema-go; PG vs SQLite backend differential).
  This is the survey's strongest-evidenced technique (ZipDiff) and keyorix already runs it across more
  parser families than most of the cited papers benchmark against.
- **Race / concurrency fuzzing.** Built (I1 cross-replica, SC1 scheduler-controlled pool linearizability).
- **Continuous fuzzing + crash dedup + corpus evolution.** Built (vCD lanes, pve01, fuzz-corpus
  registry with content-level dedup, not just coarse signature grouping — see the wave1 triage this
  week, which caught duplicates `fz.py intake` itself would have missed).

### Real gaps — genuinely not built, confirmed absent in the tree

1. **No AI-assisted crash-triage pipeline beyond dedup/already-fixed-upstream.**
   `registry/fz_triage.py` (`fz_triage.possible_duplicates`, `latest_check`) only answers "have we
   seen this module before" and "did upstream already fix it on the latest release/HEAD." Root-cause
   classification, severity, and exploitability ("can an attacker actually control this parameter,
   does it cross a trust boundary") are 100% done by hand, inside a Claude conversation, per crasher —
   there's no standing tool or prompt template, so quality depends on whoever's triaging that day.
   **AI-T1**: write a reusable triage prompt/script (consumed by `fz.py intake`) that, for every new
   record, produces a structured root-cause class + a first-pass exploitability note (attacker
   control, trust boundary crossed, privilege required) *before* a human looks at it — deterministic
   facts (stack, call path, reachability from sinkmap/reachgen data) feed the reasoning step, per the
   survey's "deterministic evidence + LLM reasoning" architecture, not an LLM-only verdict. Per the
   architecture doc above, this should also consume `keyorix-audit-tooling`'s `entrypoints.json`
   (`auth_state`/`middleware_chain`/`authz_mechanism` — already-collected deterministic evidence) and
   eventually cover DAST findings, not just fuzz crashers.
2. **No crash → regression-test generation step.** A FINDING today becomes a fuzz-corpus seed and
   (for product bugs) a hand-written fix + hand-written test in the same PR — fine, but ad hoc; nothing
   mechanically turns "this byte sequence caused X" into a deterministic unit test attached to the
   finding record, so the quality/existence of a regression test depends on the session that happened
   to fix it. **AI-T2**: extend the FINDING workflow template to require (and, where mechanical, draft)
   a deterministic regression test from the minimized reproducer, keyed to the KFZ id, so every closed
   finding is traceable to a test rather than just a seed file.
3. **No patch-validation re-fuzz gate.** Patches are reviewed and merged by hand per PR; there is no
   standing CI step that, on a PR touching a file with an open/fixed FINDING, re-runs that finding's
   exact reproducer plus a short fuzz burst before merge. **AI-T3**: a lightweight CI job — on PRs that
   touch a path with FINDING history, replay every closed finding's reproducer from that path (fast,
   deterministic) and run its fuzz target for a bounded burst (catches a "fix" that only patches the
   one byte sequence). Small and mechanical; doesn't need an LLM, just wiring — cheapest item here.
   Per the architecture doc above, extend this with a mutation-kill-rate check (via
   `keyorix-audit-tooling`'s `mutation-hotspots`) on the touched file, since mutation coverage and
   real vulnerabilities were benchmarked as largely orthogonal signals — a passing regression test
   alone doesn't prove the bug *class* is closed.
4. **No semantic / field-weighted mutation.** Go's native fuzzer mutates bytes uniformly; nothing
   steers mutation toward the fields a human would call security-sensitive (role, tenant ID, token
   exp/sig, environment scope) in a structured input. The survey's IDFuzz/learned-mutation idea doesn't
   map cleanly onto `go test -fuzz` (no mutation-weighting hook), but authzdiff's and faultops' op
   structs are already typed and named, which makes this cheaper here than in general: **SG1** —
   prototype a thin wrapper that generates `FuzzAuthzDiff`/`FuzzCoreOperationSequence` seeds biased
   toward mutating named security-sensitive fields (role, tenant, scope, expiry) specifically, measured
   against plain corpus mutation on the planted-defect suite (I4) to see if it finds planted bugs
   faster — if it doesn't measurably beat uniform mutation on that suite, drop it (same bar #4041, the
   authz-tuple-novelty experiment, got held to, and that one came back "no effect"). **SG2** (added
   2026-11-19, see the update above) — the pruning/early-termination complement to SG1/G3, from the
   SieveFuzz comparison; same measure-or-drop bar.
5. **No coordinated-disclosure workflow or structured tracking.** Disclosure today is manual
   precedent (this session's KFZ-2026-153 private email) with no structured embargo/timeline fields in
   the registry. **AI-T4** (added in the architecture doc, not originally in this list): structured
   `disclosure.channel_decided_by`/`embargo_deadline`/`maintainer_response_log` registry fields, plus a
   draft-generation step that reuses this session's actual workflow (SECURITY.md lookup, hex-seed
   extraction, minimal repro harness inline) — drafts and tracks only, a human still sends every email.

### Explicitly not building — and why (every one of these graded against this stack specifically,
not against the survey's claims about fuzzing in general)

- **Hybrid fuzzing + symbolic/concolic execution.** Go's symbolic-execution tooling is immature — no
  mature SMT-backed path solver comparable to angr/KLEE exists for Go binaries, so building this would
  mean building a research-grade solver first, not adopting one. The survey's own conclusion section
  argues Go specifically doesn't need a second execution engine, just a security *layer* above the
  native one — which is what items 1 to 5 above already are. Reconsider only if a mature Go-targeted
  concolic tool ships upstream; don't build one in-house for this.
- **Protocol/ceremony state-machine inference** (the survey's automated TLS state-learning idea,
  applied to TLS/WebAuthn/SSO/OIDC). Inference earns its keep when you *don't* fully control or
  understand the implementation you're testing against (that's why the cited research targets
  third-party TLS stacks). Keyorix wrote both sides of its own WebAuthn/SSO/OIDC ceremonies and the
  state machine is already known, so hand-written sequence fuzzers (V4, the webauthn/sso op-sequence
  families in faultops) get the same coverage for a fraction of the engineering cost of building an
  inference tool. Worth revisiting only if/when Keyorix starts *consuming* a third-party protocol
  implementation it doesn't control (e.g. a new SSO IdP integration written by someone else).
- **Firmware and kernel fuzzing.** Not applicable: Keyorix and DashDiag are userspace Go services with
  no firmware or kernel-module surface. The survey lists these because its source material (OSS-Fuzz,
  USENIX papers) spans a much broader set of targets than this stack has.
- **Side-channel-guided fuzzing** (timing/cache side channels as a feedback signal). Research-stage
  with no mature off-the-shelf tooling, and the backlog already carries K12 (constant-time/timing
  invariant testing) as explicitly "Low, flaky-prone" — side-channel-guided fuzzing would inherit the
  same flakiness problem with a heavier, less mature toolchain on top. Not worth building ahead of K12
  itself actually being picked up.
- **Hardware / data-sensitive fuzzing** (fuzzing hardware-dependent state). Not applicable — the only
  hardware-adjacent surface is go-tpm, which already has targeted hostile-decoding fuzz coverage
  (LIB-FUZZ-2/TP1); there's no broader hardware-state surface in either product to justify a dedicated
  technique.
- **Fully autonomous multi-agent fuzzing that also triages, patches, and merges** (the survey's
  FuzzingBrain V2 / "autonomous vulnerability discovery" end state, where an agent goes all the way to
  a merged fix). This conflicts directly with the project's own standing discipline: never silently
  auto-fix, always leave for human review, never self-merge. AI-T1 above stops deliberately short of
  this — it produces a structured first-pass triage note for a human to read, not a verdict a human
  skips. Don't build the "skip the human" version regardless of how capable the tooling gets; this is
  a policy boundary, not a capability gap.
- **LLM as the sole severity/exploitability judge**, i.e. trusting an LLM's triage output without the
  deterministic-evidence step AI-T1 specifies. The survey itself says current LLM-only CWE/severity
  triage isn't strong enough to be the sole decision-maker — building AI-T1 without the deterministic
  evidence half would be adopting the part of the survey it explicitly warns against.

### New backlog items from this review (ranked)

- **AI-T3** (CI re-fuzz gate on FINDING-touching PRs) — cheapest, mechanical, highest leverage per
  hour: prevents a "fix" from silently only patching the one reported byte sequence. Candidate for
  the next pve01 session once wave6 (JF4/PD2) reports back.
- **AI-T1** (structured first-pass triage: root-cause class + exploitability note, deterministic
  evidence first) — directly useful for every future overnight wave triage (this week's wave1 session
  did this by hand, well, but there's no reason the structured part should depend on who's triaging).
- **AI-T2** (FINDING → regression-test requirement/draft) — process change more than a fuzzer; cheap,
  closes a real traceability gap.
- **AI-T4** (coordinated disclosure prep — structured tracking + draft generation) — new, see the
  architecture doc; builds directly on this session's KFZ-2026-153 workflow.
- **SG1** (field-weighted mutation experiment on authzdiff/faultops ops) — speculative, must clear
  the same "measurable effect over the planted-defect baseline" bar #4041 didn't clear; small time-box.
- **SG2** (added 2026-11-19 — reachability-pruning/"tripwiring" complement to SG1/G3, from the
  SieveFuzz comparison) — speculative, same measure-or-drop bar; parked under G3 until G3 itself is
  picked up.
- Everything else reviewed above is either already built (often more rigorously than the survey's own
  examples) or explicitly not worth building for this stack — see the dedicated section above for the
  reasoning behind each one.

This connects to Sagax (the planned open-source AI-guided Go fuzzing/triage engine): AI-T1/AI-T2/AI-T3/AI-T4
are exactly the kind of "AI layer above native Go fuzzing" scaffolding that would generalize into
Sagax rather than staying keyorix-specific — worth keeping in mind when any of them actually gets built,
so the implementation isn't accidentally keyorix-coupled from the start. SG2 (2026-11-19) carries the
same note.

## Update 2026-11-17: pve01 wave6 (JF4, PD2), wave5 close-out, overnight wave1 triage, fs1/PG gap confirmed

### Wave5 (2026-11-16/17 pve01 sessions) — closing out

- **LH-FUZZ-1** (parsers/decoders): PR **#4391 OPEN** (test-only + targets.d). Found one real DEFECT:
  `migrate/internal/accessreport.ReadJSON` accepted unrecognised `outcome` values without error.
  Fix landed as a separate PR **#4393 OPEN** (`isValidOutcome` guard, red/green proof done, two new
  tests). Neither PR merged yet — needs review.
- **LIB-FUZZ-3** (re-open libraries wrongly written off as "upstream fuzzes it"): PR **#4392 OPEN**.
  Added cloud-SDK response hardening beyond the four existing connectors, a YAML v3-vs-v4 differential
  (`FuzzYAMLV3V4Differential`, T1/dp1-style — covers one item from the 2026-11-14 dp1 idea), gRPC
  metadata-abuse tests, confirmed no new gap in Redis/Mongo. Two upstream-filing candidates still
  awaiting Andrei's decision on timing (unrelated to tonight's batch, see below): go-yaml v4 accepting
  C1 control characters, go-redis OOM from an unguarded declared bulk length.
- **LIB-FUZZ-2** (go-tpm, modernc sqlite hostile file, oauth2 token response, pflag): confirmed fully
  **redundant** before it was even launched — this exact scope was already built as **#4355** (listed
  under "Families built since 2026-11-12" above) plus the SQLite/OAuth2 targets visible directly in
  `fuzz/thirdparty/gotpm`, `internal/auditverify/sqlite_*_fuzz_test.go`,
  `internal/core/sso_token_endpoint_fuzz_test.go`, `fuzz/thirdparty/spf13pflag`. Skipped, no session run.

### Wave6 (2026-11-17), launched this morning — IN PROGRESS

Picked from the 2026-11-14 ranked list (ds1/dp1/fs1/sw1/v1) and the "genuinely open" item 4 below,
after confirming the cheap items were already done (SQLite hostile-file, OAuth2, TPM, pflag all exist;
`docs/fuzzing/pg-sqlite-differential.md`'s own campaign-1 confirmation run was only 1.02 of a stated
20 CPU-hour target — explicitly its own "next step").

- **JF4** (`fuzz/jf4-jsonschema-differential`, branch on pve01): differential fuzzing between
  `google/jsonschema-go` and `santhosh-tekuri/jsonschema/v6`, directly motivated by the two defects
  found in them overnight (KFZ-2026-021 self-ref recursion, KFZ-2026-086 huge-exponent `*big.Rat`
  panic) — this is the "jsonschema/v6 versus boon"-shaped dp1 idea, narrowed to the two libraries
  keyorix actually vendors (boon left as a LEFTOVER decision for the session to make). Started 09:08,
  budget ~2.5h, not yet reported.
- **PD2** (`fuzz/pd2-backend-diff-scale`, branch on pve01): scale `backend_differential_v2` (PG vs
  SQLite) toward the doc's stated 20 CPU-hour target; findings-only, no new harness design, no
  production fixes in-session. Started 09:08, budget ~2.5h, not yet reported.

Report back when both land: check `/mnt/data/wave6/out/{jf4,pd2}-session.log` and the committed
branches on pve01 (both committed-not-pushed per the standard unattended-session rule).

### Overnight wave1 (vcd-dashdiag-fuzz) crashers — triaged and closed out 2026-11-17

Nine crashers (`jsonschema`, `cbor`, `mongoscram`, `uritemplate` targets). Four are re-sightings of
already-active findings (KFZ-2026-021, -086 x2, -027 — notes appended, no new issues). Three are
genuinely new:
- **KFZ-2026-152** (yosida95/uritemplate `Match` over-accepts past a prefix-modified expansion) —
  filed publicly, [yosida95/uritemplate#18](https://github.com/yosida95/uritemplate/issues/18).
- **KFZ-2026-153** (fxamacker/cbor canonical re-encoding nondeterministic, `sort.Sort` instability on
  map-key ties; security-relevant via go-webauthn's COSE-key decode+re-Marshal path, which keyorix
  reaches through its pinned `go-webauthn v0.18.1` and live WebAuthn MFA code) — private disclosure
  email sent 2026-11-17 to the maintainer per their SECURITY.md, with reproducers. Awaiting reply.
- **KFZ-2026-154** (xdg-go/stringprep SASLprep not idempotent on certain combining-mark sequences;
  not reachable from attacker input in keyorix's own usage) — filed publicly,
  [xdg-go/stringprep#7](https://github.com/xdg-go/stringprep/issues/7).

Full write-up: `claude/2026-11-17-wave1-overnight-crashers-triage.md`. fuzz-corpus PR
[**#140**](https://github.com/keyorixhq/fuzz-corpus/pull/140) (registry updates, `fz.py check` clean).

### v1 continuous-farm sub-item: "classify the two open crashers" — already done 2026-11-15, not 2026-11-17

The 2026-11-14 plan's item 5 (classify `FuzzAuthzDiff`/`FuzzOpenAPIStateful` open crashers) turns out
to already be covered: **#118** (`FuzzAuthzDiff`, `userrole.assign`) and **#119**
(`FuzzAuthCacheDifferential`) were triaged 2026-11-15 — both harness false positives (process-global
invalid-token rate limiter exhaustion; 48-op slow-password-change input over the fuzz hang limit), not
product bugs. See `claude/2026-11-15-vcd-crashers-118-119-triage.md`. Proposed fixes written up but
**not yet applied** (small, cheap follow-up: `server/authzdiff/harness_test.go` + `authcache_differential_fuzz_test.go`
op-cap). Note: the exact crasher names in the 2026-11-14 doc ("membership.invite",
"NON-IDEMPOTENT READ") don't match #118/#119's actual names 1:1 — not reconciled whether those were a
different, still-open pair; worth a quick check next time someone touches the vCD lane status logs.

### I2/fs1 fault injection — confirmed: PG gap is real, not reconciled away

Read the actual code (not just names) for #4324 and the pre-existing `scripts/powercut/`. Three
distinct layers exist, and only one of them is backend-agnostic:

1. **Interface-level fault injection** (any `storage.Storage` method call returns an error) —
   `FuzzStorageFaultOperations` / `FuzzSecureWriteUnderFault` / `FuzzCanaryLeakUnderFault`
   (`server/faultops`). This is a mocked Go-level error, not a real disk fault. It *can* target
   Postgres (`world_test.go`: unset `KEYORIX_TEST_PG_DSN` means SQLite-only, set means every world in
   that run uses Postgres instead — plus PG-specific targets `FuzzGRPCPGErrorCanary`,
   `FuzzPanicDumpCanaryPG`), but it's opt-in via an env var, not confirmed to run against PG by
   default/in CI.
2. **Real disk-level power-cut** — `scripts/powercut/` (dm-flakey). Its own header says plainly:
   *"Power-cut test for the **SQLite backend**"* — a manual, operator-run tool (`sudo
   run-dmflakey.sh`), not an automated fuzz target, and hardcoded to `modernc.org/sqlite`
   (`openStorage` takes a SQLite DB path). **No PostgreSQL equivalent exists at all.**
3. `internal/encryption`'s `FuzzFaultInjectedOperations` / torn-write tests — scoped to the DEK/key
   files, not the SQLite/PG database storage layer; irrelevant to this question.

**Conclusion: fs1 is NOT closed for PostgreSQL.** SQLite has both the interface-level mock-fault
coverage *and* a real disk-level power-cut tool (manual, not continuous). PostgreSQL has, at best,
opt-in mock-fault coverage of unconfirmed actual use, and zero real disk/ENOSPC/fsync-error/power-cut
coverage. This is the gap that matters most for an enterprise (PG-backed) deployment's durability
story. Correcting the 2026-11-16 table's I2 row below, which overstated this as flatly "Built."
(**Update 2026-11-18:** addressed by FS1 #4417, `scripts/powercut-pg`, see the first section.)

### Still genuinely open (superseding the 2026-11-14 ranked list items not yet covered above)

1. **ds1** — reachgen on DashDiag. Not started. Lower priority than first assessed: DashDiag's own
   fuzz coverage is already extensive (99+ `Fuzz` functions on main, e.g. `cmd/mcp_jsonrpc_fuzz_test.go`,
   `cmd/replay_wholebundle_fuzz_test.go`, `internal/baseline/*`), so the marginal yield may be lower
   than reachgen found on keyorix (496 funcs, 131 untrusted). Worth a short reachgen pass to confirm
   rather than assuming a gap. (**Done 2026-11-17:** dashdiag #1207, no new target promoted.)
2. **sw1 / V9** — swarm testing of `FuzzOpenAPIStateful` beyond what's built, typed error mapper, and
   a nightly strict-gate. Swarm itself is built (#4194, #4328); the typed error mapper and nightly
   gate are still "not verified" per the 2026-11-16 table above. vCD scope.
3. **I2/fs1, PostgreSQL real-fault coverage — confirmed open, see above.** Candidate next pve01
   session: a PG-equivalent of `scripts/powercut` (ENOSPC, fsync EIO, dropped-mid-transaction,
   power-cut via dm-flakey or a PG-side fault injector) with the same "no acknowledged commit lost"
   oracle, plus confirming whether `FuzzStorageFaultOperations` actually gets exercised against PG in
   CI today or only has the capability unused. (**Done 2026-11-17:** FS1 #4417.)
4. V5 unbound areas (risk exceptions, access review, environment-scoped grants, SCIM/MFA); T2
   protobuf grammar mutators; K12 timing (unchanged from 2026-11-16). (**Superseded 2026-11-18:** see
   the V5 table in the first section; risk exceptions, access review, SCIM and MFA are bound.)
5. Two pending upstream-filing decisions from LIB-FUZZ-3 (go-yaml v4 control chars, go-redis OOM) —
   Andrei to decide timing; unrelated to tonight's wave1 batch.
6. **AI-T1/AI-T2/AI-T3/AI-T4** (crash triage, crash→regression-test, patch-validation re-fuzz gate,
   coordinated disclosure prep) and **SG1** (field-weighted mutation experiment) — see the SSDLC
   research gap-analysis section above and `claude/2026-11-17-ai-guided-security-review-architecture.md`
   for the full architecture, including two silently-broken signal sources found while writing it
   (DAST on pve01 since 2026-09-23; fuzz-harness continuous rotation on both vCD boxes since
   2026-09-18) — fix those first. (DAST fixed 2026-11-18, first scan results pending.)

## Update 2026-11-16: what is built since 2026-11-12

Checked against keyorix origin/main `34bd571c3` (337 `Fuzz` functions) and dashdiag origin/main (99), and against
`gh pr` state on 2026-11-16. "Built" means a target with that purpose is on main; oracle quality was not re-reviewed.

### Coverage-gap program (V/I/K/D/T/B ids) after waves 3 to 5

| Id | Status 2026-11-16 | Evidence |
|---|---|---|
| V1 continuous farm | **Built as a lane, not as a farm**: vCD hosts run the lane with crasher dedup by issue title, classification and archive into fuzz-corpus (`crashers/`, KFZ records); pve01 runs the heavy sessions | fuzz-corpus#111..#135 triage, `docs/triage/2026-11-16-vcd-crashers.md` |
| V2 migrate hostile sources | **Built** | #4144 merged (vaultsource non-200 fail-open, names, mount cache, walk depth); `FuzzHealthscanHostileVault`, `FuzzSplitJSONObject`, AWS/Azure/GCP connector targets; #4158, #4231, #4342 (hostile servers, cloud SDK clients, connect HTTP client) merged |
| V3 process-level key lifecycle | **Built, PR open** | #4142 OPEN; #4140 (backup/restore round-trip metamorphic) merged; design for KeyManager fsync scope in #4344 (merged), lock-split decision #4376 pending |
| V4 TLS lifecycle | **Built** | #4145 merged: `FuzzReloaderFailClosed`, `FuzzTLSHandshakeHostileClientHello`, `FuzzHTTP2AbusiveFrames`, `FuzzWireHTTP2TLS`. Server-side mTLS still absent in the product |
| V5 authz completeness | **Partly** (superseded 2026-11-18, see the first section): `FuzzAuthzDiff` on main; extension (REST 90 to 91 of 211) was finished on pve01 (`fuzz/authz-model-extension`) and not pushed as of 2026-11-13; swarm mode in #4194 merged. Risk exceptions, access review, environment-scoped grants, SCIM/MFA still unbound | handoff 2026-11-13, `docs/triage/branch-reports-2026-11-16/` (S1 sweep, authzdiff REPORT) |
| V6 operator and k8ssync | **Built** | #4155 merged; `FuzzReconcileHostileK8sAPI`, `FuzzK8sTokenRequestHostileAPI`, `FuzzKeyorixFetcherHostileServer` |
| V7 egress parity | **Built** | #4143 merged (`FuzzEgressGuardParity`, evidencesink NAT64/6to4/Teredo fix, CGNAT in webhook tiers, Azure rotation redirect policy); K7 absorbed |
| V8 cross-version differential | **Built** (differently from the original plan) | #4234 time-travel differential for dependency versions, #4164 diffkit with certdiff and jwtdiff, both merged; the n1 `fuzz/version-diff` branch is superseded |
| V9 typed error mapper + strict OpenAPI gate | **Partly**: swarm testing built (#4194, #4328 merged), `FuzzOpenAPIStateful` and `FuzzOpenAPIVsJSONSchema` on main. Typed error mapper and nightly strict gate: not verified | |
| I1 multi-process / cross-replica races | **Built** | `FuzzCrossReplicaOps`, `FuzzCrossReplicaInvariants`; SC1 scheduler-controlled pool fuzzers (#4326, `FuzzSQLitePoolLinearizable`, `FuzzPgxPoolLinearizable`, `FuzzGormTxnLinearizable`) |
| I2 fault injection beyond crash | **Corrected 2026-11-17: Built for SQLite only (both mock-interface and real disk-level via `scripts/powercut`); PostgreSQL has only an unconfirmed-in-use opt-in mock-interface path, no real disk-level fault coverage at all.** Originally logged as flatly "Built (FS1)" — that overstated it; see the 2026-11-17 update above for the full breakdown. (2026-11-18: PG real disk-level coverage added by FS1 #4417.) | #4324 storage crash-replay fuzzers merged 2026-11-16; `FuzzStorageFaultOperations`, `FuzzSecureWriteUnderFault`, `FuzzCanaryLeakUnderFault`; `scripts/powercut/` (SQLite-only, manual) |
| I3 K7 follow-ups | **Done via V7** | |
| I4 planted-defect / oracle health | **Built** | #4153 `oraclehealth` mutation tool and #4170 survivor hardening merged; planted-defect suite 14/14 caught, deterministic (2026-11-14 plan) |
| I5 long soak | **Built, long runs not confirmed** | `FuzzSoakOperationSequence` on main |
| I6 older-version restore | **Built, merged** (2026-11-18: PR #4156 merged) | `FuzzI6OldArchiveMutation`; real v0.96.3 archive restored on SQLite and PostgreSQL, six corruption shapes fail closed, 63 min, ~270k execs, zero hits (branch `fuzz/restore-older-versions`, report in the handoff) |
| I7 small parsers | **Built** | #4225 merged; `FuzzParseHighWater`, `FuzzHighWaterRoundTrip`, `FuzzParseSeals`, `FuzzRetentionAnchorParse`, `FuzzManifestRoundTrip`, `FuzzAuditCursorRoundTrip`, `FuzzJournalRead`, `FuzzRestoreJournalCrashReplay` (the 2026-11-14 local branch `fuzz/small-parser-sweep-oracle-fix` was already contained in main and was dropped) |
| I8 SDK hostile server / Java JSON | **Open**: #4043 still OPEN; cloud SDK hostile harnesses (#4231) merged | |
| I9 long foreground runs | **Ongoing**, run on pve01 within the 3 to 4 session heat limit | |
| K8 audit completeness | **Built by name**, scope not re-verified | `FuzzAuditCompleteness`, `FuzzOwedAuditRevocations` |
| K10 xml-roundtrip-validator differential | **Built, PR open** | LF1 `FuzzXMLRoundtripValidatorDifferential` in #4380 (OPEN); SAML XML differential SX1 #4312 merged |
| K11 KEK rotation sweep | **Built by name**, scope not re-verified | `FuzzKEKRotationCrashConsistency` |
| K12 timing | **Not built** (calibrated measurement, not fuzzing) | |
| D2 cross-distro verdict differential | **Built** | dashdiag #1176 (`FuzzSecurityUpdatesCrossDistroDifferential`, locale/format metamorphic) |
| D3 generalized verdict integrity | **Built** | dashdiag #1191 (DV1, false-OK class) |
| D4 terminal-escape injection | **Built** | `FuzzRenderFunnelNoTerminalInjection`, `FuzzSanitizeThenRenderNoRawEscape`, `FuzzAnsiWidthTruncateWrap` on main |
| T1 transitive parsers | **Built across several families** | SX1 #4312, DF1 #4323, DP1 #4327, JW1 #4313, BW1 #4284 (bounded-work sweep generator) |
| T2 grammar mutators | **Built for ASN.1 DER and XML** (#4135); protobuf not done | |
| B2 SAST-guided targeting | **Built** | #4195 sinkmap with three harnesses, #4366 reachability-first third-party targets (bcrypt, precis, ssh, webauthn, yaml); reachgen result: 496 third-party funcs, 131 with untrusted call sites |
| B3 IAST-style taint+alloc monitor | **Partly**: #4233 allocation-cost oracle and complexity targets merged; resguard shared measurement layer #4367 OPEN | |

### Families built since 2026-11-12 (all merged unless marked)

- Output injection (ML1) #4325; scheduler-controlled pool races (SC1) #4326; differential siblings (DP1) #4327 and cross-library parser differentials (DF1) #4323; swarm API error paths #4328.
- Chi routing versus restricted-PAT authorization (CH1) #4338, run record CH2 #4343; gorm identifier and clause oracles with tenant isolation (GM1) #4337; gorm SQL logic-bug harness #4232.
- Hostile-input and hostile-server: third-party H3 #4322, MongoDB wire #4321, pgx and MySQL message-level #4365, connect HTTP client GP1 #4342, leaf-library targets #4363.
- Library conformance: LIB-FUZZ-1 #4352 (x/text folding, age, ssh keys, OTP), LIB-FUZZ-2 #4355 (go-tpm, modernc sqlite, oauth2, pflag), age and TOTP spec vectors #4235, LH-FUZZ-2 stateful op-sequence fuzzers #4353.
- Config: `FuzzConfigCompat` cross-release compatibility #4173; configspace findings keyed by masked refusal signature #4171.
- SAML response differential against crewjam/saml #4174.
- CI: fuzz-targets listing for the migrate and fuzzkit modules (#4169, #4221), fuzz run on PRs that add or remove a Fuzz func (#4348), fuzz-plan after build-and-test (#4354), runner load work #4341.
- dashdiag: DL1 resource oracle #1185, DD2 capture-replay mutation #1189, DS1 sinks #1190, DV1 verdict integrity #1191, MC1 MCP go-sdk, viper, x/ansi #1195.

### Open PRs and branches (2026-11-16)

- keyorix: #4041 draft experiment (authz tuple novelty, no measurable effect; close or keep undecided), #4043 sdkdiff hostile-server mode, #4142 key-lifecycle fuzzer, #4367 resguard layer, #4378 DB driver panic containment (hardening), #4379 TP1 go-tpm unseal and setup-link mail targets, #4380 LF1 leaf-library conformance (TOTP, QR, CORS, age, go-mail, xrv), #4375 yamlsafe duplicate-key pre-check (in merge queue) with follow-up test PR #4381. Also now open: #4391 (LH-FUZZ-1), #4392 (LIB-FUZZ-3), #4393 (accessreport fix) — see the 2026-11-17 update above.
- dashdiag: #1199 reachscan and DS1 parser targets (store line, /proc stat start time, CIS login.defs and mounts), #1200 NET1 (MCP JSON-RPC and path containment, cobra argv, viper precedence, pro-bing accounting, QR round trip). Their seeds and reproducers are private (see below). Partial overlap with the already merged #1190 and #1195 was not re-compared.
- fuzz-corpus#136: seeds, reproducers and reports from the local-only branches, KFZ-2026-132..137. Also now open: fuzz-corpus#140 (day-14 check + wave1 triage, KFZ-2026-152/153/154) — see the 2026-11-17 update above.
- Finished on pve01, still not pushed as of 2026-11-13 (not re-checked): v5 authz extension, v6 operator (merged as #4155 in the meantime), kd diffkit (merged as #4164), ko oracle-health (merged as #4153), h6 third-party, i6 restore-older-versions. (**Re-checked 2026-11-18:** v5 pushed, h6 harness merged #4158 and report in PR #4494, i6 merged #4156; see the first section.)
- Dropped on 2026-11-16 and kept as bundles in `~/proj/fuzz-archive/2026-11-16-branches/`: `fuzz/hostile-backend` (main has the newer harness, #4032), `fuzz/small-parser-sweep-oracle-fix`, `fuzz/race-schedule` (PREREG only), `fuzz/s1-issuer-cannot-widen-sweep`, `test/authz-differential-harness`, `prep/yaml-prescan`, and the dashdiag branches after their PRs.

### Findings from the 2026-11-14 branches, recorded privately (KFZ-2026-132..137)

TP1 go-tpm lenient decoding (hardening, upstream), LF1 CORS wildcard-entry validation gap (hardening), NET1-F1 dsd mcp symlink escape (candidate, product), NET1-F2/F3 pro-bing RTT overflow, NET1-F6 go-sdk stdio framing, DS1-F1/F4/F6 (policy YAML key cost, login.defs trailing garbage, /proc start time overflow). DS1-F1 after the go.yaml.in v4 migration: duplicate scalar keys are rejected natively, but 24 KB of repeated non-scalar keys still costs about 1.6 s in `LoadPolicy`. F4 and F6 fixes are not applied on dashdiag main.

### Still open or next

1. Land or decide the open PRs above; push v5 (authz extension) and h6 on Andrei's word.
2. V5 unbound areas (risk exceptions, access review, environment-scoped grants, SCIM/MFA); V9 typed error mapper and nightly strict gate; T2 protobuf; K12 timing.
3. DS1/NET1 follow-ups: apply the F4 and F6 fixes in dashdiag, decide on NET1-F1 (os.Root confinement) and the upstream reports for pro-bing and go-sdk.
4. Candidate ideas from 2026-11-14 not yet launched: deeper pgx/mysql protocol-level fuzz, further sibling differentials (jsonschema/v6 versus boon, encoding/json versus strict decoders — **jsonschema/v6 vs. google/jsonschema-go now in progress as JF4, see 2026-11-17 update**), SAST-guided targeting on dashdiag.
5. Method rule (unchanged): unattended `claude -p` sessions end when a turn ends, so never wait on a background task or Monitor; fuzz in foreground chunks of at most 540 s; require a minimum real fuzz time in the task prompt; keep pve01 to 3 or 4 parallel sessions (five or more reached load 16 and 92 C). Note 2026-11-17: on pve01, `claude --dangerously-skip-permissions` refuses to run as root unless `IS_SANDBOX=1` is set in the environment — add this to the launch command, not just the permission flag.

## Status reconciliation, 2026-11-12 (checked in code on origin/main 3918911ac; dashdiag at ~/proj/dashdiag)

"Built" means a Fuzz target with that purpose exists in the tree; it does not mean its oracle was re-reviewed today.

| # | Idea | Status then | Evidence |
|---|---|---|---|
| K1 | JSON decode bounded-work | **Built** | `server/http/handlers/json_decode_boundedwork_fuzz_test.go` |
| K2 | Cert-chain trust invariant | **Built** | `internal/notary/cert_chain_trust_fuzz_test.go` (`FuzzCertChainTrustInvariant`) |
| K3 | AEAD key commitment | **Built** | `internal/encryption/aead/aead_context_binding_fuzz_test.go` (FUZZ-MECH M7a, `FuzzAEADContextBinding`) |
| K4 | Bundle decompression-bomb bounded work | **Built** | `internal/backupfmt/reader_fuzz_test.go` (`FuzzExtractArchive`, declared-size bomb seed, total-on-disk cap) |
| K5 | Multi-tenant isolation, gRPC | **Built** | `server/http/multitenant_isolation_grpc_fuzz_test.go` |
| K6 | Connect ref-scoping, gRPC | **Built** | `server/http/connect_ref_scoping_grpc_fuzz_test.go` |
| K9 | Identity/auth cache vs DB differential | **Built (by name, verify scope)** | `scripts/fuzzing/targets.d/server-middleware__FuzzAuthCacheDifferential.conf` |
| T1 | Transitive parser pour points | **Partly built** | `internal/saml/parse_response_xml_transitive_fuzz_test.go` (`FuzzSAMLXMLTransitive`: billion-laughs shown unreachable on this path); `FuzzDigitorusPKCS7BoundedWork` for asn1 via pkcs7. No standalone `encoding/asn1` target |
| T2 | Structure-aware / grammar mutators | **Not built as a technique** | only ad hoc structured generators (XSW, SAML single-constraint) |
| T3 | Cross-version differential on dep bumps | **Built, unmerged** | session n1, branch `fuzz/version-diff` (pkcs7/timestamp, golang-jwt, more); report `out/n1-REPORT.md` on the Mac |
| B1 | Wire-protocol fuzzing (HTTP/2 framing, smuggling chi to gRPC) | **Not built** | no HTTP/2, header or smuggling target found; only `server/grpc/protoreflect_*` |
| D1 | dashdiag whole-bundle no-verdict-flip | **Built** | `~/proj/dashdiag/cmd/replay_wholebundle_verdictflip_fuzz_test.go` (`FuzzWholeBundleReplayVerdictFlip`) |

Also built before 2026-11-12 (not in the original table): JWT/OIDC single-constraint (`internal/core/jwt_single_constraint_fuzz_test.go`), cross-layer authz differential (`server/authzdiff`, findings D1-D8 in the private repo), sibling-entry-point pilot (private fuzz-corpus, KFZ-2026-039..042), clock/fake-clock work, crash-recovery/canary/migration families W1-W7, third-party hostile-server h1-h4.

## Update 2026-11-12 (evening): waves 1 and 2 results, PRs, and the coverage-gap program

Reasoning, evidence and the full vital / important / nice-to-have split are in `claude/2026-11-12-fuzzer-coverage-gaps-vital-vs-nice-to-have.md` (premises verified in code the same day). Status of the items above after waves 1 and 2:

- **B1 wire-protocol: Built.** Branch `fuzz/wire-protocol`, PR #4137 (about 2.7 h fuzzing, no failures; TLS record layer and PG not covered).
- **T2 grammar mutators: Built for ASN.1 DER and XML.** PR #4135. Measured: grammar leads on SAML, byte-level leads on PKCS7. No defects on unmodified code. Not extended to protobuf.
- **Backup/restore round-trip metamorphic: Built, long runs pending.** Branch `fuzz/backup-roundtrip-metamorphic` (session fk, running). Only observation so far: BK-1 `cache_epoch` not restored (benign, doc proposal).
- **Schedule/race interleaving: Built, long runs pending.** Branch `fuzz/schedule-race` (session fr, running). No findings.
- **OpenAPI-driven stateful REST: Built.** PR #4134. Found the undeclared-500 class, issue #4132 (OPENAPI-STATEFUL-1..8).
- **Third-party hostile servers h5 (mysql, go-redis, mongo): Built.** PR #4136 (closed, withheld; findings recorded privately). Found mysql panics at seven sites, issue #4133; go-redis RESP3 recursion without limit (REDIS-1, hardening, not yet reported upstream).
- **Hostile-backend record-and-mutate:** PR #4032, red on three real-looking findings, being triaged (session m32). Merged 2026-11-14.
- **Configuration-space harness:** PR #4042, CodeQL disabled-certificate-check finding, being fixed (session m42). Merged 2026-11-13.
- **sdkdiff hostile-server mode:** PR #4043, ready for review.
- **Authz tuple novelty experiment:** PR #4041, clean, experiment with no measurable effect (see `2026-11-08-novelty-rerun-result-no-effect-over-20pp`).

### Coverage-gap tasks (new IDs; reasoning in the companion doc)

VITAL
- **V1** Continuous fuzzing farm on pve01 with persistent corpus and triage (M).
- **V2** Hostile-source fuzzing of `migrate/*` (Vault, AWS, Azure, GCP sources, `splitjson`, `cloudentry`, `accessplan`, `healthscan`); no fuzz target exists there today (M).
- **V3** Process-level key lifecycle: rotation, passphrase change, backup, restore, crash, including pending-rotation backup (#4104, #4105) (L).
- **V4** TLS termination and certificate lifecycle: Keyorix terminates TLS itself on HTTP and gRPC (verified); reloader fail-closed, handshake fuzzing, HTTP/2 over ALPN. No server-side mTLS exists today (M).
- **V5** Authorization completeness: extend the `authzdiff` reference model (independent of core, verified) beyond today's 89 of 211 REST and 34 of 46 gRPC operations: secret share/ACL, bulk secret ops, break-glass, access review, risk exception, environment-scoped grants, then SCIM and MFA (M, then long runs).
- **V6** Kubernetes operator and `k8ssync` authorization boundary; likely in first customer installs, no customers yet (M).
- **V7** Egress guard parity across every outbound path against `netutil` with a table of documented differences (siem permits loopback on purpose); decide for `rotation` Azure Graph, `delivery`, `migrate/httpsafe`; absorbs K7 (S).
- **V8** Cross-version differential on dependency bumps: push and wire in n1's `fuzz/version-diff` (same as T3) (S).
- **V9** One typed error mapper plus `FuzzOpenAPIStateful` strict mode as a nightly gate (M).

IMPORTANT
- **I1** Real multi-process and cross-replica races on PostgreSQL (demoted: #4071 was a single failure and is closed; re-promote on recurrence) (M).
- **I2** Fault injection beyond process crash: ENOSPC, fsync EIO, slow disk, PG dropped mid-transaction, partition (extend `faultops`) (M).
- **I3** K7 DSN SSRF follow-ups (S; absorbed by V7).
- **I4** Oracle health: nightly planted-defect suite for every harness (M).
- **I5** Long-lived soak with bounded goroutine, fd, memory, WAL and audit-chain growth (M).
- **I6** Restore of archives from older versions (N-2 to N) (S/M).
- **I7** Sweep of small parsers without targets (`keyfiles`, `statemap`, `secretenv`, `restorejournal`, notifychan, siem formatting) via `autofuzzgen` (S).
- **I8** SDK hostile-server mode and Java JSON parser: review and merge #4043 (S).
- **I9** Long foreground runs (2 h chunks) for bk, rc, b1, wa, wg (ongoing).

NICE TO HAVE: K12 timing (calibrated measurement, not fuzzing), K10, B2, B3, further T2 grammars, dashdiag D2/D3/D4, web UI headers, PQ envelope vectors, LLM-guided harness generation.

NOT WORTH DOING: generic byte fuzzing of stdlib parsers, handler fuzzers without an oracle, GUI fuzzing, coverage-chasing in `internal/core`. See the 2026-11-17 part-2 update for a fuller, reasoned "not building" list from the SSDLC research review: hybrid symbolic/concolic execution for Go (immature tooling), protocol state-machine inference where keyorix already controls both sides of the protocol, firmware/kernel fuzzing (not applicable to this stack), side-channel-guided fuzzing (research-stage, inherits K12's flakiness problem), hardware/data-sensitive fuzzing (no qualifying surface beyond go-tpm, already covered), fully autonomous agentic fuzzing that also patches and merges (conflicts with the project's human-review discipline), and LLM-only severity/exploitability triage without deterministic evidence underneath it.

Method lesson from waves 1 and 2 (record for every future run): unattended `claude -p` sessions end when a turn ends, so they must never wait on a background task or Monitor; fuzz in foreground chunks of at most 540 s; a task prompt must require the minimum real fuzz time, otherwise sessions stop after the harness is built (bk, rc, b1 ended after about 40 minutes; fk, fr, wa were restarted).

## Genuinely open after the 2026-11-12 reconciliation (superseded by the 2026-11-16 update above; kept for the history)
1. B1 wire-protocol fuzzing (largest unbuilt surface: chi router, gRPC, reverse proxy). **Done, see update.**
2. T2 grammar-based mutators (technique upgrade; ASN.1/XML/protobuf). **Done for ASN.1/XML.**
3. K7, K8, K10, K11, K12, D2, D3, D4, B2, B3 (unchecked then; see the 2026-11-16 table). K8: `FuzzAuditCompleteness` and `FuzzOwedAuditRevocations` exist by name in `server/faultops`, verify. K11: `FuzzKEKRotationCrashConsistency` exists by name, verify.
4. New ideas from 2026-11-12: schedule/race fuzzing of rotation, audit chain and token issue/revoke; backup/restore round-trip metamorphic (not only crash points); OpenAPI-driven stateful REST fuzzing; disk/network fault injection beyond process crash; model-based RBAC against a reference model (authzdiff oracle 2 exists and is independent, verified; extension is V5). First three built; fault injection is I2 — **partly built, PG-specific real-fault coverage confirmed still open, see the 2026-11-17 update.**
5. From that week: n4 left mysql prepared statements, `caching_sha2_password` over TLS, go-redis and mongo follow-ups undone. Partly done in #4158, #4365 and #4321.

---

## Original backlog (2026-09-18), kept for reference

### keyorix first-party
K1 JSON bounded-work on decode (High). K2 cert-chain validation invariant (High). K3 AEAD key-commitment (Med-High). K4 bundle decompression-bomb (Med). K5 multi-tenant isolation gRPC (Med). K6 Connect ref-scoping gRPC (Med). K7 DSN SSRF follow-ups: NAT64 local-use /48, IsLinkLocal NAT64-of-IMDS, multi-host DSN register-time validation (Med). K8 handler/service-level audit completeness (Med). K9 identity-cache vs DB-revalidate differential (Med). K10 xml-roundtrip-validator contract differential (Low-Med). K11 KEK-passphrase rotation sweep (verify first). K12 constant-time/timing invariant (Low, flaky-prone).

### dashdiag
D1 whole-bundle oracle 3, metamorphic no-verdict-flip (High). D2 cross-distro verdict differential (Med). D3 generalized metamorphic verdict-integrity (Med). D4 terminal-escape report injection (Low-Med).

### Third-party / transitive
T1 transitive parser pour points (Med-High). T2 structure-aware mutators (Med). T3 cross-version differential on dep bumps (Med).

### Breakthrough / infra
B1 wire-protocol fuzzing (Med-High). B2 SAST-guided targeting harvest and promote (Med). B3 IAST-style taint+alloc monitor (Low, research).

Shipped in the original program (for reconciliation): `FuzzParseResponse`, `FuzzParseResponseXSW`, `FuzzJWTAlgorithmConfusion`, `FuzzOIDCVerifierVerify/Claims`, `FuzzVerifyIDToken`, `FuzzPATRestrictionAllows`, `FuzzGRPCRESTSecretReadAuthzParity`, `FuzzCoreOperationSequence`, `FuzzStorageBackendDifferential`, `FuzzDigitorusPKCS7BoundedWork`, `FuzzXMLEncGCMIntegrity`, `FuzzEtreeRoundTripIdempotent`, `FuzzKeyorixHTTPAPISequence`, `FuzzAEADTamperRoundTrip`, dashdiag verdict-integrity family; crash-consistency family (#1918), URL open-redirect #1923, multi-tenant REST #1924, SAST infra #1925, CSV formula #1926/#1100, bundle traversal #1927, Connect ref-scoping REST #1929, identity normalization #1930, admin-DSN SSRF #1931, LIKE escaper #1934, ParseResponse error oracle #1935, pagination bound #1936, NAT64 SSRF #1937.
