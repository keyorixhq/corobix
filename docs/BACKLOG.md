# Fuzzer backlog: open items only

Canonical, short list. Last reconciled **2026-11-20**. History, reasoning and every dated update live in
`2026-09-18-fuzzer-backlog-not-yet-implemented.md` (read it for the why; edit this file for the what).

Rules for this file: one line per item; id, state, next step, reference. When an item is done, delete the line
(its history stays in the history file). State is verified unless it says "not re-verified".
Discipline for every new fuzzer is unchanged (see the history file header): sound oracles only, red-proof first,
DCO `-s`, no attribution, reproducer bytes private, a real find goes through the FINDING workflow.

## 1. PRs and issues waiting on a human (verified 2026-11-20)

| Item | State | Next step |
|---|---|---|
| keyorix #4522 V5EXT..V5EXT3 (authz model, core suspended-actor guards) | OPEN | review, merge |
| pve01 local clone `v5ext3` (7 commits never pushed, branch `clean/v5ext3`) | verified 2026-11-20: byte-identical to #4522's current tip on the shared files (`access_review_campaign.go` diff is empty; `ops_v5ext3_test.go`/`actor_active_entrypoints_test.go` differ only cosmetically) | do not push — stale duplicate, no new content vs #4522 |
| keyorix #4523 V5EXT4 (bulk.rotate, MFA step-up, SCIM) | OPEN, stacked on #4522 | retarget to main after #4522 merges |
| keyorix #4494 H6 third-party DB-driver report (docs only) | OPEN, no review | merge |
| keyorix #4041 authz tuple novelty experiment (no measurable effect) | OPEN draft | decide: close or keep |
| keyorix #4525 MFA self-service ops answer 400 (waiver `known-12`) | OPEN issue | retired by V5EXT6 item 2 |
| V5EXT5 branch `fuzz/v5-authz-model-extension-5` | pushed, no PR (not re-verified) | PR on Andrei's word |
| V9GATE branch `fuzz/v9-nightly-strict-gate` (closes backlog item V9 below) | pushed 2026-11-20, no PR | PR on Andrei's word; see `docs/fuzzing/v9-status.md` and the proposed workflow file on the branch |
| V5EXT7 branch `fuzz/v5-authz-model-extension-7` | pushed 2026-11-20, no PR | PR on Andrei's word |
| PBG1 branch `fuzz/pbg1-protobuf-grammar-grpc` | pushed 2026-11-20, no PR | PR on Andrei's word |
| libknown1 branch `fuzz/libconformance-known-classes` | pushed 2026-11-20, no PR | PR on Andrei's word |
| libknown2 branch `fuzz/azurekv-bounded-work` | pushed 2026-11-20, no PR | PR on Andrei's word |
| libknown3 branch `fuzz/awssm-bounded-work` | pushed 2026-11-20, no PR | PR on Andrei's word |
| AI-T3 branch `fuzz/ait3-finding-regate` (closes backlog item AI-T3 below) | pushed (2026-11-18 session), no PR (checked 2026-11-20: `GET .../pulls?head=...` returns empty) | PR on Andrei's word |
| `fixpve` on pve01 (`/root/work/fixpve/`, 7-PR conflict-resolution task) | DONE 2026-11-20 — `FIXPVE-1 DONE`; 3 of 7 PRs were already squash-merged, the other 4 (`#4435`, `#4431`, `#4434`, `#4418`) force-with-lease pushed with conflicts resolved, verified against GitHub (SHAs match) | nothing — PRs already exist upstream, this only unblocked their CI |
| AI-T4 disclosure-draft command + cwe/fix_direction/duplicate_check fields (closes backlog item AI-T4 below) | fuzz-corpus repo, branch `fuzz-corpus/ait4-disclosure-draft-gen`, pushed 2026-11-20, sha `6d09b1d5`, no PR | PR on Andrei's word |
| SG1 field-weighted mutation experiment (closes backlog item SG1 below) | keyorix repo, branch `fuzz/sg1-field-weighted-mutation`, pushed 2026-11-20, no PR — **DROP**: 0/5 plants met the 1.5x KEEP threshold (actual 1.00-1.05x); experimental code left committed, opt-in (`SG1_FW=1`), marked DROPPED; see `server/authzdiff/sg1-field-weighted-mutation.md` on the branch | PR on Andrei's word; SG1 also recommends closing #4041 with the same DROP verdict (two independent null results) |
| AI-T2 FINDING regression-test requirement and checker (closes backlog item AI-T2 below) | keyorix repo, branch `docs/ait2-finding-regression-test-requirement`, pushed 2026-11-20, sha `22b644a80`, no PR — template at `docs/findings/TEMPLATE.md`, checker `TestFindingRegressionTests_NamedTestsExist` in `internal/docsdrift/finding_regression_test.go`, worked examples backfilled in 3 existing finding docs, workflow documented in CLAUDE.md "Writing a FINDING doc" section | PR on Andrei's word; TODO-ISSUE: 42 pre-existing finding docs predate the requirement and are silently skipped by the checker — a later pass could backfill the unambiguous ones, no blocker |
| P7T re-run of pkcs7/timestamp harness (closes backlog item P7T below) | fuzz-corpus repo, branch `fuzz/p7t2-rerun-pkcs7-timestamp`, pushed 2026-11-20, sha `a002ed72`, no PR — 10 chunks x 480s, ~88M execs, 0 findings; harness quiet, recommend weekly (not nightly) rotation slot, priority order FuzzParseProcess/FuzzBER2DER/FuzzWatch/FuzzParse(tsd) | PR on Andrei's word |
| AI-T1 structured first-pass crash triage (closes backlog item AI-T1 below) | fuzz-corpus repo, branch `fuzz/ait1-structured-crash-triage`, pushed 2026-11-20, sha `3c78b2bf`, no PR — new `fz_ai_triage.py`, `fz.py intake --triage` (flag-gated, default off); deterministic evidence (stack frames via `fz_scrub` + surface heuristics) feeds LLM first-pass note (root_cause_class + attacker_control + trust_boundary + privilege_required); human review required, no auto-fix; `ANTHROPIC_API_KEY` not set in the session so the actual LLM call path wasn't exercised, only the graceful-skip path | PR on Andrei's word; TODO-ISSUE: keyorix-audit-tooling/entrypoints.json trust-boundary integration (repo doesn't exist yet); TODO-ISSUE: DAST-finding coverage not yet built |
| T2 protobuf grammar mutator (closes backlog item T2 below) | keyorix repo, branch `fuzz/t2-protobuf-grammar-mutator`, pushed 2026-11-20, sha `1a3d2aba0`, no PR — `internal/fuzzutil/grammar/protobuf.go` (ProtoMsg/ProtoField/ProtoFieldMut + DecodeProto, 4 mutation kinds: NonMinimalVarint/WrongWireType/OverlongVarint/LenDelta), wired into new oracle `FuzzProtobufGrammarComplexity` in `internal/libconformance/complexity_protobuf_grammar_fuzz_test.go` (90s run: 128k execs, 95 new coverage paths, 0 crashes) | PR on Andrei's word; TODO-ISSUE: changelog fragment uses branch-slug naming, rename to PR-number once a PR is opened |
| V5EXT6/6b/7 reconciliation (closes the "V5EXT6 running/unreported" line that was in section 2) | keyorix repo — confirmed already pushed to GitHub (checked 2026-11-20 via `git ls-remote`, not just pve01-local chaining): `fuzz/v5-authz-model-extension-6` sha `4c789a13a`, `...-7` sha `a740b0c8d`. V5EXT6: MFA `requireActorActive` + PreconditionFailed oracle. V5EXT6b: mfa.enroll binding. V5EXT7: verified share write ops + bulk env-copy were ALREADY bound (`phase5Ops()`, stale "not bound" comment removed) and bound schedule/classification/restricted-access ops. | PR on Andrei's word; TODO-ISSUE (from V5EXT7): secret-access-requests endpoints (3 routes, no cheap fixture), secret.render (needs template fixture), secret.transfer-ownership (ownership semantics undefined), HARDENING: ClassifySecret missing requireActorActive, HARDENING: SetSecretSchedule/DeleteSecretSchedule no actorID param |
| I5 long soak (closes backlog item I5 below) | keyorix repo, branch `fuzz/i5-soak-long-run-confirm`, no commit (verification-only, no code changes) — `TestSoakBoundedGrowth` run at 482s/133,350 ops (SQLite; Postgres skipped, no `KEYORIX_TEST_PG_DSN` on pve01); all six oracles green (goroutines/fds flat, heap slope 0.7% of ceiling, db-bytes/record stable ~583B, audit chain 100% valid 157308/0, latency drift 1.07x); confirmed cross-invocation chaining is architecturally impossible (`tb.TempDir()` per run) — true multi-hour confirmation needs a dedicated systemd/tmux process outside the agentic-session model | nothing to push (no commit); TODO-ISSUE: run a 4h+ systemd/tmux soak on pve01 outside session model when convenient; TODO-ISSUE: Postgres soak path needs `KEYORIX_TEST_PG_DSN` set up |
| LS0 library-surface fuzzing survey (Stage 0 of the pkcs7 full-surface pilot, see `docs/2026-11-19-research-task-full-surface-library-fuzzing-pkcs7-pilot.md`) | keyorix repo, branch `docs/ls0-library-fuzzing-survey`, pushed 2026-11-20, sha `a51d90e4e` — `docs/fuzz/library-surface/survey.md`; had live web access (GitHub API + pkg.go.dev), all facts verified live, nothing unverified; confirmed pkcs7 maintainer turnaround (PR #23 BER memory exhaustion merged same-day 2026-09-14, PR #25 CBC padding panic merged same-day 2026-11-04); inventoried 27 exported pkcs7 symbols, only 3 covered by existing fuzz targets (all `pkcs7.Parse` only), 24 uncovered; recommended toolchain: `bwgen`+`go/types` method walker (inventory/targets), `reachgen`+`govulncheck`+`gocyclo` (risk ranking), `openssl cms` subprocess + sibling forks + `go-gremlins/gremlins` (oracle/differential) | PR on Andrei's word; **corrections to the brief**: `internal/boundedworksweep` → actually `bwgen` (`scripts/fuzzing/bwgen/`) + `internal/fuzzutil/boundedwork.go`; `scripts/fuzzing/depmatrix` does not exist (TODO-ISSUE, closest is `reachgen`'s RANKED-TOP40.md); the Corobix fuzz-runner lives at `keyorixhq/fuzz-harness` not corobix-private — "Corobix" is a system/concept name, not a repo path; `thepudds/fzgen` and `zimmski/go-mutesting` are stale, dropped in favor of `go-gremlins/gremlins`; next step is Stage 1 (API inventory) per the brief |

| LS1 pkcs7 API inventory (Stage 1 of the pkcs7 full-surface pilot) | keyorix repo, branch `docs/ls1-library-fuzzing-api-inventory`, pushed 2026-11-21, sha `b948eb68e` (verified via `git ls-remote`) — `docs/fuzz/library-surface/api-inventory.json` + `API-INVENTORY.md` (27 symbols, 1 covered — LS0's "3 covered" was 3 harnesses all on `Parse`, not 3 symbols), new portable generator `scripts/fuzzing/apigen/` (go/types method walker), portability-confirmed on `github.com/google/uuid` (59 symbols, 0 covered); govulncheck unavailable offline, manual check PASS for pinned pkcs7 version | PR on Andrei's word; superseded by LS2 below; TODO-ISSUE: govulncheck not installed in offline module cache; TODO-ISSUE: `alloc_in_callee` heuristic misses inter-procedural allocs (Parse/Decrypt/DecryptUsingPSK need manual `true`); TODO-ISSUE: document apigen's `-srcdir` workaround (GOPROXY=off workspace contamination) in `scripts/fuzzing/README.md` |
| LS2 pkcs7 Verify/Decrypt fuzz harnesses (Stage 2 of the pkcs7 full-surface pilot) | keyorix repo, branch `docs/ls2-library-fuzzing-pkcs7-targets`, pushed 2026-11-21, sha `4aefcc7ce` (verified via `git ls-remote`) — 6 new harnesses in `internal/libconformance/`: `FuzzPKCS7VerifyWithOpts` (tier-1, differential oracle vs crypto/x509, 975k execs/120s clean), `FuzzPKCS7Verify`/`VerifyWithChain`/`VerifyWithChainAtTime` (panic/hang + differential, ~1.3M execs each/120s clean), `FuzzPKCS7DecryptUsingPSK` (tier-1, bounded-allocation oracle vs GHSA-3xqc-rpq8-wgp9 class, 710k execs/120s clean), `FuzzPKCS7Decrypt` (RSA-only, ML-KEM path deferred, 1.3M execs/120s clean); coverage 1/27 → 7/27 symbols; zero findings; DROPPED an openssl-cms-subprocess differential oracle as too fragile (same DROP discipline as SG1) | PR on Andrei's word; launching Stage 3 (LS3) when picked up — remaining: ML-KEM/PQ Decrypt path, signing surface (Encrypt/NewSignedData/AddSigner*/Finish), DegenerateCertificate (15-min bwgen task), TimeStamping-EKU variant of VerifyWithOpts matching notary.go:179's real caller |
| K12 constant-time/timing invariant testing (closes backlog item K12 below) | keyorix repo, branch `fuzz/k12-timing-invariant`, pushed 2026-11-21, sha `9e2fcad56` (verified via `git ls-remote`) — 9 new deterministic AST/structural guard tests (no wall-clock measurement) in `internal/core/guards/` + `internal/recoverykey/`: timing-equalization call-count guards for `VerifyPasswordCredentials`/`verifyCurrentPassword`/`VerifyMFACredentials` (dummy-bcrypt and recordFailedLogin call counts, red/green-proved), constant-time-primitive guards for `bootstrapSystemLocked`/`validateTOTPStep`/`CheckSCIMTokenShape`/`recoverykey.Verify` (confirms `subtle.ConstantTimeCompare` used, no `bytes.Equal` fallback, red/green-proved); classification HARDENING — no production bug found, all reviewed sites already correct; wall-clock timing measurement DROPPED as planned (backlog's own "flaky-prone" flag) | PR on Andrei's word; TODO-ISSUE: extend constant-time guard to `internal/core/secrets.go:810` (low priority, not an attacker oracle); K12 fully closed, remove from section 3 |
| V5EXT8 authzdiff: impersonation.start + mfaReset.cancel (further narrows "V5 rest" below) | keyorix repo, branch `fuzz/v5-authz-model-extension-8`, pushed 2026-11-21, sha `713628094` (verified via `git ls-remote`) — bound `impersonation.start` (`POST /api/v1/admin/impersonate`) and `mfaReset.cancel` (`POST /api/v1/mfa-reset-requests/{id}/cancel`), both red-proved via plants; break-glass was found ALREADY bound in V5/V5EXT/V5EXT2 (no work needed); MFA-reset Request/Approve and impersonation.end and all WebAuthn ops deferred (need TOTP/session fixtures) | PR on Andrei's word; **HARDENING-V5EXT8-1** (TODO-ISSUE): `router.go:1272` route gate for mfa-reset-requests/cancel uses `users.write@global`, weaker than core's actual `isGlobalAdminRoleName` check — not exploitable today (users.write@global is only held by admin-bypass roles that also carry admin role names) but the route gate should be tightened; remaining unbound: MFA-reset Request/Approve, impersonation.end, WebAuthn registration/credentials |

## 2. Running or unreported work (not re-verified unless noted)

- pve01 sessions wa1, yg2 (started 2026-11-20 about 12:45 Madrid, reports filed): check whether
  KFZ-2026-153 (cbor re-encoding nondeterminism) is reachable in keyorix via the trace table, and whether the js1
  `Validate` stack-overflow path is reachable with YAML-sourced data. (v5ext7 from the same batch is done and
  pushed — see section 1.)
- Wave6 results never reconciled: JF4 (jsonschema differential), PD2 (PG vs SQLite at scale); also PBG1/PBG2,
  FSPG, AIT3. Logs under `/mnt/data/wave6/out/`.
- DAST (CT 221): first scan results after the 2026-11-18 repair not confirmed; `/opt/keyorix-dast` scripts and
  config are not in the repo (decide: `scripts/dast/` on a branch).
- libs rig on pve01: `deploy/deploy.sh libs` not run after corobix PR #41 (ships `targets/libs` sources).

## 3. Fuzzers and gaps still to build

| Id | What | Priority | Notes |
|---|---|---|---|
| DUALV1 | Fuzz both the pinned and the latest version of a library (x1/x2): `-next` module, allowlist row, x1-vs-x2 differential, 70/30 budget | not urgent, should be done | trigger: first library pinned back; allowlist is empty today. Write-up in the Keyorix project docs, `2026-11-20-fuzzer-backlog-dual-version-fuzzing-DUALV1` |
| V5 rest | Unbound authz areas, narrowed 2026-11-21: break-glass found already fully bound; impersonation.start + mfaReset.cancel now DONE (see V5EXT8 in section 1) — remaining unbound: MFA reset Request/Approve (needs TOTP fixture), impersonation.end (needs session fixture), WebAuthn registration/credentials (needs authenticator fixture) | medium | unblocked; needs a V5EXT9 with the three deferred fixtures built first |
| V3 | KeyManager lock-split decision #4376 | medium | decision pending |
| SG2/G3 | Reachability pruning, directed fuzzing for Go | speculative | same measure-or-drop bar |
| vCD V9 | vCD scope of V9 | low | |

## 4. Follow-ups from findings and triage

- Registry: add records (or append to KFZ-2026-153) for cb1 F2 (colliding `map[any]any` keys) and the js1
  `Validate` stack-overflow finding. A follow-up to the cbor maintainer about F2 only on Andrei's word, same private
  channel, not a public issue.
- dashdiag: apply the DS1-F4 and F6 fixes (login.defs trailing garbage, /proc start time overflow); decide NET1-F1
  (os.Root confinement) and upstream reports for pro-bing and go-sdk.
- Upstream filing decisions: go-redis OOM from an unguarded declared bulk length; go-yaml v4 C1 control
  characters (check the registry first, a comment was drafted 2026-11-16).
- Harness fixes proposed 2026-11-15 but not applied: `server/authzdiff/harness_test.go` and
  `authcache_differential_fuzz_test.go` op-cap (the two false-positive crashers #118/#119 are closed).
- KFZ-2026-159 config allocation amplification: nested-brace allocation tracked in fuzz-corpus #154.
- 2026-11-27 check on upstream silence: goxmldsig #209/#210, charmbracelet/x #1046/#1026/#1037 (scheduled task set).

## 5. Infrastructure and operations decisions

- `libsfuzz` (pve01): keep off. Decide: run only in a night window (22:00 to 03:30 Madrid, `Nice=15`,
  `PARALLEL=2`, `CPUQuota=200%`, away from the DAST window) and make `gate.sh` count it.
- Weekly pin sync: launchd job on the Mac (Monday 09:17) opens one PR in corobix; after a merge, run
  `deploy/deploy.sh libs-extra` (and `libs`).
- Keep pve01 to 3 or 4 parallel sessions; fuzz in foreground chunks of at most 540 s.

## 6. Explicitly not building

Hybrid symbolic/concolic execution for Go; protocol state-machine inference where keyorix controls both sides;
firmware/kernel fuzzing; side-channel-guided fuzzing; hardware/data-sensitive fuzzing; fully autonomous
fuzz-triage-patch-merge agents; LLM-only severity judging; generic byte fuzzing of stdlib parsers, handler
fuzzers without an oracle, GUI fuzzing. Reasons are in the history file (2026-11-17 part 2).
