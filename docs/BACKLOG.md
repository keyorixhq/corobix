# Fuzzer backlog: open items only

Canonical, short list. Last reconciled **2026-11-21**. History, reasoning and every dated update live in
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
| V9GATE/V9GATE2 branch `fuzz/v9-nightly-strict-gate`, sha `0595dbcd2` (verified via `git ls-remote`) — V9GATE2 was an independent follow-up verification (prior session held the write lock and committed); confirmed `osOracleTypedError` runs in both `TestOSFErrorMapperCensus` (wide, all 310 ops) and inside `FuzzOpenAPIStateful` itself (deep, fuzzed sequences) — distinct, not duplicates; strict mode (`KEYORIX_OSF_STRICT=1`) gates oracles 1 and 7 only, confirmed NOT wired into any CI workflow (grepped `.github/workflows/`); census + strict-exceptions tests PASS, 3x60s strict fuzz chunks (~36k execs) clean | PR on Andrei's word; see `docs/fuzzing/v9-status.md` and the proposed workflow file on the branch; TODO-ISSUE: `createRotationPolicy`/`createRejectionReasonTemplate` undeclared-500 waivers need real GitHub issues (text drafted in report); TODO-ISSUE: wire the proposed nightly workflow once maintainer approves runner-minute budget; TODO-ISSUE: no committed seed corpus for `FuzzOpenAPIStateful` yet |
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
| LS3 pkcs7 remaining-surface fuzz harnesses (Stage 3 of the pkcs7 full-surface pilot, closes LS2's leftovers) | keyorix repo, branch `docs/ls3-library-fuzzing-pkcs7-remaining`, pushed 2026-11-21, sha `4bccb36fe` (verified via `git ls-remote`) — 4 leftovers from LS2 all completed: `FuzzPKCS7DegenerateCertificate` (hand-written DER seeds, bwgen's generic seeds parse-errored below the floor thresholds), `FuzzPKCS7VerifyWithOpts` extended with a TSA-EKU seed (also fixed a DEFECT in the oracle itself — `verifyPKCS7ReferenceAccepts` was missing `KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}`, causing a false "FAIL-CLOSED VIOLATION", red/green-proved), `FuzzPKCS7DecryptMLKEM768` (new ML-KEM-768 decapsulation path, only 691 execs/120s — large KEM-ciphertext seed starves the mutator), and the signing/encrypt surface (`FuzzPKCS7Sign`/`SignWithChain`/`Encrypt`/`EncryptUsingPSK`); coverage 7/27 → 14/27 symbols; zero VULNERABILITY/SECURITY-DEFECT findings | PR on Andrei's word; LEFTOVERS for a future LS4: ML-KEM-1024 decrypt path (TODO-ISSUE, no tracking issue), remaining 13/27 symbols (`IsPKCS7`, `UnmarshalSignedAttribute`, `GetOnlySigner`, `GetRecipients`, `SetDigestAlgorithm`, `SetEncryptionAlgorithm`, `AddCertificate`, `Detach`, OID/attribute helpers), a sign→verify round-trip oracle (current Sign harnesses are never-panic/never-hang only), and a longer (480s+) ML-KEM run to build a richer corpus |
| LS4 pkcs7 UnmarshalSignedAttribute/GetOnlySigner/SignWithoutAttr + sign-verify round-trip oracle (Stage 4 of the pkcs7 full-surface pilot, closes LS3's round-trip-oracle leftover) | keyorix repo, branch `docs/ls4-library-fuzzing-pkcs7-attrs-and-signwithoutattr`, pushed 2026-11-21, sha `713366874` (verified via `git ls-remote`) — 3 new harnesses in `internal/libconformance/`: `FuzzPKCS7UnmarshalSignedAttribute`, `FuzzPKCS7GetOnlySigner` (both ~1.4M execs/121s), `FuzzPKCS7SignWithoutAttr` (592k execs/120s); added a sign-then-verify round-trip oracle to `FuzzPKCS7Sign`/`FuzzPKCS7SignWithChain` (LS3's leftover item 2), 410,319 successful round-trips, no failures; coverage 14/27 → 17/27 symbols; zero findings (EXPECTED-DIFFERENCE, none found) | PR on Andrei's word; LEFTOVERS resolved by LS5 (see LS5 row above: 1 COMPOSE, 9 DROP); ML-KEM-1024 decrypt path still separate/unscoped, TODO-ISSUE |
| LS5 pkcs7 remaining-10-symbol DROP/COMPOSE decision (Stage 5, closes the pkcs7 full-surface pilot) | keyorix repo, branch `docs/ls5-library-fuzzing-pkcs7-remaining-decision`, pushed 2026-11-21, sha `04b5a0e99` (verified via `git ls-remote`) — formal decision on LS4's remaining 10 symbols (all `*SignedData` setters/trivial formatters + 2 standalone helpers): 1 COMPOSE (`RemoveAuthenticatedAttributes`, added as a toggle to `FuzzPKCS7Sign`/`FuzzPKCS7SignWithChain` — oracle asserts `VerifyWithChain` returns non-nil error, not panic, once auth attrs are stripped post-signing; 317k + 78k execs/158s each, clean), 9 DROP (no attacker-byte input shape at the call boundary — typed-value setters, void accessors, or `fmt.Sprintf`/switch-statement bodies with no parsing); pilot closes at coverage 17/27 → **18/27** symbols, 9 formally dropped as out-of-scope | PR on Andrei's word; pkcs7 full-surface pilot (LS0-LS5) is now fully closed — TODO-ISSUE carried forward: ML-KEM-1024 decrypt path (LS3 leftover) remains separate/unscoped |
| LS6 pkcs7 ML-KEM-1024 decrypt harness (closes the LS3/LS5 ML-KEM-1024 leftover; does NOT change pilot's 18/27 count — additional path coverage of an already-counted symbol, `Decrypt`) | keyorix repo, branch `docs/ls6-library-fuzzing-pkcs7-mlkem1024`, pushed 2026-11-21, sha `bb2bbf0e3` (verified via `git ls-remote`) — new `FuzzPKCS7DecryptMLKEM1024` in `internal/libconformance/` mirroring the existing 768 harness (`mlkem1024FuzzCert`/`buildMLKEM1024FuzzCert`/`buildMLKEM1024SeedEnvelope`), confirmed `pkcs7.OIDKeyAlgorithmMLKEM1024` exported and the kem.go dispatch genuinely symmetric for 768 vs 1024 before building (per the prompt's explicit instruction not to assume); 59,104 execs/120s, 0 findings, no behavioural asymmetry vs 768 found | PR on Andrei's word; TODO-ISSUE: the 13 LS2-LS4 pilot targets (incl. this one) have no tracking issue numbers assigned in any session; ML-KEM-1024 leftover now fully closed |
| K12 constant-time/timing invariant testing (closes backlog item K12 below) | keyorix repo, branch `fuzz/k12-timing-invariant`, pushed 2026-11-21, sha `9e2fcad56` (verified via `git ls-remote`) — 9 new deterministic AST/structural guard tests (no wall-clock measurement) in `internal/core/guards/` + `internal/recoverykey/`: timing-equalization call-count guards for `VerifyPasswordCredentials`/`verifyCurrentPassword`/`VerifyMFACredentials` (dummy-bcrypt and recordFailedLogin call counts, red/green-proved), constant-time-primitive guards for `bootstrapSystemLocked`/`validateTOTPStep`/`CheckSCIMTokenShape`/`recoverykey.Verify` (confirms `subtle.ConstantTimeCompare` used, no `bytes.Equal` fallback, red/green-proved); classification HARDENING — no production bug found, all reviewed sites already correct; wall-clock timing measurement DROPPED as planned (backlog's own "flaky-prone" flag) | PR on Andrei's word; TODO-ISSUE: extend constant-time guard to `internal/core/secrets.go:810` (low priority, not an attacker oracle); K12 fully closed, remove from section 3 |
| V5EXT8 authzdiff: impersonation.start + mfaReset.cancel (further narrows "V5 rest" below) | keyorix repo, branch `fuzz/v5-authz-model-extension-8`, pushed 2026-11-21, sha `713628094` (verified via `git ls-remote`) — bound `impersonation.start` (`POST /api/v1/admin/impersonate`) and `mfaReset.cancel` (`POST /api/v1/mfa-reset-requests/{id}/cancel`), both red-proved via plants; break-glass was found ALREADY bound in V5/V5EXT/V5EXT2 (no work needed); MFA-reset Request/Approve and impersonation.end and all WebAuthn ops deferred (need TOTP/session fixtures) | PR on Andrei's word; **HARDENING-V5EXT8-1** (TODO-ISSUE): `router.go:1272` route gate for mfa-reset-requests/cancel uses `users.write@global`, weaker than core's actual `isGlobalAdminRoleName` check — not exploitable today (users.write@global is only held by admin-bypass roles that also carry admin role names) but the route gate should be tightened; remaining unbound: MFA-reset Request/Approve, impersonation.end, WebAuthn registration/credentials |
| V5EXT9 authzdiff: impersonation.end + webauthn.deleteCredential + mfaReset.request/approve (closes "V5 rest" below — all three deferred fixtures from V5EXT8 now built) | keyorix repo, branch `fuzz/v5-authz-model-extension-9`, pushed 2026-11-21, sha `6ff4307db` (verified via `git ls-remote`) — bound `impersonation.end` (new `pkImpersonating` fixture via `StartImpersonation`), `webauthn.deleteCredential` (new `pkMFAUser` WebAuthn credential row direct-inserted in `seed()`), `mfaReset.request`/`mfaReset.approve` (new `pkMFAResetActor` TOTP-enrolled admin fixture); extended the harness's PreconditionFailed model to strip `impersonatingSession` alongside MFA flags; 3 new plants, all red-proved; also fixed a test-only DEFECT — V5EXT8/V5EXT9 mfaReset ops were missing `globalHandler: true`, caught by `TestGlobalHandlerFlagMatchesRouter` | PR on Andrei's word; **HARDENING-V5EXT9-1** (TODO-ISSUE, same pattern as HARDENING-V5EXT8-1): `mfaReset.request`/`approve` route gate (`users.write@global`) is weaker than core's `requireMFAResetActor` (human + global admin role + TOTP reauth) — not exploitable, core always runs first; no plant added, would need a third TOTP-enrolled fixture user; remaining unbound WebAuthn: `BeginWebAuthnRegistration`/`FinishWebAuthnRegistration`/`BeginWebAuthnReauth`/`FinishWebAuthnReauth` (need `webauthnRP` wiring, nil in harness), `ListWebAuthnCredentials` (read-only, out of binding scope); V5 rest fully closed — remove from section 3 |
| SG2/G3 milestone-pruning A/B experiment (closes backlog item SG2/G3 below) | keyorix repo, branch `fuzz/sg2g3-milestone-pruning-experiment`, pushed 2026-11-21, sha `8e0d5480d` (verified via `git ls-remote`) — **DROPPED**: chose `FuzzCoreOperationSequence`/`internal/core/permissions.go:246` (negate-cond on `else if ok {`) after `FuzzAuthzDiff` turned out test-only (oraclehealth skips `_test.go`, 0 mutations) and `FuzzCrossReplicaOps` needs Postgres; baseline and pruned kill rate both 10/10 (100%), difference 0pp, Fisher p=1.0 — same 20pp frozen-rule bar as #4041/SG1, formally DROPPED; structural reason: the oracle's two detection mechanisms (caught at seed#0's first CREATE step, before any pruning checkpoint could fire) leave no 2/10–7/10 "room to improve" window for this target+mutant, so pruning genuinely cannot show an effect here regardless of implementation quality; new pruned prototype (`FuzzCoreOperationSequencePruned`-style target) and `docs/findings/2026-11-21-sg2-g3-milestone-pruning-decision.md` committed on the branch, no production-code change | PR on Andrei's word; third independent null result alongside #4041 and SG1 (all three speculative mutation/pruning experiments DROPPED under the same bar); TODO-ISSUE: a future attempt on a sparser-seed/weaker-oracle target (candidates named in the report) could still show an effect — not attempted here; SG2/G3 fully closed — remove from section 3 |
| V9 nightly strict-gate workflow build (closes "vCD V9" below; builds on V9GATE/V9GATE2's verification row above) | keyorix repo — **pushed under a renamed branch** `fuzz/v9-nightly-strict-gate-workflow`, sha `f11eb90f5` (verified via `git ls-remote`); the session's clone branched off a stale `main` and never saw V9GATE2's already-pushed docs-only commit on `fuzz/v9-nightly-strict-gate` (sha `0595dbcd2`), so pushing under the original name was rejected as non-fast-forward (divergent history) — renamed the local branch before pushing rather than force-pushing over V9GATE2's work. Built `.github/workflows/openapi-strict-nightly.yml` (daily 08:43 UTC, `fuzztime=1800s`, SQLite backend, `scripts/ci/failure-issue.sh` alerting, scheduled clear of all other nightly slots); re-confirmed the typed-error-mapper piece (oracle 6/7, `osOracleTypedError`) already done, no action needed; found and waivered one new undeclared-500 in strict mode, **OPENAPI-STATEFUL-9-class** on `createFolder` (`core.CreateFolder` passes a raw unique-constraint violation through unwrapped, same missing-Conflict-sentinel pattern as the existing `createSecretTemplate`/`createRejectionReasonTemplate` waivers), red/green-proved (red via a temporary injected 500 in `ListProjects`, reverted, production file clean) | PR on Andrei's word; **two divergent branches now exist for this backlog item** — `fuzz/v9-nightly-strict-gate` (V9GATE/V9GATE2, docs-only) and `fuzz/v9-nightly-strict-gate-workflow` (this session, the actual workflow) — Andrei should pick which base to retarget/merge from before opening a PR; TODO-ISSUE: `createFolder` Conflict-sentinel fix in `internal/core/secrets.go` (tracked under umbrella `#4132`/NEEDS ISSUE in the TSV), owner catalog-handlers; vCD V9 fully closed — removed from section 3 |
| JF4 jsonschema $ref differential (wave6, reconciled 2026-11-21) | keyorix repo, branch `fuzz/jf4-jsonschema-differential` — **already merged**, PR [#4408](https://github.com/keyorixhq/keyorix/pull/4408), merged 2026-11-17T17:51:15Z, tip `aa8721a11` (went through review: commits address review items M1/M2/L1/L2/M3/I1 on top of the original `75c2fadc7`) | nothing — fully closed, no action needed |
| PD2 PG-vs-SQLite backend-diff scale campaign (wave6, reconciled 2026-11-21) | keyorix repo, branch `fuzz/pd2-backend-diff-scale`, just pushed 2026-11-21, sha `41089b6d0` (verified via `git ls-remote`) — the pve01 clone's commit was 2 days old and only local; pushed now so the work isn't stranded. 36 clean chunks on CT 270 (keyorix-pgdiff), corpus 2865→3294, zero backend divergence; cumulative **5.42/20 worker-hours (27.1%)** toward the negative-result target | PR on Andrei's word; **not closeable yet** — needs ~14.6 more clean worker-hours on CT 270 (corpus cache is warm and ready) before the 20h negative-result bar is met; keep in section 2 until then |
| PBG2 gRPC existence-leak + streaming + resguard oracles (wave8, reconciled 2026-11-21, stacks on PBG1) | keyorix repo — **already pushed**, confirmed via `git ls-remote` against branch `fuzz/pbg2-grpc-existence-streaming`, tip `5656a658f` (pve01's checked-out local branch name was `clean/pbg2`, same content, different local branch name — a leftover duplicate local branch `fuzz/pbg2-grpc-existence-streaming` at `fbf2fbb07` with identical commit message is stale and can be deleted). ADR-096 existence-leak oracle (29/88 ID-bearing unary methods), streaming auth-before-data harness (`StreamAuditLogs`), resguard heap-amplification oracle; 49 min combined fuzz time, 0 VULNERABILITY/SECURITY-DEFECT | PR on Andrei's word; **RESOURCE-AMP-1 (CANDIDATE, TODO-ISSUE)**: `ConnectService/DeleteRefGrant` shows ~89,000× allocation amplification on a 2-byte input (178KB/call steady-state) — needs human profiling (`go test -memprofile`) to confirm whether it's a real per-request buffer or cache/query-planner warm-up cost; HARDENING-1/2 (reproduced from PBG1): all unary+streaming proto-decode failures return `codes.Internal` instead of `codes.InvalidArgument` (interceptor proposal in the report, not applied) |
| FSPG real PostgreSQL connection-loss fault coverage (wave7, reconciled 2026-11-21) | keyorix repo — **already pushed**, confirmed via `git fetch`+`merge-base --is-ancestor`: pve01's commit `fdeaabc9e` is an ancestor of origin's current tip `74d9078b7` on branch `fuzz/fspg-postgres-real-faults` (someone already merged main into it upstream) — new test-only package `server/pgfault/` wraps a PostgreSQL-wire-protocol fault proxy around the real audit-commit path (`LocalStorage.LogAuditEvent`/`VerifyAuditChain`) on the shared CT 270 Postgres; 3 oracles (no acked commit lost / chain intact / no false-success in the ambiguous-commit window), all red-proved; `FuzzPGFaultCommit` registered. Zero findings — durability property holds | PR on Andrei's word; TODO-ISSUE: classes (b) disk-full/read-only-FS and (c) crash-of-throwaway-cluster need a host with real `initdb`/`pg_ctl` binaries (absent on this host); TODO-ISSUE: secret-version tearing & retry-idempotency not yet driven through the proxy (only the audit path was) |
| WA1 WebAuthn COSE re-encode determinism (KFZ-2026-153 reachability, closes the wa1 line below) | keyorix repo, branch `fuzz/wa1-cose-reencode-determinism` — **stale local duplicate, not pushed**: `git push` rejected (remote has diverged work); `git ls-remote` shows the remote tip `cdd818fb7` already carries an equivalent oracle (`cose_reencode_determinism_fuzz_test.go`, commit "COSE re-encode oracle asserts what registration stores") on top of hundreds of merges the pve01 clone's stale base never had — same KFZ-2026-153 reachability question already closed upstream, nothing to push. Findings: F1 HARDENING (CTAP2 re-encode path exists but both `TagsForbidden` and float-collision enforcement already block the KFZ-2026-153 vector; regression tripwire only), F2 EXPECTED-DIFFERENCE (jsonschema recursion not reachable, test-only usage) | nothing to push — superseded by already-landed upstream work; no PR needed from this clone |
| YG2 go-yaml v4 Marshal/Unmarshal round-trip DEFECT (closes the yg2 line below) | **third-party repo** (`github.com/yaml/go-yaml`, local clone on pve01, branch `fuzz/total-yg2`) — NOT keyorix or fuzz-corpus, so nothing pushed anywhere (disclosure discipline per CLAUDE.md: never open a public issue or disclose a real third-party finding without Andrei's go). ~91 min fuzz run, 1 DEFECT (not exploitable — correctness only): `yaml.Marshal(*yaml.Node)` can emit a tag string that is syntactically invalid YAML when the parsed `Node.Tag` contains characters invalid in tag position (two repro variants: `!%21` → tag `!!`; `%TAG ! !,\n--- !0` → tag `!,0`), so the output fails to round-trip through `Unmarshal`. Draft upstream issue text and private reproducer bytes are in the pve01 report | needs Andrei's explicit go before any upstream filing (standard third-party disclosure discipline); report at `/mnt/data/wave8/out/yg2-REPORT.md` on pve01 |
| K8K11 fuzz-target scope verification (closes backlog items K8 and K11) | keyorix repo, branch `fuzz/k8-k11-scope-verify`, no commit (verification-only) — confirmed `FuzzAuditCompleteness` (audit completeness, best-effort writes only) and `FuzzKEKRotationCrashConsistency` (KEK passphrase rotation crash consistency only) both exist by name AND scope, distinct from `FuzzOwedAuditRevocations` and the Shamir/dynamic-credential rotation fuzzers; both pass 2×60s runs, no new defects | nothing to push (no commit); K8 and K11 fully closed — remove from section 3 if still listed |
| DEPMATRIX1 third-party dependency fuzz-coverage matrix | keyorix repo, branch `fuzz/dep-fuzz-matrix`, already on GitHub (sha `05ec5867b`, confirmed via `git ls-remote` — push returned "Everything up-to-date") — new generator `scripts/fuzzing/depmatrix/` (6 files) + stale-check test, `docs/fuzz/DEP-FUZZ-MATRIX.md`/`.json`/`DEP-FUZZ-GAPS.md`/README, changelog fragment. 75 direct deps: UNTRUSTED=48, TRUSTED-ONLY=12, TOOLING=15, UNUSED=0, gaps=3 | PR on Andrei's word; 3 genuine coverage gaps ranked by risk: `github.com/oapi-codegen/runtime` (HIGH), `github.com/aws/aws-sdk-go-v2/service/iam` (MEDIUM), `golang.org/x/sync` (LOW) |
| KFZFIX1 oracle fixes for 3 flaky/wrong fuzz oracles (KFZ-2026-165..167) | keyorix repo, branch `fuzz/oracle-fixes-kfz165-167`, pushed 2026-11-21, sha `f9b0f8976` (verified via `git ls-remote`) — 3 fixes with red/green proof: TPM oracle alg check now accepts ESP256 (-9) and ES256K (-47) as legitimate ECDSA/SHA-256 aliases, configcompat key-echo regex fixed for spaced YAML key names, configspace I4 oracle fixed for non-secret enum field echo; full suites + 90s fuzz runs pass (go vet clean) | PR on Andrei's word; TODO-ISSUE: alg -47 (ES256K) accepted by go-webauthn v0.18.2 for P-256 AIKs — worth tightening upstream or by config, no tracking issue exists; TODO-ISSUE: `lookupEffective`/`secretCanaryLoaded` skips `sso.providers[].client_secret` and other slice-of-struct secret paths — gap if canary placed there |
| DSCFG1 config brace-nesting allocation amplification oracle recalibration (KFZ-2026-159, fuzz-corpus #154) | **`dashdiag` repo** (not keyorix/fuzz-corpus), branch `fuzz/dscfg1-config-brace-amplification`, pushed 2026-11-21, sha `e983c2258eaa0144ef3ad1de68aa71d25f06f8ba` (verified via `git ls-remote`) — reproduced the 616x amplification (crasher bytes themselves 404'd on the public fuzz-corpus repo, reconstructed from the issue description: 4000x `{`), characterized across 14 input sizes: linear (not quadratic) growth, hard plateau ~6.1MB after go-yaml's internal nesting-depth limit (~10KB), peak effective amplification 504.5x at 10,000 bytes; classified HARDENING (oracle recalibration, no production defect, fail-closed invariant unchanged); recalibrated `pd1ConfigAllocFactor` 256→640 (22% headroom), confirmed duplicate-key O(n²) detection still works (breaches factor-640 budget by 6.7x at 1KB — distinct mechanism from the brace-nesting O(n) case); red/green proved; 300s re-fuzz post-fix, 434,681 execs, 0 new failures | PR on Andrei's word; TODO-ISSUE: ~6MB alloc for a 10KB all-`{` config file may be worth a bounded-but-large-cost note to go.yaml.in/yaml, not a security defect (Andrei's call); go-yaml's internal nesting depth limit is undocumented — the `brace_4000` corpus seed added in this change will catch any regression if a future go-yaml upgrade changes it |
| LIBKNOWN4 azcore `ResponseError.Error()` / `json.Indent` memory-amplification DRAFT (third-party, reconciled 2026-11-21) | **third-party repo** (`github.com/Azure/azure-sdk-for-go` `sdk/azcore`, standalone `azcoreiso` module, local-only clone on pve01 at `/mnt/data/wave8/libknown4/repo`, no remote configured) — NOT keyorix or fuzz-corpus, so nothing pushed anywhere (disclosure discipline per CLAUDE.md). SECURITY-DEFECT (azcore) + HARDENING (Go stdlib): `ResponseError.Error()` calls `json.Indent` on the unbounded server-controlled body (O(depth²) allocation, ~616 MB TotalAlloc for a 40 KB/20,000-deep-nested input, ×3 with default retries ≈ 1.8 GB), plus eager `respErr.Error()` evaluation in a `log.Write` argument even when logging is disabled; confirmed present unchanged in v1.23.3 (keyorix-pinned) and v1.24.0 (latest); isolated the amplifier to `json.Indent` specifically (not `json.Unmarshal`, which is depth-limited); draft MSRC report + proposed fix (64 KB body-size guard, lazy log eval) in the pve01 report, status "DRAFT — not sent" | needs Andrei's explicit go before any MSRC filing (third-party disclosure discipline); report at `/mnt/data/wave8/out/libknown4-REPORT.md` on pve01, repro at `/mnt/data/wave8/out/libknown4-repro/` |
| LIBKNOWN5 aws smithy-go unbounded error-response-body read HARDENING (third-party, reconciled 2026-11-21) | **third-party repo** (`github.com/aws/smithy-go`, standalone module, local-only clone on pve01 at `/mnt/data/wave8/libknown5/repo`, no remote configured) — NOT keyorix or fuzz-corpus, so nothing pushed anywhere (disclosure discipline per CLAUDE.md, though this one is HARDENING not a vulnerability — see next step). Confirmed all 3 draft claims: error response body is read in full with no size cap across 6 call sites in 4 HTTP protocol handlers (`awsjson`, `rpcv2`, `restjson1`, `restxml` via `io.Copy`+`bytes.Buffer`; `awsquery`, `ec2query` via `io.ReadAll`), growth is linear (~8.2-8.5× TotalAlloc factor, constant across 1-256 MiB bodies — `awsjson` reads the body twice, explaining the ~8x vs ~2x), and a transport-level `io.LimitReader` workaround cuts allocation 97% (with the tradeoff that the typed SDK error becomes a generic deserialization error once truncated); unchanged between v1.28.6 (keyorix-pinned) and v1.28.9 (latest); no existing upstream issue found; vendor-ready hardening-request text (not a vuln filing — CONTRIBUTING.md's private-disclosure path is for vulnerabilities, this is reliability hardening) is in the pve01 report | recommended filing channel is a public GitHub issue (hardening/reliability, not a vuln) but still needs Andrei's go per standing disclosure discipline before anything is filed; report at `/mnt/data/wave8/out/libknown5-REPORT.md` on pve01, repro at `/mnt/data/wave8/out/libknown5-repro/` |
| LICENSE-1 lawyer review of the engine license (`engine/LICENSE`, FSL-1.1-ALv2) before the engine is published under it | not started | short review by a lawyer: CLA or DCO plus grant before any outside contribution; consultancies running the engine for clients; code written with an AI tool; trademark "Corobix"; whether the licensor should move from Andrei Beshkov to Keyorix S.L. Questions: `docs/spec/licensing.md` |

## 2. Running or unreported work (not re-verified unless noted)

- TRIAGE1 (fuzz-corpus#153/156/157/171/173/175) **launched 2026-11-21 on pve01**, keyorix repo,
  branch `fuzz/triage1-corpus-issues-repro`. Triage-only (repro + classify + write-up, no
  production-code fix) across 6 open `keyorixhq/fuzz-corpus` issues (2026-11-18 through
  2026-11-20). Checked against the public fuzz-corpus repo before launch: #153
  (`FuzzDSNHostsCoverDriverHosts`, `internal/dynamic`) has a committed crasher (`host=[[]]`) —
  issue itself claims a potential DSN-host/`RevokeTarget` scoping mismatch and explicitly asks
  for security review before disclosure/fix, so the session is told to repro+classify+stop,
  no fix, flagged at the top of its report for Andrei's attention. #156
  (`FuzzGoMailRenderRoundTrip`) has two committed candidate crashers (pre-dating the issue,
  same harness). #171 (`FuzzConcurrentOpsLinearizable`) surfaced something unexpected during
  prep: an OLD (2026-09-20) committed crasher+log for this same harness shows `NOT
  LINEARIZABLE: register "[sqlite] session revuser"` from a soak run — **never triaged in this
  backlog before now** (checked: no prior mention anywhere in corobix-private/docs/), unrelated
  to whether it's the same root cause as the fresh Nov-20 issue event (no crasher bytes
  committed for that one). Session told to treat both, determine if linked, and — if the
  session-revocation-visibility finding is confirmed live — flag it with the same
  no-fix-yet care as #153, since a revocation-visibility inconsistency is potentially
  security-relevant. #157/#173/#175 have no crasher bytes committed anywhere (confirmed 404s);
  session reconstructs plausible inputs from each harness's own source, same approach as
  KFZ-2026-159/fuzz-corpus#154 (DSCFG1) already used successfully.
  **Completed and pushed 2026-11-21, sha `bf6f967e7`** (verified via `git ls-remote`). Note: from
  pve01's network context the `keyorixhq/fuzz-corpus` issues API 404s (repo not reachable there,
  same asymmetry seen during DSCFG1) — session worked from the orchestrator's description, the
  keyorix repo's own committed `testdata/fuzz/` corpus, and harness-source reading, not a fresh
  fetch. Results, 4 of 6 close outright:
  - **#156, #157, #173, #175 → ARTIFACT, closed.** All four turned out to already be fixed on
    main (156: go-mail oracle false positives, fixed by `1a50ddfb5`/`13d3fafc4`; 157:
    kin-openapi `$dynamicRef` skip, fixed by `152d1a41b`) or were never real findings (173: an
    invalid-UTF-8 seed the harness is documented to skip by design; 175: the cross-tenant-denial
    oracle correctly denies, confirming the oracle fires on nothing, not that nothing was
    checked). Seeds pinned into `testdata/fuzz/` for all four so a regression would be caught.
  - **#171 (Sept part) → SECURITY-DEFECT, already fixed, closed retroactively.** The 2-month-old
    untriaged crasher *was* a real bug: stale HTTP-auth-cache entries survived
    `RevokeUserSessions`'s DELETE-then-invalidate race window, letting a revoked session's cache
    hit still authenticate. Fixed in PR #1955 (`ca0666b05`, 2026-09-20) — same day as the soak
    run that found it, just never recorded in this backlog. Seed now pinned and passes.
  - **#153 (DSNHostsCoverDriverHosts) → CANDIDATE, needs Andrei's review.** Differential
    confirmed by actually running it (`host=[[]]` → `ParseDSNHosts` returns `["[]"]`, pgconn
    dials `"[[]]"` literally) — real, not a false alarm. Blast radius for this exact input is
    nil: Go's own `net.SplitHostPort`/`net.LookupHost` can't dial or resolve either `[[]]` or
    `[]`, so `validateAdminDSNHost` rejects it at registration regardless. **Unexamined:**
    double-bracket wraps of a *valid* literal (e.g. `[[::1]]`) — if any such form both passes
    validation and reaches a driver with a different normalisation, the `RevokeTarget`
    fail-closed comparison this feeds could be bypassed. Needs the variant sweep before any
    disclosure decision — this is exactly the review the issue itself asked for.
  - **#171 (Nov part) → CANDIDATE, needs Andrei's review.** No crasher bytes available to
    confirm. Suspicious same-day coincidence: PAT auth-cache got the identical class of fix
    (`6737a47eb`, 2026-11-20) that sessions got in September (#1955) — i.e. the November issue
    may simply be the same DELETE-then-invalidate race, this time on the PAT cache instead of
    the session cache, and may already be closed by that commit. Needs confirming whether
    `6737a47eb` is complete (same scope as #1955) or whether a similar window remains open
    elsewhere (other cache kinds?) before this can be closed or escalated.
  Full per-issue reasoning: `docs/findings/2026-11-21-triage1-fuzz-corpus-{153,156,157,171,173,175}-*.md`
  on the branch. PR on Andrei's word for the corpus-seed pins; the two CANDIDATE items are
  explicitly held — no fix, no disclosure action — pending his review.
- FOLLOWUP1 (close out TRIAGE1's two CANDIDATE items) **launched 2026-11-21 on pve01**, keyorix
  repo, branch `fuzz/followup1-153-171-confirm`, base `6cd4e51c`. Two parts, pre-researched by
  the orchestrator before launch so the session doesn't waste budget rediscovering it: Part A —
  #153's open question (double-bracket wrap of a *valid* IPv6 literal, e.g. `host=[[::1]]`;
  traced by hand: `SplitDSNHostList`'s bracket-strip in `internal/core/dsn/dsn.go` only runs
  once, so `[[::1]]` strips to `[::1]` — still bracketed, which `net.ParseIP` rejects, so
  `validateAdminDSNSingleHost` falls through to the "unresolvable, skip validation" branch;
  session told to confirm experimentally whether the real driver (pgx/mysql) can actually dial
  that residue — if yes, it's a live bypass and the fix is turning the bracket-strip into a
  loop; if the driver also can't dial it, it's benign like the already-triaged `[[]]` case).
  **Part A resolved directly by the orchestrator (2026-11-21, before the session's own pass) —
  ARTIFACT, benign, closed.** Cloned `jackc/pgx` and `go-sql-driver/mysql` from GitHub (network
  reachable from this side; proxy.golang.org is not) and traced the real code: pgconn's
  key/value parser does NOT strip brackets at all (settings["host"] is stored raw), so
  `config.Host` holds the UNSTRIPPED `"[[::1]]"` / `"[[169.254.169.254]]"`, and
  `pgconn.NetworkAddress` builds the dial address via `net.JoinHostPort(host, port)`. Verified
  empirically with stdlib only (both the colon-bearing IPv6 case and the colon-free IPv4/IMDS
  case, since `JoinHostPort` branches on whether the host contains `:`):
  `JoinHostPort("[[::1]]","5432")="[[[::1]]]:5432"`,
  `JoinHostPort("[[169.254.169.254]]","5432")="[[169.254.169.254]]:5432"` — both fail
  `net.SplitHostPort`/`net.ResolveTCPAddr`/`net.Dial` with "missing port in address" before any
  DNS lookup or TCP attempt. So: our validator skips the check (can't resolve the once-stripped
  residue) AND the real driver can't dial the same string either (fails address parsing one
  step earlier) — no bypass, 169.254.169.254/IMDS is not reachable through this vector. Also
  corrected scope: `host=` key/value DSN syntax is libpq/pgx-specific — go-sql-driver/mysql's
  DSN format is `user:pass@tcp(host:port)/db`, so this vector is Postgres-only, not MySQL.
  FOLLOWUP1 still re-confirms this with a real pgx build (stronger, dependency-backed evidence)
  and adds the pinned regression seed; no fix needed from either pass.
  **Registry + issue tracker updated 2026-11-21:** rewrote
  `docs/findings/2026-11-21-triage1-fuzz-corpus-153-dsn-hosts.md` to CLOSED/ARTIFACT with the
  full variant-sweep trace (commit `2a6d37364` on `fuzz/triage1-corpus-issues-repro`, pushed).
  Closed on `keyorixhq/fuzz-corpus`: **#153, #156, #157, #173, #175** (all ARTIFACT/already-fixed,
  with a closing comment citing the relevant commit each time). **#171 left open** — commented
  with the Sept/Nov split (Sept part: SECURITY-DEFECT, fixed by `ca0666b05`/PR#1955, closed in
  spirit; Nov part: CANDIDATE, still open, pending FOLLOWUP1) — will close once FOLLOWUP1
  resolves it. Note: every comment posted to `keyorixhq/fuzz-corpus` got the same uncontrollable
  "_Generated by Claude Code_" footer seen on PR #4564 — confirmed again it reappears even on an
  immediate same-session PATCH meant to strip it, so it's not a race/async thing, it's
  unconditional on this identity; flagged to Andrei, no further attempts from this session.
  Part B — #171's November event: no crasher bytes exist anywhere (confirmed independently:
  no commit touches that fuzzer's corpus path since Nov 20). Found `6737a47eb` (same day, 2h
  after the issue, "re-check a cached PAT's owner account on every cache hit") — corrected my
  own earlier hypothesis: this is NOT the same DELETE-then-invalidate timing race as the Sept
  #1955 fix, it's a plain missing-check (PAT branch of `serveAuthCacheHit` never re-read the
  owner account at all; session/machine-token branches already did). Read all four branches of
  `serveAuthCacheHit` (server/middleware/auth.go) directly — as of main, all four now carry a
  live recheck. Session told to (1) confirm that symmetry explicitly as the sibling-call-site
  check, (2) check whether `FuzzConcurrentOpsLinearizable`'s op grammar can express a
  PAT-mint → owner-deactivate → cache-hit sequence, and if so build a reconstructed (not
  byte-identical) red/green repro against `6737a47eb`'s parent vs. HEAD, (3) stop and flag as a
  fresh CANDIDATE — not fix it — if it finds a sibling gap the commit missed instead. No new
  production fix for Part B either way; Part A gets one only if step 3 of its own plan proves
  a live bypass.
- V3 (#4376, KeyManager KEK-rotation lock-split, step 1 of 3) **launched 2026-11-21 as V3 on
  pve01**, keyorix repo, branch `fuzz/v3-kek-lock-split-step1`. Andrei approved step 1 only
  (KEK passphrase rotation; RewrapDEKWithPrepare/RotateDEKWithSweep stay untouched — steps 2/3,
  separate go-ahead). Verified in code before launch: `KeyManager.mu sync.RWMutex`
  (`keymanager_lifecycle.go:118`) is held by all three rotation paths across their fsync-heavy
  commit; five readers (`GetDEK`/`GetKeyVersion`/`GetEvidenceSignKey`/`GetAuditCheckpointKey`/
  `GetBackupManifestKey`, `keymanager_io.go`) RLock the same mutex, so any rotation's fsync
  stalls every secret read/write. `TestSlowDiskSync_HoldsReadLockAcrossSync` and
  `TestSlowDiskSync_KEKRotationAtomicAndRecovers` (`keymanager_slow_disk_sync_test.go`) already
  characterise this; the first currently *requires* the stall (red-is-expected) and becomes this
  step's acceptance gate (must flip to green). Design: `docs/design/2026-11-15-key-custody-
  availability.md` §2 (`rotateMu` + `atomic.Pointer[keyState]`), §2.6 rejected alternatives,
  §2.7 test plan. Session must pick and justify in writing (narrow the lock-free path to only
  the fields KEK rotation itself writes, vs. the full keyState migration with Rewrap/Sweep's
  own stall behaviour deliberately left unchanged) before implementing, add the two §2.7
  concurrency tests (racing readers under `-race`; concurrent-rotation serialisation), and
  re-run `FuzzDEKRewrapCrashConsistency`/`FuzzDEKSweepCrashConsistency` as regression proof. No
  time-box (crash-safety-critical code); explicit permission to stop and document rather than
  land an unproven fix.
  **Completed and pushed 2026-11-21, sha `19e5ab70b`** (verified via `git ls-remote`). Chose
  approach (b) — full `rotateMu` + `atomic.Pointer[keyState]` for all readers and all three
  rotation paths — with a specific, checked reason to reject the narrower approach (a): (a)
  would deadlock against `RewrapDEKWithPrepare` (Rewrap holds `mu.Lock()` waiting on the flock;
  KEK rotation under (a) would hold the flock waiting on a brief `mu.Lock()` to publish
  `dekSnapshot` — lock-order inversion). Under (b) readers always `state.Load()`, no lock, ever;
  Rewrap/Sweep still hold `rotateMu` for their whole duration unchanged (steps 2/3 untouched on
  purpose) but, as a side effect of the shared-state redesign, no longer stall readers either —
  flagged explicitly as going beyond the step-1 ask, not hidden. Acceptance test flipped and
  measured: reader latency under a 300ms injected fsync delay dropped from ~150-300ms to
  ~18-24µs. Both new §2.7 concurrency tests pass under `-race`
  (`TestKEKLockSplit_ConcurrentReadersUnderRotation_NoRace`,
  `TestKEKLockSplit_ConcurrentRotations_Serialized`); full `internal/encryption` suite passes
  (424s, no race); `FuzzDEKRewrapCrashConsistency`/`FuzzDEKSweepCrashConsistency` re-proven at
  120s each, 0 failures. One accepted trade-off: KEK rotation's old evidence/audit/backup
  signing-key bytes are released to GC rather than immediately wiped (design doc §2.5 already
  accepts this; TODO-ISSUE noted in the session's own report for a future wipe-with-grace-period
  follow-up). **This rewrites KeyManager's entire concurrency model — per CLAUDE.md,
  security/storage-sensitive changes should go to an Opus review pass with test evidence at the
  reviewed SHA before a PR, not straight to PR on the strength of this report alone.** PR on
  Andrei's word, after that review.
- DAST (CT 221) **confirmed 2026-11-21**: the post-2026-11-18-repair scan did run (2026-11-20, build sha
  `4c611770`, `zap-admin-*`/`zap-user-*` in `/opt/keyorix-dast/results/`). 6 alerts each run, all Low or
  Informational: Cookie No HttpOnly Flag (already in `accepted-exceptions.yaml` — deliberate for `csrf_token`,
  scoped so a real session-cookie hit still files), Unexpected Content-Type, a large but Informational "Client
  Error response code" count (~823-826, expected from scan noise), Authentication Request Identified,
  Information Disclosure in URL, Non-Storable Content — none of the last 5 are in `accepted-exceptions.yaml` yet
  but none are Medium/High either. Nothing actionable found; `/opt/keyorix-dast` scripts/config still live only
  on CT 221, not in the repo (decide: `scripts/dast/` on a branch — unchanged, still open).
- libs rig on pve01: `deploy/deploy.sh libs` not run after corobix PR #41 — **checked 2026-11-21, could not verify
  or resolve**: no `corobix` (or `corobix-private`) clone exists anywhere on pve01 (`find /` for `corobix*` and
  for `deploy.sh` both came back empty), so this step's actual location is unclear — it may run from Andrei's own
  machine rather than pve01. Needs Andrei to say where this deploy step actually runs before it can be chased
  further.

## 3. Fuzzers and gaps still to build

| Id | What | Priority | Notes |
|---|---|---|---|
| DUALV1 | Fuzz both the pinned and the latest version of a library (x1/x2): `-next` module, allowlist row, x1-vs-x2 differential, 70/30 budget | not urgent, should be done | trigger: first library pinned back; allowlist is empty today. Write-up in the Keyorix project docs, `2026-11-20-fuzzer-backlog-dual-version-fuzzing-DUALV1` |
| CANARY-TOK1 | Give `FuzzCanarySecretLeakage` a rejected token that is itself a canary: a revoked PAT or session (or a real canary token with one character changed) presented in `tokenFor`, so an echo of a rejected token on the 401 or in the log is seen | should be done | found 2026-12-01 by an oracle-health plant (`server/middleware/auth.go`, 401 "Invalid or expired token" echoing the token): MISSED, because the harness's "garbage-token" is the fixed string `garbage-not-a-real-token`, not a canary, so the scan cannot tell it was echoed. Not a product bug; a harness blind spot. Once fixed, re-add the plant as an oracle-health entry (`http-canary-invalid-token-echoed`). Related: the harness never sends a request that reaches the update handler's error log as a non-admin (the route gate stops it first), so a value logged there is unreachable by design |
| HW-ROLLBACK1 | Give `FuzzBackupRestoreRoundTrip` a rolled-back restore: back up, advance the audit chain, back up again, then restore the OLDER archive over the newer host and require the refusal that the witness and the archive's embedded high-water mark exist to produce | should be done | found 2026-12-01 by an oracle-health plant (`server/admin/backup.go` `readAuditHighWater` returning an empty mark): MISSED, because the round trip only restores into a fresh directory, so a backup that records no high-water mark passes every oracle. Not a product bug; a harness gap. Once fixed, re-add the plant as `admin-backup-highwater-dropped` |

## 4. Follow-ups from findings and triage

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
