# AI-guided continuous security review — architecture (2026-11-17)

Prompted by: "в идеале хочет чтобы у нас был не просто fuzzing а чтобы он делал вот это все" —
semantic understanding, target selection, state modeling, constraint reasoning, vulnerability
triage, exploitability analysis, reproduction, PoC generation, regression-test generation, patch
validation, coordinated disclosure prep. The ask is a post-fuzzing system where AI is an assistant
to a security researcher / AppSec engineer, not just a fuzzing operator. Checked two existing repos
(`keyorixhq/fuzz-harness`, `keyorixhq/keyorix-audit-tooling`) and the DAST cron setup on pve01
before proposing anything new, because — as it turns out — significant pieces of this already exist
and two of them were silently broken.

## Update 2026-11-19: SieveFuzz comparison — pruning signal for the Target selection row (SG2)

While checking a naming-collision concern (Andrei was weighing "Sieve" as a candidate internal
name), found **SieveFuzz** (Srivastava/Nagy/Hicks/Bianchi/Payer, ACSAC'22, EPFL/C4DT —
`github.com/HexHive/SieveFuzz`): a dormant academic directed-fuzzing tool whose core idea,
"tripwiring," is the mirror image of everything in the **Target selection** row of the capability
map below. AFLGo/BEACON-style directed fuzzers continuously score every execution by distance to a
target and mutate toward reducing it; SieveFuzz instead runs a one-time static reachability analysis
(SVF over LLVM bitcode) to mark code regions the target is provably unreachable from, then kills any
execution that enters one at runtime — pruning, not scoring.

Doesn't port as a tool (LLVM+SVF has no Go equivalent, and this stack's B2/reachgen already does
SAST-guided target *selection* rather than AFLGo-style continuous distance scoring, so there's no
distance-scoring cost here to begin with). But it names a real, missing half of what's in the Target
selection row: audit-tooling's `git-hotspots`/`mutation-hotspots` + `reachgen` ranking are entirely
additive (rank/select what's more likely to matter); nothing here actively discards an execution
that has already proven itself unable to reach what it's testing for. Filed as **SG2** in the
fuzzer backlog doc (`claude/2026-09-18-fuzzer-backlog-not-yet-implemented.md`'s 2026-11-19 update) —
a pruning/early-termination signal alongside the deferred G3 milestone-predicate idea, reusing
`reachgen`/`sinkmap`'s existing reachability facts rather than building an SVF-equivalent. Same
speculative, measure-or-drop bar as SG1: only keep it if it beats plain mutation on the
planted-defect suite (I4). Doesn't change Target selection's status below (still "Have, not
combined") — it's a concrete addition for *when* that row gets unified into one priority score, not
a reason to unify it sooner.

## Update 2026-11-17 (same day): both outages fixed; a third found and resolved underneath DAST

Both items below ("Urgent, fix-first") are now actually fixed, not just diagnosed:

- **fuzz-harness rotation**: `keyorix-fuzz.service` (vcd-keyorix-fuzz) and `dashdiag-fuzz.service`
  (vcd-dashdiag-fuzz) are both `active (running)` again as of 2026-11-17 ~10:23 UTC — started by
  Andrei by hand (`sudo systemctl start ...`) after confirming configs/repos were fine. Both
  immediately picked up their rotation (`git fetch`, `go test -list ^Fuzz`, etc.) on start.
- **DAST sync-guard ratchet**: patched on CT 221 (backup kept at
  `/opt/keyorix-dast/refresh-src.sh.bak-20261117`) — the staleness guard now alerts but no longer
  blocks the checkout that would clear its own precondition. Verified live: ran `refresh-src.sh` by
  hand, it fired the (now non-fatal) stale alert, checked out current `main` (`ca82ca3c`), and wrote
  a fresh `.last-sync`. Confirmed the fix is not a one-off — the ratchet itself is gone, not just
  this one instance of it.

**The rebuild that the fix finally allowed to run uncovered a third, separate, pre-existing
problem — initially misdiagnosed below as an infra incident, then correctly re-diagnosed as a
real, reproducible application bug (see "2026-11-17, later: real root cause found" further down).**
`keyorix-dast-keyorix-1` crash-looped (exit 78) with:

```
key file consistency: key material is an incomplete set:
present (/app/keys/data.key); missing (/app/keys/kek.salt)
```

**Forensics (this part turned out to be a correct but incomplete story)**: the docker volume
`keyorix-dast_keyorix_keys` held `data.key` (60 bytes) and an empty `dek.lock`, both dated
2026-09-22 19:16 UTC, with no `kek.salt`. The timing initially looked suspicious — three days after
`docs/findings/2026-09-19-FINDING-kek-rotation-rename-dek-cleanup-dataloss.md` was marked **Fixed**
in the keyorix repo, which describes exactly this failure shape (a DEK wrapped under a KEK whose
salt no longer exists). Checked properly before accepting that read:

- The fix commit (`c8f6df16f`, merged 2026-09-19T23:32:27+02:00) **is an ancestor of the commit
  running at 19:16 on 2026-09-22** (`3fb6efd09215`, itself committed only ~34 minutes earlier) — so
  the fix was already live when this happened. Not a reproduction of the fixed bug.
- The heartbeat log shows the 19:16 run itself succeeded (`exit=0`), and **three more scans
  succeeded after it** — 2026-09-23 02:06, 02:42, and the last-ever success at 08:37:52Z — each of
  which requires a working admin login, i.e. a working `kek.salt`. So the key material was fine for
  at least 15 more hours after the file timestamps everyone would otherwise have blamed.
- `dockerd` on CT 221 logged a clean, graceful shutdown (`"Daemon shutdown complete"`) at
  **2026-09-23T16:46:56+02:00** — and pve01's own boot history shows its uptime from 2026-09-11
  ending at exactly **16:46 on 2026-09-23**, the planned summer power-off for the Valencia apartment
  heat. pve01's subsequent boot history shows two more **ungraceful ("crash")** reboots before today
  (one ending 2026-10-28) — so an unclean restart during that multi-week outage looked, at the time,
  like the obvious place to have lost an unflushed `kek.salt` write.

I wiped the volume and let the stack regenerate a clean key set (evidence — `data.key`, `dek.lock` —
preserved first at `/opt/keyorix-dast/.evidence-20261117/`). It booted clean. I wrote this up as
"ordinary filesystem damage from a host power-cycle, not a security bug" and considered it closed.
**That conclusion was wrong, or at least badly incomplete — see below.**

## 2026-11-17, later: real root cause found — this is a reproducible Keyorix bug, not an infra incident

Andrei asked me to also check whether the earlier TCP-connection-reset issue (curling the DAST
container from the CT 221 host got `Connection reset by peer`, even though `docker exec`-ing into
the container and curling itself worked fine — DNAT rules, bridge-netfilter sysctls, and forwarding
all checked out correct) was fixed by a container-level restart, so with his explicit go-ahead
(`pct reboot 221`) I rebooted the whole container.

**The exact same "missing kek.salt" error came back immediately** — on a volume that had booted
clean just two hours earlier and hadn't been touched since. That ruled out "one unlucky power-cycle"
as a complete explanation: the identical files, untouched, now failed a check they'd passed before.
I read the actual Go source (`internal/keyfiles/consistency.go`) that produces this error:

- `RequiredKeyFilePaths()` builds the required-file list **unconditionally from static config**: it
  always includes `enc.SaltPath` (`kek.salt`, set in `/opt/keyorix-dast/keyorix-dast.yaml` as
  `salt_path: "/app/keys/kek.salt"`) whenever that config field is non-empty — regardless of which
  key scheme actually generated what's on disk.
- `InspectKeySet()` only skips the "incomplete set" refusal when the keys directory is **completely
  empty** at boot (`len(present) == 0` → `Fresh = true`, generation proceeds, no check). Any other
  state — even one file short of the full required set — is refused outright: `"this is not a state
  any provisioning path produces... restore the full set... or remove the partial files"`.
- The first-boot key generator, when it runs against this config, writes `data.key` +
  `dek.lock` + `keyset.manifest.json` under the newer manifest-based scheme — and **never writes
  `kek.salt`**, even though the static config says it's required.

Net effect, confirmed by direct, repeated reproduction (not theory): **a truly fresh volume boots
exactly once**, because the empty-directory check skips validation entirely on that first boot —
and **every boot after that, forever, fails the same way**, because `data.key` now exists,
`kek.salt` still doesn't, and the check that was skipped on first boot now runs and refuses. I
reproduced this three times in a row this session: wipe the volume, bring the container up, it
boots clean exactly once; restart it (CT reboot, or just `docker compose up` again after a stop) and
it's permanently stuck in the "incomplete set" refusal from then on. `docker-compose.yml` has
`restart: unless-stopped` on the keyorix service, so in practice this isn't even a one-time event —
the moment anything causes one unplanned exit (a crash, a health-check hiccup, a host reboot), Docker's
own restart policy triggers the second boot that then fails forever, with no self-recovery.

This also means **the September incident almost certainly wasn't the power-cycle story above** —
or at least that story is now unconfirmed and possibly wrong in the other direction. A plain
`docker compose up` after any commit-triggered rebuild (which `refresh-src.sh` does by design
whenever `origin/main` moves) is itself exactly the kind of restart that reproduces this. The
power-cycle timing argument no longer rules anything in or out; it was never really needed once
"restart" alone is a sufficient trigger. I'm leaving the forensic section above as-is (it's accurate
as far as it goes, and it's useful context), but its **conclusion is superseded by this section**.

I stopped the container (`docker compose stop keyorix`, not removed) rather than keep retrying
wipes, to avoid spamming CT 221 with crash-loop restarts while this gets decided, and to leave a
clean, inspectable state. The `curl`/TCP-reset networking question from `pct reboot 221` is
**still unverified** — the container never stayed up long enough after the reboot to retest it.

## 2026-11-17, same day, later still: root-caused in the actual Go source, patch written, config-only mitigation ruled out

Andrei asked explicitly to chase this to ground and fix it ("давай исследуем это и найдем причину и
починим, баг серьезный"). Traced the full dispatch chain to confirm *why* first-boot generation never
writes `kek.salt` for this deployment, rather than just where the refusal fires:

- `internal/config/config_encryption.go`'s `KeyProviderConfig.Type` for this deployment is **`env`**
  (`keyorix-dast.yaml`: `key_provider: {type: env, env_var: KEYORIX_DAST_KEK}`) — the KEK comes
  directly from an environment variable, no PBKDF2 derivation, no salt, by design.
- `internal/encryption/service.go`'s `buildSingleProvider` confirms this is universal, not
  deployment-specific: only `case "", "password"` constructs `crypto.NewPasswordKeyProvider(...,
  saltPath)`. Every other type — `file`, `env`, `exec`, `shamir`, `tpm`, `aws-kms`/`gcp-kms`/
  `azure-kms` — never receives or touches `saltPath` at all.
- `internal/crypto/password_provider.go`'s `PasswordKeyProvider.ensureSalt()` is the ONLY code path
  in the whole codebase that ever creates a `kek.salt` file. It is unreachable whenever
  `key_provider.type` isn't password-derived.
- So `salt_path: "/app/keys/kek.salt"` in this config is a **dead, inert field** — probably a
  leftover from an earlier password-provider template, never cleaned up when the provider was set
  to `env`. Nothing in this deployment was ever going to write it, under any scheme, at any boot.

**The actual defect**: `RequiredKeyFilePaths` (`internal/keyfiles/consistency.go`) and `Registry`
(`internal/keyfiles/registry.go`) both treat `enc.SaltPath` as required-if-non-empty, with no check
on which `key_provider.type` is actually active — i.e. they don't know that `salt_path` is only
ever load-bearing for the password provider. `Registry`'s own doc comment even already draws this
exact distinction for `WrappedKeyPath` (TPM/KMS-only) and explicitly excludes `FilePath`/`EnvVar`/
`ExecCommand` as "no file at all" for file/env/exec — it just never extended the same reasoning to
`SaltPath`. This is the same failure shape CLAUDE.md's own engineering-practices section names
repeatedly ("an enumeration is only as complete as the idioms it knows about") — not a one-off typo,
a recognized recurring pattern in this exact codebase, now found a sixth time.

**Patch written** (not yet merged — Andrei has push access, I don't, and it needs his own
`go test` run before it goes anywhere near main, see caveat below): adds `passwordProviderTypes` /
`requiresSalt(providers)` to `registry.go`, used by both `RequiredKeyFilePaths` and `Registry` so
`enc.SaltPath` is only added to the required/permission-checked set when a password-derived provider
(primary or fallback — a fallback can still fire via `MultiKeyProvider`) is actually configured.
Doc comments on both functions updated to state the new conditional explicitly. Six new tests added
(three each file) covering: env/file/exec providers with `salt_path` set but no salt file present
(must NOT be refused / NOT be in the registry), and password-primary / password-fallback (must
STILL be required, unchanged behaviour). Patch: `keyorix-kek-salt-fix.patch`, sent separately
(superseded by `keyorix-kek-salt-fix-v2.patch`, see next section).

**Could not run `go test` to prove it red→green myself**: this sandbox's installed Go toolchains are
1.24.7/1.25.1; `go.mod`/`go.work` require `go 1.27` (toolchain `go1.27.4`), and both the module-proxy
toolchain download (`proxy.golang.org`) and a direct `go.dev`/`dl.google.com` download are blocked by
this session's network policy. `gofmt` confirms the changed files are syntactically valid Go;
the actual `go test ./internal/keyfiles/... ./internal/encryption/...` run (and ideally the broader
suite, per CLAUDE.md's "A security fix needs red/green proof" rule) still has to happen in Andrei's
own environment before this goes anywhere near a PR. Flagging this gap explicitly rather than
claiming false confidence.

**Tried a config-only mitigation to get DAST running again today without waiting on the code
fix — it doesn't work, ruling it out so nobody else tries it**: removing `salt_path` from
`keyorix-dast.yaml` (harmless under the PATCHED code, which is why the first patch didn't also touch
this file) immediately exposed a SECOND, unrelated latent bug under the un-patched binary still
running on CT 221: `KeyManager`'s `normalizeKeyPaths` only collapses an absolute `dek_path` down to a
baseDir-relative one when `salt_path` is ALSO set and absolute (its early-return guard was `dekPath ==
"" || saltPath == "" || (!dekAbs && !saltAbs)`) — with `salt_path` empty, `dek_path` stayed the raw
absolute string, and something downstream (the DEK lock-file path construction) then refused it:
`open DEK lock file: access denied: path "/app/keys/dek.lock" must be relative`. Reverted the config
change immediately (backup was `keyorix-dast.yaml.bak-20261117-saltpath`, config is back to its
original salt_path-included state) and left the container in the same safe, stopped state as before.
**This second bug is now also fixed in the patch** — see next section.

**Status as of now**: `keyorix-dast-keyorix-1` is stopped (not removed), `keyorix-dast-postgres-1`
still running healthy, `keyorix-dast.yaml` restored to its original content.

## 2026-11-17, same day, later still again: GitHub issues filed, second code bug fixed, patch v2 sent

Andrei's instruction: "давай заведем issues затем сделаем исправления потом поротестируем на pve"
(file issues first, then make the fixes, then test on pve). Done in that order:

**Issues filed** (public, `keyorixhq/keyorix` — no reproducer secrets involved, this is a design
defect in Keyorix's own code, not a third-party disclosure, so the standing private-disclosure rule
doesn't apply here):

- **[#4395](https://github.com/keyorixhq/keyorix/issues/4395)** — the primary bug: non-password key
  providers permanently refuse to boot when a vestigial `salt_path` is set in config. Full root
  cause, impact, and suggested fix as described above.
- **[#4396](https://github.com/keyorixhq/keyorix/issues/4396)** — the second bug found while testing
  the config-only mitigation: `normalizeKeyPaths` assumes `salt_path` is always set whenever
  `dek_path` is absolute, breaking the DEK lock-file path on a config with no `salt_path` at all.
  Cross-referenced to #4395 as a follow-up.

(Note: GitHub's REST API, reached through this session's `gh` wrapper, appended a
"_Generated by Claude Code_" footer to both issue bodies automatically — not something I wrote, and
re-editing the body doesn't remove it; it's re-injected server-side on every write. Flagging this
since the repo's own CLAUDE.md is explicit about no Claude attribution on commits/PRs — that rule is
enforced there by a PreToolUse hook on `gh pr create`/`gh pr edit` specifically; issues aren't
covered by that hook, and I have no way to suppress the footer from here. Andrei can strip it by
editing the issue body himself if he wants it gone.)

**Second code fix now written**, alongside the first: `internal/encryption/keymanager_lifecycle.go`'s
`normalizeKeyPaths` no longer short-circuits unconditionally when `saltPath == ""` — it now applies
the same "absolute wins, relative resolves under baseDir" collapsing to `dekPath` alone (matching the
documented convention in `INV-ENCRYPTION-21`) when there's no paired salt path to validate against.
Two new tests added to `absolute_key_paths_test.go`
(`TestNewKeyManager_AbsoluteDEKPath_NoSaltPath_FirstBootSucceeds`,
`TestNewKeyManager_RelativeDEKPath_NoSaltPath_UnchangedAndStillBoots`), plus a new invariant fragment
`internal/encryption/INVARIANTS.d/INV-ENCRYPTION-abs-dek-path-no-salt-path-boots.md` extending
INV-ENCRYPTION-21's guarantee to this case, per the repo's "new invariants go in INVARIANTS.d"
convention.

**Combined patch sent**: `keyorix-kek-salt-fix-v2.patch` (supersedes the earlier one) — 7 files
changed: the original `internal/keyfiles/{consistency,registry}.go` + their two test files, plus
now `internal/encryption/keymanager_lifecycle.go`, `internal/encryption/absolute_key_paths_test.go`,
and the new INVARIANTS.d fragment. `gofmt -l` clean on every changed file; `go test` still not run
here for the same toolchain/network reason as before — still Andrei's to run before this lands.

**Still pending (per his own ordering)**: apply + test the patch, then test on pve01 (rebuild the
`keyorix-dast` image, bring the stack up, confirm it survives a restart this time — the actual thing
that was broken for two months).

## Ranked next steps, DAST item

1. ~~File GitHub issues~~ — **done**: [#4395](https://github.com/keyorixhq/keyorix/issues/4395),
   [#4396](https://github.com/keyorixhq/keyorix/issues/4396).
2. Andrei applies `keyorix-kek-salt-fix-v2.patch` (`git apply keyorix-kek-salt-fix-v2.patch`), runs
   `go test ./internal/keyfiles/... ./internal/encryption/...` (and the broader suite CLAUDE.md asks
   for on a security-adjacent change) in his own environment.
3. If green: commit + push (no Claude attribution, `Signed-off-by` + DCO per standing convention,
   `changelog.d/` fragment per repo convention), rebuild the `keyorix-dast` image from the patched
   source.
4. **Test on pve01**: `docker compose up -d keyorix` on CT 221, confirm the restart survives this
   time — stop/start or restart the container a few times in a row (the thing that reproduced the
   bug three times in a row before the fix) and confirm it stays up, since `salt_path` stops being
   treated as required for the `env` provider and an absolute `dek_path` alone no longer breaks the
   lock-file path.
5. Once DAST survives a restart, retest the still-unverified TCP-connection-reset networking issue
   from the `pct reboot 221` diagnostic (curl from the CT 221 host to the container was getting
   "Connection reset by peer" on both the published port and the bridge IP, while `docker exec` curl
   worked fine — DNAT/forwarding/bridge-netfilter sysctls all checked out correct; a plain
   `systemctl restart docker` did not fix it; whether the full CT reboot did is still unknown).

## Urgent, fix-first (original diagnosis, 2026-11-17 morning — all three items now fixed, see update above)

Before any new architecture, note what's actually running right now, because it's less than it
looks like on paper:

### 1. DAST (pve01 `keyorix-dast`, CT 221) — broken since 2026-09-23, ~2 months, silently

`/opt/keyorix-dast` runs Nuclei (daily) + OWASP ZAP (API scan Mon/Wed/Fri, authenticated pass same
days, full spider Sundays) against a locally-rebuilt `keyorix` stack, with a heartbeat check and a
`create-issues.sh` that files GitHub issues directly from SARIF/ZAP JSON (bypassing the fuzz-corpus
registry entirely — see "two triage pipelines" below). Every scan had exited 1 since 2026-09-23.

Root cause: `refresh-src.sh`'s staleness guard was a one-way ratchet. It refused to scan (and exited
before reaching the checkout step) whenever the checkout hadn't synced with `origin/main` in over
24h — but the sync marker was only written *after* a successful checkout, which is exactly the step
the guard just prevented. Once it tripped once, for any reason (a single transient `git fetch`
failure, a rebuild timeout, anything), it could never land on `origin/main` again, so `AGE` only grew
and the guard fired forever. `git fetch` run by hand succeeded cleanly — this was never a
persistent network problem, just a design flaw with no self-healing path. `check-heartbeat.sh` *did*
alert correctly, every single day for two months (`DAST-ALERT: no successful DAST run in NNNNh`) —
the alerts just went to a log file nobody was reading, the same failure mode this toolkit's own
`create-issues.sh` comment calls out from a *previous* incident (2026-09-13, a silently-expired
`GH_TOKEN` for over a week — the comment there literally says "a silently-swallowed 401 here is what
let the token expire... with zero visibility," and the fix made `gh` calls fail loud specifically to
prevent a recurrence of this exact shape of problem, which then recurred a different way ten days
later, and now a third way a further two months after that — see update above).

**Fix (applied 2026-11-17)**: patched `refresh-src.sh` so a successful `git fetch` plus a successful
`git checkout` always updates `SYNC_MARKER`, independent of the staleness-guard branch that gated the
checkout — the guard now blocks nothing, it only alerts; the checkout always runs, so the marker
always has a chance to clear itself. Backup of the pre-fix script kept at
`refresh-src.sh.bak-20261117`.

### 2. fuzz-harness continuous rotation on both vCD boxes — stopped since 2026-09-18, ~2 months

`keyorix-fuzz.service` (vcd-keyorix-fuzz) and `dashdiag-fuzz.service` (vcd-dashdiag-fuzz) both showed
`inactive (dead)` with an identical stop timestamp (2026-09-18 23:18 UTC, `signal=TERM`) — a
deliberate, coordinated stop, not a crash. This lines up with the memory note that these VMs were
believed deleted around that time and only confirmed still alive on 2026-11-08; nobody had since
re-enabled the continuous rotation units, even though the boxes have been used for ad hoc wave
sessions since. `libs-extra-fuzz.service` on vcd-dashdiag-fuzz was still running throughout — it was
apparently never part of that stop, so it wasn't a total blackout, but the rotation coverage of
keyorix's and dashdiag's own code (not just third-party libs) had no continuous baseline for two
months; everything since was the manual pve01 "wave" sessions, which are real fuzzing time but not
the same as an always-on rotation that catches a regression the day it lands.

**Fix (applied 2026-11-17)**: `sudo systemctl start keyorix-fuzz.service` / `dashdiag-fuzz.service`
on the respective boxes — both confirmed `active (running)` immediately after.

**The pattern worth naming**: four separate pieces of security tooling (DAST's GH token in
September, DAST's sync guard in September, the continuous fuzz rigs in September, and now the DAST
key-material bootstrap bug, found underneath the sync-guard fix) went silently dark or had latent
problems within or just after the same stretch, and every one of them had working alerting that
nobody was watching, or was itself hidden behind another silent failure. This is itself the
strongest argument for the "AI-guided continuous security review" ask below — not just adding new
capabilities on top of fuzzing, but closing the loop on *monitoring the monitors*, something a human
visibly didn't do here for two months, partly because each outage was masking the next one. Any new
pipeline stage below should include "is each upstream signal source still alive, all the way
through — not just `exit 0`" as a first-class check, not an afterthought.

## Inventory: what already exists, by repo

### `fuzz-harness` — the execution/runner layer (reusable, needed restarting not rebuilding)

A deliberately thin (~130 lines) config-driven rotation runner (`fuzz-runner.sh` + `fuzz.conf`):
discovers every `Fuzz*` target via `go test -list`, rotates fuzzing time across them, treats only a
`testdata/fuzz/<Func>` reproducer (not a nonzero exit) as a crash, and ships the reproducer three
ways depending on `CRASH_MODE`: `private` (push to `fuzz-corpus` under `crashers/<project>/...`,
recommended default — keeps an unfixed vuln out of public view until fixed), `local` (box only), or
`pr` (public, refused by default for third-party/`standalone` sources). `CORPUS_SYNC=on` additionally
backs up the growing interesting-corpus (`$GOCACHE/fuzz`) off-box into `fuzz-corpus`'s `corpus/`
tree, content-addressed so concurrent rigs never clobber each other — this closes a real gap
`MIGRATION.md` names explicitly ("no rig backs up the growing corpus off-box... a real
single-point-of-loss"). Also has: a deadline lint (`require-deadline.sh`, enforced per target so a
target can't silently run forever), self-coverage tooling, and systemd deploy tooling
(`deploy.sh --unit/--bootstrap/--dry-run`).

**Verdict: reuse as-is.** This is exactly the "target selection" execution substrate the survey's
own diagram puts underneath the AI layer — it doesn't need AI, it needed to be turned back on (done,
see above) and, once AI-T1/T3 exist, pointed at them: `CRASH_MODE=private` already pushes to the same
`fuzz-corpus` repo the registry (`fz.py`) already triages, so wiring is close to free.

### `keyorix-audit-tooling` — the semantic-understanding / target-selection layer (reusable, human-in-the-loop by design)

A mechanical-half toolkit for adversarial code review, explicitly scoped as "upstream of
`RULE-MINING-PROCESS.md`" (which mines 3+ recurring fixes into permanent CodeQL/Semgrep rules — this
toolkit is for the *first* occurrence, before a pattern is known). Generates (into a gitignored
scratch dir, regenerated per session):

- **`entrypoints.json`** — every HTTP route and gRPC method parsed from actual router/service
  registration code (`go/ast`, not the OpenAPI spec), with its real middleware chain, auth state,
  and authz mechanism per row. **Found 542 HTTP routes, not the 167 the OpenAPI-derived table
  assumed** — a real, unplanned discrepancy. This matters directly for the fuzzing backlog: `reachgen`
  found 496 third-party funcs / 131 untrusted reachable sites, but it's not yet confirmed which route
  count (167 or 542) its reachability walk actually starts from — if it's the OpenAPI-derived 167,
  reachgen may be missing reachable paths through the other 375 routes. Worth checking before
  trusting reachgen's ranking as complete.
- **`authz-map`**, **`grpc-services`**, **`frontend-api-callers`**, **`openapi-attack-surface`** —
  Go-AST-based generators for the authorization model, gRPC service surface, which frontend code
  calls which backend API, and the OpenAPI-declared attack surface respectively — each a "parse it
  once, exactly" answer to a question review sessions otherwise re-derive by hand every time.
- **`mutation-hotspots`** + **`git-hotspots.sh`** — prioritization signal: where testing is weak
  (low mutation kill-rate) and where code churns often, as a ranking for where a session should look
  next.
- **`dep-reachability.sh`**, **`build-callgraphs.sh`**, **`build-codeql-db.sh`**,
  **`protobuf-contract.sh`** — supporting static-analysis infrastructure.
- **`rules/audit-candidates.yml`** — Semgrep rules deliberately looser than CI-blocking ones (low
  confidence, known false positives expected), meant to surface *candidates* for a human/AI reviewer
  to confirm, not to gate anything.
- **Templates** (`review-prompt-template.md`, `architecture.template.md`, `api-boundaries.template.md`,
  `path-card.template.md`) — the judgment half stays human/LLM-filled by design; the toolkit's stated
  philosophy is "fully automate what's genuinely mechanical... leave what requires judgment as a
  human-filled template."

**Validated, not just built**: a benchmark (`benchmark-data/adversarial-review-baseline/`) ran
isolated review-agent sessions per module, baseline vs tooling-assisted, and found real high-severity
bugs this way — an SSRF DNS-rebind TOCTOU in a file with zero mutation-testing hits, an OAuth/OIDC
`code`/`state` leak into logs, a credential leak — and, importantly, established that **mutation-test
coverage gaps and real security findings are largely orthogonal signals**: several of the highest-
severity findings sat in files with 100% mutation kill-rate (full line coverage by mutation testing
standards) because they were architectural/timing bugs ("when does the check run," not "does this
line behave differently under a mutant"), not line-level behavior bugs. One finding (an interceptor
issue) was confirmed and fixed as keyorix#1374.

**Verdict: reuse as-is for the semantic-understanding and target-selection layers, and treat the
orthogonality finding as a design constraint** — the new pipeline below must not collapse "weakly
tested" and "likely vulnerable" into one score; they're separate signals and both matter.

### DAST (`keyorix-dast`) — a fourth, currently fully siloed signal source

Nuclei + ZAP, as above. Its findings (SARIF/ZAP JSON) go straight to GitHub issues via
`create-issues.sh`, filtered only by `accepted-exceptions.yaml`. **This is a second, completely
separate triage pipeline from the fuzz-corpus registry** — no shared dedup, no shared severity
model, no shared disclosure workflow, and (now that it's actually running again) no connection to
AI-T1's structured triage. Right now a DAST finding and a fuzz finding for the same underlying bug
would be triaged, deduped, and tracked completely independently, by two different mechanisms, with
two different review processes.

### Already in the fuzzer backlog doc (not repeated here)

`sinkmap`/`reachgen`/`autofuzzgen` (SAST→fuzz-target generation), `faultops`/`authzdiff`
(data-state/stateful fuzzing), the `fuzz-corpus` registry (`fz.py`, triage dedup, disclosure
tracking) — see `claude/2026-09-18-fuzzer-backlog-not-yet-implemented.md`'s 2026-11-17 part-2
update for the full gap analysis against the SSDLC research survey (AI-T1/T2/T3/SG1, and the
explicit "not building" list), and its 2026-11-19 update for SG2 (the SieveFuzz-derived pruning
signal — see the update at the top of this doc). This doc builds on that one rather than restating it.

## The 11-capability map

| Capability (from the ask) | Covered by | Status |
|---|---|---|
| Semantic understanding | audit-tooling (entrypoints/authz-map/attack-surface) + reachgen/sinkmap | **Have both, not reconciled** — 542 vs 496 vs 167 route/func counts, three different tools, no shared model |
| Target selection | audit-tooling (git-hotspots, mutation-hotspots) + reachgen ranking | **Have, not combined** — two independent ranking signals, proven orthogonal, never merged into one priority score. Both are additive-only (rank what's likely to matter); **SG2 (2026-11-19, from the SieveFuzz comparison) is the missing pruning/negative half** — discard, don't just under-rank, an execution already proven unable to reach what it's testing for |
| State modeling | authzdiff (dynamic, differential) + authz-map (static, parsed) | **Have both, not cross-checked** — the static map and the dynamic differential model of the same authorization surface have never been diffed against each other |
| Constraint reasoning | structured OpenAPI/protobuf schemas already feeding existing fuzzers | **Thin by design** — symbolic/concolic explicitly rejected (see fuzzer backlog); not pursuing deeper |
| Vulnerability triage | `fz_triage.py` (dedup/upstream-fixed only) + audit-tooling's review-prompt-template (human-filled) | **Real gap** — this is AI-T1 from the fuzzer backlog, now also the obvious place to fold in DAST findings |
| Exploitability analysis | entrypoints.json's `auth_state`/`middleware_chain`/`authz_mechanism` fields (deterministic evidence, already collected) | **Evidence exists, unused by triage** — AI-T1 should consume this directly instead of re-deriving it |
| Reproduction | fuzz-harness's reproducer capture to `crashers/<project>/...` (built and running again) | **Built, rigs on** |
| PoC generation | manual today (this session's CBOR disclosure email, hex-seed extraction) | **Gap, but a small one** — templatize the manual steps already proven to work |
| Regression-test generation | none | **Real gap** — AI-T2 |
| Patch validation | none standing (manual review+merge only) | **Real gap** — AI-T3, extend with mutation-hotspots as a second validation signal (does the patch raise kill-rate in the touched file, given coverage and vulnerability are orthogonal — a passing regression test alone doesn't prove the class of bug is closed) |
| Coordinated disclosure prep | manual precedent (KFZ-2026-153 private email this session, `~/proj/disclosure-drafts-2026-11-11`) but no structured workflow or registry fields | **Real gap** — **AI-T4**, new, see below |

## Proposed architecture

Three structural moves, before any new AI capability gets built:

### 1. One shared target model

Reconcile the three disagreeing views of "what's reachable" (audit-tooling's 542 HTTP routes from
actual router AST, reachgen's 496 third-party funcs / 131 untrusted, the OpenAPI spec's 167 routes)
into one source of truth that fuzzing (reachgen target selection), DAST (ZAP's OpenAPI-driven scan
config), and the future triage layer (AI-T1's exploitability note) all read from, instead of each
maintaining its own partial view that happens to disagree with the others. Concretely: confirm which
route count ZAP's `scan-zap.sh` actually drives off (if it's the 167-route OpenAPI spec, DAST is
missing the same 375 routes reachgen may also be missing), and confirm whether reachgen's own
reachability walk starts from router registration (542) or the spec (167).

### 2. One shared findings registry

Extend `fuzz-corpus`'s `fz.py` registry schema to ingest DAST findings (SARIF/ZAP JSON) alongside
fuzz crashers, instead of DAST's `create-issues.sh` filing GitHub issues directly and independently.
This doesn't require rewriting `create-issues.sh`'s GitHub-issue filing — it requires inserting a
`fz.py intake --dast` step before it, so a DAST finding and an independently-discovered fuzz finding
for the same underlying bug dedupe against each other, and so AI-T1's triage note and disclosure
tracking (AI-T4) apply uniformly regardless of which tool found it first. This is the mechanical
precondition for everything else in this section — without it, "AI-guided continuous security
review" would mean two AI-guided pipelines that don't know about each other.

### 3. The AI-T pipeline, extended with AI-T4

Building on the fuzzer backlog's AI-T1 (structured triage: root-cause + exploitability, deterministic
evidence first — now explicitly fed by entrypoints.json's auth_state/middleware_chain/authz_mechanism
fields, not re-derived), AI-T2 (crash→regression-test), AI-T3 (CI re-fuzz gate, extended with a
mutation-kill-rate check on the touched file as a second validation signal, given the proven
orthogonality finding above):

- **AI-T4 — coordinated disclosure prep.** Templatize what was done by hand this session for
  KFZ-2026-153 (SECURITY.md lookup → channel selection public-issue vs. private-email → draft with
  minimized reproducer inline only when the channel is private → structured embargo/timeline
  tracking). Concretely: add `disclosure.channel_decided_by` (SECURITY.md citation or "no
  SECURITY.md, public"), `disclosure.embargo_deadline`, and `disclosure.maintainer_response_log`
  fields to the registry schema (today `channel`/`notes` are free text, which is how this session's
  disclosure tracking worked, but doesn't scale past a few findings) — and a draft-generation step
  that reuses this session's actual workflow (hex-seed extraction from Go fuzz-corpus format, minimal
  repro harness inline, maintainer-voice reminder) rather than reinventing it. A human still sends
  every disclosure email — AI-T4 drafts and tracks, never sends, matching the standing rule already
  in place for KFZ-2026-153.

### What this explicitly is not

Per the fuzzer backlog's "not building" section: no symbolic/concolic layer, no protocol
state-machine inference (keyorix controls both sides of its own protocols), no fully autonomous
agent that triages *and* patches *and* merges without human review, no LLM-only severity verdict
without the deterministic evidence underneath it. The three structural moves above, plus AI-T1–T4,
are additive to that stance, not a reversal of it — "AI-guided continuous security review" means an
AI assistant to the researcher, with deterministic evidence as the floor under every judgment it
offers, not an AI that replaces the researcher's sign-off.

## Ranked next steps

1. ~~Fix the two silent outages, resolve the third underneath~~ — **done 2026-11-17** for the first
   two; the third turned out to be a real Keyorix bug, root-caused, patched, and filed as
   [#4395](https://github.com/keyorixhq/keyorix/issues/4395)/[#4396](https://github.com/keyorixhq/keyorix/issues/4396) —
   see "Ranked next steps, DAST item" above for the remaining apply/test/pve steps.
2. **Reconcile the route/func counts** (542 vs 496 vs 167) — a half-day investigation, not a build,
   and it tells you whether reachgen and DAST have been under-covering the attack surface this whole
   time.
3. **Wire `fz.py intake --dast`** — the shared-registry precondition; without it nothing else here
   generalizes across signal sources.
4. **AI-T3** (cheapest new AI-T item, per the fuzzer backlog) — extend it with the mutation-kill-rate
   check once audit-tooling's `mutation-hotspots` is confirmed runnable against a PR's touched files.
5. **AI-T1**, then **AI-T4**, then **AI-T2** — roughly in the order the fuzzer backlog already ranked
   them, with AI-T4 now added as described above.
6. **SG2** (2026-11-19, pruning signal for Target selection, from the SieveFuzz comparison) — parked
   under G3 (Go-native directed fuzzing, not yet picked up) in the fuzzer backlog doc; not ranked
   ahead of 2-5 above, since it's speculative and G3 itself isn't picked up yet.
