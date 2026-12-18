# Staged fix verification: the 5-step checklist

Status: process doc (FINDING-VERIFY-CHECKLIST-1). Applies to every fix for a finding,
in keyorix and in dashdiag. The PoC comes from `docs/finding-poc-shapes.md`; the claims
it fixes have been through `docs/finding-critic-pass.md`. Docs only: nothing here adds
code or CI.

A fix is not verified because its own test is green. The ledger shows why each stage
exists: a test can pass for the wrong reason (lesson 11), a guard that never failed is
not a guard (lesson 13), a known-open tolerance left behind absorbs a regression
silently (lesson 9b), and a "we cannot fix this" or "it is fixed" is a claim that gets a
replay (lesson 14). Run the steps in order; a step that cannot run is recorded with its
concrete blocker, never skipped silently.

## The checklist

Copy this block into the fix PR (the dashdiag PR-template text below includes it).

- [ ] **1. PoC fails before the patch.** The PoC (one of the three shapes) fails at the
  pre-fix commit, for the stated reason, with a green control. Evidence: command and
  failing output at the base commit.
- [ ] **2. PoC passes after the patch.** Same command at the fix commit, green; the
  control still green. Evidence: command and passing output at the PR head SHA.
- [ ] **3. The known-open tolerance is deleted.** If the harness carries a tolerance for
  this finding, the same PR deletes it, and the oracle runs without it. Evidence: the
  deleted row, or "no tolerance existed" with how that was checked.
- [ ] **4. 10-minute burst of the target.** The fuzz target that found it (or the
  nearest one covering the changed code) runs for 10 minutes with the tolerance gone
  and finds nothing new; the run was instrumented (new-interesting inputs accumulate,
  lesson 12). Evidence: command, duration, crashes found (zero), and the instrumentation
  check.
- [ ] **5. Diff-scoped mutation on the changed lines.** Mutants on the lines the fix
  changed are killed by a test, or each survivor is listed with a reason. Evidence:
  the mutant list for the changed lines, with each result.

## Step by step

### 1. PoC fails before the patch (red)

Run the PoC at the commit before the fix. It must fail with the failure the finding
quotes (fingerprint), not with a compile error or an unrelated assertion. A red that is
only a compile error says so in the PR ("compile-only, new command"); it proves the test
exists, not that it bites.

- Command for a Go PoC: `go test <pkg> -run '^<TestName>$' -count=1`, at the base
  commit.
- Never edit production code to force red. In worker sessions the helper
  `~/.claude/scripts/redproof.sh <base-ref> <pkg> '<TestRegex>' <new test files>` runs
  the new tests against the pre-fix commit and at HEAD without touching production
  code.
- **Today: manual.** keyorix `CLAUDE.md` requires red/green proof for a security fix and
  reviewers ask for it, but nothing in CI runs the PoC against the base commit. (The
  helper above exists on the worker machines; CI does not call it.)

### 2. PoC passes after the patch (green)

The same command at the fix commit, plus the package's full tests.

- **Today: automatic** for the part that matters long term: the PoC is a test in a
  package CI already runs (keyorix `build-and-test`; dashdiag `make test`), and a fuzz
  corpus seed is replayed by the same `go test`. The author still records the command
  and the SHA in the PR, because an approval needs test evidence at the reviewed SHA
  and a moved head voids it.

### 3. The known-open tolerance is deleted

While a bug is open, the fuzz harness carries a narrowly fingerprinted tolerance tied
to the finding (lesson 9b), so the fuzzer keeps running. When the fix lands, the
tolerance must go in the same PR, so the fuzz target becomes the regression test and
cannot absorb a regression.

- Deleting it: **manual** (the author does it, and the PR says so).
- Catching a leftover, keyorix only, **automatic but late**:
  - `TestKnownOpenTolerances_AreLoadBearing` (`server/faultops`) drives each fully
    specified tolerance and reports one that no longer matches anything as dead. On a
    pull request or merge-group run it is logged (`KEYORIX_GUARD_ROLLOUT=report-only`);
    it fails only on a push to main, a scheduled run, or an enforcing dispatch
    (`ci.yml`, env `KEYORIX_GUARD_ROLLOUT`). So a leftover tolerance does not turn the
    PR red: it turns main or the nightly red after merge. Entries with a blank method
    are "undrivable" and are not checked by it.
  - `scripts/check-fault-tolerance-issues.sh` fails when a tolerance cites a CLOSED
    issue. In `ci.yml` it runs on a PR only when the tolerance table or the script
    changed; the unconditional run is `fault-tolerance-nightly.yml`.
- dashdiag: no tolerance mechanism was found on its main branch (see "What this
  document could not verify"). Where a fix PR touches a fuzz target that tolerates the
  bug, the same rule holds by hand.

### 4. 10-minute burst of the target

```
go test <pkg> -run='^$' -fuzz='^<FuzzName>$' -fuzztime=10m
```

- **Today: manual.** The PR-tier fuzz run covers changed targets for a short time only
  (keyorix `fuzz-changed`, 90 s per target; dashdiag `fuzz-changed`, 10 s per target;
  dashdiag's scheduled fuzz run is longer but is not tied to a fix). Neither is a
  10-minute burst of the target that found the bug.
- Run it with the tolerance already removed (step 3), at the fix commit, on a machine
  that is not busy. Do not quote speed numbers in the repo; record only the outcome.
- Instrumentation check (lesson 12): the run must report new interesting inputs
  accumulating. A very high execution rate with none is an uninstrumented run and
  proves nothing; rerun it.
- A crash found is a new finding, or an incomplete fix: stop and go back to step 1 with
  the new input.

### 5. Diff-scoped mutation on the changed lines

Mutation testing asks whether a test would notice if the fixed logic were subtly wrong
(flipped comparison, off-by-one). It finds weak tests, not vulnerabilities, so the
result is a test-quality gate on the fix, not a security verdict.

- **Today: manual, and only partly supported.**
  - keyorix runs gremlins weekly on `internal/core` and `internal/storage/store`, on
    main, not per PR (`scripts/mutation-testing/README.md`).
  - Gremlins' `--diff` selects zero mutants in the build in use (recorded in
    `docs/fuzzing/mutation-resumable.md` in keyorix and in the corobix-private MUTD
    backlog doc), so a true "changed lines only" mode does not exist.
  - What does exist: the resumable driver `scripts/mutation-testing/mutation-resumable.sh
    --package <pkg> --ledger <dir> --files-from <list>`, which runs per FILE. The
    working procedure: run it on the files the fix touched, then keep only the mutants
    whose `file:line` falls inside the fix's diff hunks (`git diff -U0`), and apply the
    pass rule below to those.
  - Per-mutant `file:line` is available in the gremlins result the weekly run reports.
- dashdiag: no mutation tooling was found in its Makefile or workflows. Record step 5
  as "no tool; reviewed the changed lines by hand for weak assertions" and why, until a
  tool exists.
- Pass rule: a LIVED mutant on a changed line is killed by a strengthened test (the
  new test then goes into the same PR), or listed with a reason. NOT COVERED on a
  changed line means the fix's own test does not reach it: that is a failure of step 2.

## What the record shows today

Five recent FINDING files in keyorix `docs/findings/` were read for this document
(referenced by file date and PR number; nothing is quoted): 2026-12-11 (restore guards),
2026-12-02 (PR #5041, rotation simulate), 2026-11-28 (third-party library, fixed
upstream, keyorix#5202), 2026-11-10 (PostgreSQL upgrade schema drift), 2026-11-09
(audit search, #4090).

- All five name how the bug was found or replayed (a fuzz target, a canary sweep, a
  deterministic program, a replay count). Two state reachability explicitly (2026-12-11
  in a paragraph, 2026-11-09 as its own section); the others do so, if at all, in the
  summary or the severity text.
- None of the five records a reproducer hash, a critic or disprove pass, a timed burst
  of the target after the fix, or a mutation result. Those are the gaps this checklist
  and the two sibling documents close.
- The 2026-11-28 file lists its inputs inline in a table (a public file about a bug
  already fixed upstream). The new rule is path and hash: see
  `docs/finding-poc-shapes.md`.
- Three carry the keyorix template's machine-checked `**Regression test:**` line
  (2026-12-11, 2026-12-02, 2026-11-28); the 2026-11-09 and 2026-11-10 files predate that
  requirement (2026-11-27). Step 2 of the checklist is therefore the step the record
  already supports best.

## Which steps are automatic today

| Step | Today | What exists | Gap |
|---|---|---|---|
| 1. red before the patch | manual | worker helper `redproof.sh`; reviewer asks | CI never runs the PoC at the base commit |
| 2. green after the patch | automatic | PoC is a CI test; seeds replay in `go test` | none, if the PoC sits in a package CI runs |
| 3. tolerance deleted | deletion manual; leftover detected late (keyorix) | `AreLoadBearing`, `check-fault-tolerance-issues.sh` | leftover only fails main or nightly; dashdiag has no mechanism |
| 4. 10-minute burst | manual | per-PR bursts of 90 s (keyorix) and 10 s (dashdiag) | no 10-minute run is triggered by a fix PR |
| 5. diff-scoped mutation | manual | weekly file-level gremlins; per-file resumable driver | no changed-lines mode; `--diff` is unusable; no tool in dashdiag |

## PR-template text block (keyorix/dashdiag fix PRs)

For Andrei to place in the dashdiag pull request template. This document does not edit
`.github/**` and the block is not applied anywhere yet. The dashdiag template today
(`.github/PULL_REQUEST_TEMPLATE.md`) has no fix-specific section; add this after the
existing checklist, only for a PR whose type is "Bug fix".

```
## If this fixes a finding (bug fix for a recorded finding / KFZ id)

Finding: <KFZ id or docs/findings path>      Critic pass: <path or "n/a: reason">
PoC shape: library/unit | live API | durability      PoC input: <repo path> sha256 <hash>

Fix verification (docs/finding-fix-verification.md in corobix-private). Paste the
evidence next to each box; an empty box needs the blocker written next to it.

- [ ] 1. PoC fails before the patch (command + failing output at base <sha>)
- [ ] 2. PoC passes after the patch (command + passing output at head <sha>)
- [ ] 3. Known-open tolerance deleted in this PR (row removed, or "none existed: <how checked>")
- [ ] 4. 10-minute burst of <fuzz target> at head, tolerance removed: <crashes found>, instrumented: yes/no
- [ ] 5. Mutation on the changed lines: <killed / survivors with reason / "no tool: reviewed by hand">

Bug origin: Introduced-by <commit/PR or unknown> | Class <atomicity|authz|race|contract-mismatch|input-validation|crypto|stale-test|other> | Severity <...> | Guard <the automated check that stops the CLASS returning>
```

(The "Bug origin" line repeats the block every fix PR already carries under the session
rules; drop it if the template keeps it elsewhere.)

## What this document could not verify

- The dashdiag known-open test named in the ledger (the gopsutil row) is not on
  dashdiag's main branch, and the branch the ledger names is gone from the remote. The
  tolerance mechanism and the fingerprint rule come from the ledger (lessons 9b and 17)
  and keyorix's `server/faultops`; dashdiag's own state was not found.
- Whether `redproof.sh` runs unchanged in dashdiag's repository layout was not tried.
- Whether per-mutant line numbers survive the resumable driver's per-file ledger
  (rather than only the weekly run's report) was not run.
- No fix has been walked through all five steps yet: this is the written step, not a
  measured one.
