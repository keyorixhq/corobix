# Disclosure lifecycle: design for `fuzzaudit disclose`/`followup`/`escalate`/`patch`

## Context

`fuzzaudit`'s scope grew across a design conversation from "scaffold and run a
fuzz harness" to a full cycle: find a bug in a dependency → disclose it →
track whether the maintainer fixes it → escalate if they don't → patch your
own downstream software once they do. This doc is that expanded design,
written down once instead of scattered across chat turns, per the same
review-before-code discipline used for Phase 1.

Two constraints shape everything below, both settled in discussion:

1. **No send/submit capability, ever.** The tool drafts; a human sends. This
   isn't a UX default — it's structural. There is no code path from "draft
   generated" to "email sent" or "advisory filed" without the human copying
   the content out and acting themselves.
2. **Self-hosted, no SaaS.** Every user runs their own instance against their
   own private git repo. No shared database, no centralized reminder
   service, no infrastructure the project operates. "Reminders" are the
   user's own cron/launchd/systemd timer calling a cron-friendly CLI command.

## Command surface (extends Phase 1's `init`/`check`/`run`)

```
fuzzaudit disclose init <module> --finding <report.json>
    # looks up the target repo's disclosure channel, scaffolds a draft +
    # ledger entry. Does not send anything.
fuzzaudit disclose status [--json]
    # lists open disclosures and their state
fuzzaudit disclose draft <id> [--regenerate]
    # (re)render the draft for a given tracked disclosure

fuzzaudit followup --check
    # cron-friendly, exit 0 = nothing due, exit 2 = action needed (same
    # convention as harvest-crashers.sh --check). Polls PUBLIC state only
    # (GHSA status, new tags, issue activity) for every open disclosure,
    # updates local ledger, flags anything past its disclosure window.

fuzzaudit escalate <id>
    # drafts (never submits) the next step once a window lapses with no
    # fix: a GitHub Security Advisory request, or a submission in the Go
    # vulnerability database's actual report format (go.dev/security/vulndb)
    # so govulncheck picks it up once accepted.

fuzzaudit patch <id> --target <path-to-your-codebase>
    # once followup detects the upstream fix (new tag/release), checks the
    # registered downstream codebase's go.mod for the old pin and scaffolds
    # the version bump + re-run of the existing fuzzaudit harness against
    # the patched version, before you cut your own release.
```

## Config additions (`fuzzaudit.conf`, same key=value style as Phase 1)

Directly mirrors the already-proven `CORPUS_SYNC`/`CORPUS_REPO`/
`CORPUS_PROJECT` pattern from this ecosystem's existing `fuzz-runner.sh`
(`examples/libs.conf`) — not a new idea, a reuse of one already in
production:

```
AUDIT_SYNC=on                                  # mirrors CORPUS_SYNC
AUDIT_RESULTS_REPO=git@github.com:you/audit-results.git   # mirrors CORPUS_REPO
AUDIT_PROJECT=libs                             # mirrors CORPUS_PROJECT, namespaces within the repo
DISCLOSURE_WINDOW_DAYS=90                      # industry-standard default; per-disclosure override supported
NOTIFY_CMD=                                    # optional: shell command `followup --check` invokes on any state change (webhook curl, local notify-send, nothing = rely on cron's own mail-on-output)
DOWNSTREAM_REPOS=                              # comma-separated local paths `patch` checks for the affected dependency's pin
```

`AUDIT_RESULTS_REPO` is generic by design — the tool never hardcodes a repo
name. The docs/examples suggest a fresh user name theirs `audit-results`;
an existing user (this campaign) points it at their already-trusted private
`fuzz-corpus` repo instead. Same mechanism, different value.

## Storage layout inside `AUDIT_RESULTS_REPO`

New top-level area, alongside whatever the repo already has (for this
campaign: `harnesses/`, `corpus/`, `docs/fuzzing-catches-ledger.md`):

```
disclosures/<AUDIT_PROJECT>/<module-path>/
  state.json         # machine-readable: channel, dates, state, window
  contact.json        # discovered channel info (SECURITY.md url, GHSA-enabled bool, email)
  draft-v1.md          # rendered initial-contact draft
  draft-v2.md          # regenerated draft if --regenerate used later
docs/disclosure-ledger.md   # human-readable table, same spirit as
                             # fuzzing-catches-ledger.md but tracking PROCESS
                             # state (sent/acknowledged/fixed/escalated/closed)
                             # rather than findings
```

Sync behavior mirrors `CORPUS_SYNC`: `fuzzaudit` maintains its own local
clone of `AUDIT_RESULTS_REPO` (cached path in `~/.fuzzaudit/cache/`), pulls
before reading, commits + pushes after any write. Since the update cadence
is inherently low (a `followup --check` run once a day/week produces at
most a handful of small commits), git-as-the-store is a good fit — this
would be a bad fit for anything checked sub-daily, which is exactly why
`followup` is designed as a cron-triggered batch check, not a live poll.

## Ledger state machine

```
drafted → sent → acknowledged → fix-in-progress → fixed
                                                 ↘ escalation-due → escalated → disclosed
fixed → patched-locally → closed
```

`drafted → sent` is the one transition the tool cannot make on its own —
it requires the user to run something like `fuzzaudit disclose mark-sent
<id>` *after* they've actually sent the draft themselves. That single manual
gate is what starts the follow-up clock and is the concrete embodiment of
the no-auto-send rule, not just a comment saying so.

## Contact-discovery algorithm (`disclose init`)

In order, first match wins, all via public read-only API calls:

1. `SECURITY.md` at repo root or `.github/SECURITY.md` — parse for an email
   or explicit reporting instructions.
2. `gh api repos/{owner}/{repo}` → check `security_and_analysis` /
   whether the repo has private vulnerability reporting enabled (GitHub
   Security Advisories "Report a vulnerability" button) — if so, that's
   the channel, and the "draft" is a filled-in GHSA report body, not an
   email.
3. A published `security@`-style address in the README or `CONTRIBUTING.md`.
4. **No fallback to scraping a maintainer's personal email from commit
   history.** If none of 1-3 resolve, `disclose init` reports "no formal
   channel found" and stops — surfacing the judgment call to the user
   rather than guessing at a personal contact. This was an explicit,
   deliberate line drawn in discussion, not an oversight.

## Escalation drafting specifics

- **GitHub Security Advisory escalation**: applies when a maintainer has
  gone unresponsive past `DISCLOSURE_WINDOW_DAYS`. Drafts a GHSA request in
  GitHub's actual submission format.
- **Go vulnerability database submission**: drafts a report matching the
  format documented at go.dev/security/vulndb's reporting process, so that
  once accepted it becomes `govulncheck`-detectable — this is the concrete
  mechanism behind "make it vulncheck detectable," not a vague aspiration.
- Both are drafts placed in the same `disclosures/<module>/` directory,
  same no-submit rule as the initial disclosure draft.

## Explicit non-goals (this design)

- No hosted/shared reminder infrastructure — `followup --check` is the
  entire "reminder," triggered by the user's own scheduler.
- No automatic escalation action — past the window, the tool flags it;
  the user decides whether and when to actually escalate.
- No personal-email discovery/scraping as an automated fallback.
- No assumption that `AUDIT_RESULTS_REPO` is any specific named repo —
  fully user-configured, generic by construction.

## Open question

Whether `patch`'s downstream-repo check should also verify the *fuzzaudit
harness itself* still passes against the newly-patched version before
declaring `patched-locally` complete, or whether that's left as a manual
step the user runs (`fuzzaudit run`) themselves after the version bump.
Leaning toward: `patch` scaffolds the bump and prints the re-run command,
but doesn't auto-run it — consistent with the tool never taking an action
whose failure mode would be worse than just telling the human what to do
next.
