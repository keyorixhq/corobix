#!/usr/bin/env bats
# Red-proof for crasher-process.sh / crasher-health.sh / the puller's trigger: each control tested in
# crasher-process.bats and crasher-pull.bats is shown RED against a COPY of the script with that
# control removed, failing at the EXPECTED check. Production files are never edited. "mutant
# differs" fails if a pattern stops matching, so the proof cannot silently turn vacuous.

load helpers/crasher-process-lib

setup()    { cpr_setup; mkdir -p "$T/mut"; }
teardown() { cpr_teardown; }

mutant() { # <script> <name> <sed args...>
  local src="$1" name="$2"; shift 2
  sed "$@" "$src" > "$T/mut/$name"; chmod +x "$T/mut/$name"
  if cmp -s "$src" "$T/mut/$name"; then echo "mutant differs from the original: NO (pattern not found)" >&3; return 1; fi
  echo "$T/mut/$name"
}
red() { # <expected failed-check regex> <scenario...>
  local want="$1"; shift; SC_WHY=""
  if "$@"; then echo "STILL GREEN against the mutant: the control is not proven" >&3; return 1; fi
  echo "red (control removed) -> failed check: ${SC_WHY}" >&3
  [[ "$SC_WHY" =~ $want ]]
}
# the processor locates crasher-replay.sh next to itself; mutants live elsewhere, so point at the real one
export_real_replay() { export CPR_REPLAY_SCRIPT="$T/replay-stub.sh"; }

@test "red: a skipped test counted as a pass -> a SKIP side would be reported as fixed/clean" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E 's#^    SKIP/\*\|.*NOT_GOFUZZ/\*\) echo.*#    NOSUCH) echo x ;;#')
  red 'UNVERIFIED' sc_skip_is_unverified
}
@test "red: processed row never written -> every run files the same crasher again" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E 's#>> "\$CPR_PROCESSED"#>> /dev/null#')
  red 'one PR in total|one processed row' sc_second_run_idempotent
}
@test "red: processed even when the PR failed -> a failed filing would be lost" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E '/GUARD:branch-cleanup/{n;s#return 1; \}#true; }#;}')
  red 'not marked processed' sc_pr_failure_not_marked_done
}
@test "red: ledger names not validated -> a hostile name reaches the replay command line" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E 's#\[\[ "\$host" =~ \^\[a-z0-9\]\[a-z0-9-\]\*\$ \]\] && \[\[ "\$target" =~ [^|]*\|\| \{ plog "ledger row with unsafe names ignored"; continue; \}#true#')
  red 'never reached|no PR for hostile' sc_hostile_ledger_ignored
}
@test "red: arguments accepted -> the processor could be steered" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E 's#\[ \$# -eq 0 \] \|\| \{ echo "usage[^}]*return 64; \}#true#')
  red 'refused' sc_no_arguments_accepted
}
@test "red: health ignores heartbeat age -> a dead puller looks healthy" {
  HEALTH=$(mutant "$REPO/crasher-health.sh" crasher-health.sh -E 's#\[ "\$age" -le "\$CH_MAX_PASS_AGE" \] \|\| alert#true || alert#')
  red 'exit 1' sc_health_stale_alerts
}
@test "red: no re-alert throttle -> the same outage pushes every hour" {
  HEALTH=$(mutant "$REPO/crasher-health.sh" crasher-health.sh -E 's#if \[ "\$last_key" != "\$key" \] \|\| \[ \$\(\(CH_NOW - \$\{last_ts:-0\}\)\) -ge "\$CH_REALERT_SECS" \]; then#if true; then#')
  red 'one push' sc_health_realert_throttled
}
@test "red: backlog not checked -> a stuck processing step goes unnoticed" {
  HEALTH=$(mutant "$REPO/crasher-health.sh" crasher-health.sh -E 's#if \[ "\$backlog" -gt 0 \]; then#if false; then#')
  red 'exit 1' sc_health_backlog_alerts_and_retries
}
@test "red: stale main replayed anyway -> 'reproduces on main' could be about an old main" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E '/GUARD:refresh-main/s#\|\| \{.*#|| true#')
  red 'nothing filed' sc_stale_main_fails_closed
}
@test "red: fetch origin + origin/main (no refspec) -> main checkout silently stale" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E '/fetch -q origin main/{s#fetch -q origin main#fetch -q origin#;s#--detach FETCH_HEAD#--detach origin/main#;s# && \[ .* \]"#"#}')
  red "remote's current commit" sc_main_checkout_really_moves
}
@test "red: no first-run baseline -> the whole ledger history would be replayed and filed" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E 's#^  baseline_if_first_run \|\| .*#  :#')
  red 'no PR for historic rows' sc_first_run_baselines_history
}
@test "red: baseline on every run -> new crashers would be swallowed as history" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E 's#^  \[ ! -e "\$CPR_PROCESSED" \] \|\| return 0#  :#')
  red 'unprocessed row is work|and it is the late one' sc_baseline_only_once
}
@test "red: no seed-artifact rule -> a passing harvested seed opens a draft PR (the #247 case)" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E '/GUARD:seed-artifact/s#== seed_\*#== NOSEED_*#')
  red 'no PR for a passing harvested seed' sc_seed_passing_is_artifact
}
@test "red: seed rule ignores the verdict -> a failing seed is swallowed" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E '/GUARD:seed-artifact/s#\[\[ "\$\(field "\$LANE_LINE" 1\)" == PASS \]\] && \[\[ "\$\(field "\$MAIN_LINE" 1\)" == PASS \]\]#true#')
  red 'a failing seed is NOT skipped' sc_seed_failing_still_filed
}
@test "red: no preflight -> a missing gh is only discovered at the PR step, with no clear message" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E '/GUARD:preflight-tools/s#command -v "\$t" >/dev/null 2>&1 \|\|#true ||#')
  red 'says which tool is missing' sc_missing_tool_pushes_nothing
}
@test "red: no branch cleanup -> every failed retry leaves an orphan branch (23 on 2026-12-04)" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E '/GUARD:branch-cleanup/s#--delete#--dry-run#')
  red 'the pushed branch is removed again' sc_pr_failure_leaves_no_branch
}
@test "red: no PATH additions -> under launchd the processor cannot find gh" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E '/GUARD:path-extra/s#PATH=.*#:#')
  red 'gh found through the added PATH' sc_launchd_path_finds_gh
}

@test "red: no issue link -> the intake PR never mentions its crash issue" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E '/GUARD:issue-link/s#-n "\$issue_no"#-z "$issue_no"#')
  red "Closes #275" sc_pr_links_the_open_crash_issue
}
@test "red: sweep closes any issue -> a human-written issue linked by mistake would be closed" {
  PROC=$(mutant "$REPO/crasher-process.sh" crasher-process.sh -E '/GUARD:issue-title/s#== "fuzz\(crash\): "\*#== *#')
  red "never closed" sc_issue_with_other_title_left_alone
}
