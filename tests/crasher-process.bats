#!/usr/bin/env bats
# crasher-process.sh / crasher-health.sh: the controls hold. Shims for ssh/gh/curl, a local bare
# repo as fuzz-corpus; see helpers/crasher-process-lib.bash. The same scenarios are shown RED
# against control-less mutants in crasher-process-redproof.bats.

load helpers/crasher-process-lib

setup()    { cpr_setup; }
teardown() { cpr_teardown; }

holds() { "$@" || { echo "control failed: ${SC_WHY:-?}" >&3; echo "--- stderr"; cat "$T/err" 2>/dev/null; return 1; }; }

@test "lane FAIL + main PASS: draft PR 'fixed on main', reproducer filed under the module path, processed row written" { holds sc_fixed_on_main; }
@test "lane FAIL + main FAIL: 'reproduces on main (needs triage)', no claim of a fix" { holds sc_reproduces_on_main; }
@test "a skipped test is UNVERIFIED, never 'fixed' or 'passes'" { holds sc_skip_is_unverified; }
@test "second run files nothing again" { holds sc_second_run_idempotent; }
@test "replay host down: nothing filed, nothing marked done, retried when it is back" { holds sc_replay_host_down_retries; }
@test "PR creation fails: not marked processed (retried)" { holds sc_pr_failure_not_marked_done; }
@test "hostile ledger rows (path traversal, command substitution) are ignored" { holds sc_hostile_ledger_ignored; }
@test "no arguments are accepted" { holds sc_no_arguments_accepted; }
@test "a host with no replay config is left unprocessed" { holds sc_unknown_host_left_unprocessed; }
@test "a harvested seed_* input that passes on lane and main is an ARTIFACT: recorded, no PR" { holds sc_seed_passing_is_artifact; }
@test "a seed_* input that FAILS is still filed (the artifact skip never hides a failure)" { holds sc_seed_failing_still_filed; }
@test "a required tool (gh) missing: refuse the run, push nothing" { holds sc_missing_tool_pushes_nothing; }
@test "PR creation fails: the pushed branch is deleted again (no orphan per retry)" { holds sc_pr_failure_leaves_no_branch; }
@test "launchd's minimal PATH: gh is found through the script's own PATH additions" { holds sc_launchd_path_finds_gh; }
@test "the main checkout is refreshed on the replay host before the main replay" { holds sc_main_refreshed_before_replay; }
@test "main cannot be refreshed: fail closed, nothing filed, retried" { holds sc_stale_main_fails_closed; }
@test "the main checkout really moves to the remote's current commit, even without a fetch refspec" { holds sc_main_checkout_really_moves; }
@test "first run (no processed.tsv): historic ledger rows are baselined, not replayed or filed" { holds sc_first_run_baselines_history; }
@test "first run: a crasher pulled within the last hour is still processed" { holds sc_first_run_still_processes_recent; }
@test "baselining happens once: later unprocessed rows are work" { holds sc_baseline_only_once; }
@test "the intake PR links the single open crash issue with 'Closes #N'" { holds sc_pr_links_the_open_crash_issue; }
@test "several open crash issues for the target: no Closes line, human links by hand" { holds sc_pr_no_link_when_ambiguous; }
@test "no open crash issue: no Closes line" { holds sc_pr_no_link_when_no_issue; }
@test "an intake PR closed WITHOUT merge closes its linked crash issue (GitHub would not)" { holds sc_closed_unmerged_intake_pr_closes_issue; }
@test "only 'fuzz(crash): ...' issues are ever closed by the sweep" { holds sc_issue_with_other_title_left_alone; }
@test "an already closed issue is not touched again" { holds sc_already_closed_issue_left_alone; }
@test "a closed intake PR with no Closes line closes nothing" { holds sc_pr_without_link_closes_nothing; }
@test "health: fresh heartbeat is ok" { holds sc_health_ok; }
@test "health: stale heartbeat alerts (exit 1, push)" { holds sc_health_stale_alerts; }
@test "health: no heartbeat at all alerts" { holds sc_health_missing_heartbeat_alerts; }
@test "health: the same outage pushes once per window, not every hour" { holds sc_health_realert_throttled; }
@test "health: crashers left on a host alert" { holds sc_health_failed_crashers_alert; }
@test "health: pulled-but-unprocessed backlog alerts and re-runs the processing step with no arguments" { holds sc_health_backlog_alerts_and_retries; }
@test "health: a processed crasher is not a backlog" { holds sc_health_processed_backlog_clear; }
@test "schedule: the shipped health plist runs the watchdog at most hourly" {
  grep -q 'crasher-health.sh' "$REPO/deploy/mac/com.keyorix.crasher-health.plist"
  grep -Eq '<key>StartInterval</key><integer>(3600|[0-9]{1,3}|[1-2][0-9]{3}|3[0-5][0-9]{2})</integer>' "$REPO/deploy/mac/com.keyorix.crasher-health.plist"
  plutil -lint "$REPO/deploy/mac/com.keyorix.crasher-health.plist" || true
}
