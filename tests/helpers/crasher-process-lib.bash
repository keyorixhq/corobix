# Shared by tests/crasher-process.bats (the controls hold) and tests/crasher-process-redproof.bats
# (the same scenarios must FAIL against a copy of the script with one control removed).
# A scenario returns 0 when the control holds; on failure it sets SC_WHY and returns 1.
# No real host, GitHub or Postgres is involved: ssh and gh are shims, git talks to a local bare repo.

REPO="$(cd "${BATS_TEST_DIRNAME}/.." && pwd)"
PROC="${PROC:-$REPO/crasher-process.sh}"
HEALTH="${HEALTH:-$REPO/crasher-health.sh}"
PULLSH="${PULLSH:-$REPO/crasher-pull.sh}"
REPLAY="${REPLAY:-$REPO/scripts/crasher-replay.sh}"

need() { SC_WHY="$1"; shift; "$@"; }
not() { ! "$@"; }
HASH=0123456789abcdef

cpr_setup() {
  T="$(mktemp -d)"; export T HOME="$T/home"
  mkdir -p "$HOME" "$T/bin" "$T/rt"; cd "$T" || return 1
  export TMPDIR="$T/rt" GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
  export CP_STATE="$T/state" CP_QUARANTINE="$T/quar" CP_LEDGER="$T/state/ledger.tsv"
  export CPR_CONF="$T/process.conf" CPR_CORPUS="$T/corpus" CPR_CORPUS_REMOTE="$T/origin.git"
  export CPR_SSH="$T/bin/ssh" CPR_GH="$T/bin/gh" CPR_REPLAY_SCRIPT="$T/replay-stub.sh" CPR_PROCESSED="$T/state/processed.tsv"
  export CP_ON_NEW="" CH_NTFY_FILE="$T/ntfy-url" CH_CURL="$T/bin/curl" CH_PROCESS="$T/bin/process-stub"
  mkdir -p "$CP_STATE"
  printf 'rig-a\tkeyorix\treplayhost\t/wt/lane\t/wt/main\texample.com/mod\n' > "$CPR_CONF"
  echo 'echo replay-script-body' > "$CPR_REPLAY_SCRIPT"
  git init -q --bare -b main "$T/origin.git"
  git clone -q "$T/origin.git" "$T/seed" 2>/dev/null; ( cd "$T/seed" && echo hi > README && git add README && git commit -q -m init && git push -q origin HEAD:main )
  unset FAKE_REPLAY_DOWN FAKE_GH_FAIL FAKE_FETCH_FAIL
  export FAKE_LANE_LINE=$'FAIL\t3/3\tinternal/foo\t0\tfoo_test.go:12: boom' FAKE_MAIN_LINE=$'FAIL\t3/3\tinternal/foo\t0\tfoo_test.go:12: boom'
  cat > "$T/bin/ssh" <<'EOF'
#!/usr/bin/env bash
# fake replay host: swallows ssh options; runs the temp-dir and rm commands for real (under $TMPDIR),
# answers the replay command with the canned line for the lane or main worktree.
while [ $# -gt 0 ]; do case "$1" in -o|-J|-p|-i) shift 2 ;; -*) shift ;; *) shift; break ;; esac; done
cmd="$*"; echo "ssh $cmd" >> "$T/ssh.log"
[ -z "$FAKE_REPLAY_DOWN" ] || { echo "ssh: cannot connect" >&2; exit 255; }
case "$cmd" in
  *"git -C '/wt/main' fetch"*) [ -z "$FAKE_FETCH_FAIL" ] || exit 1 ;;
  *"bash -s -- '/wt/lane'"*) cat > /dev/null; printf '%s\n' "$FAKE_LANE_LINE" ;;
  *"bash -s -- '/wt/main'"*) cat > /dev/null; printf '%s\n' "$FAKE_MAIN_LINE" ;;
  *"bash -s -- '$T/wtreal'"*) cat > /dev/null; printf '%s\n' "$FAKE_MAIN_LINE" ;;
  *) sh -c "$cmd" ;;
esac
EOF
  cat > "$T/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "gh $*" >> "$T/gh.log"
[ -z "$FAKE_GH_FAIL" ] || exit 1
case "$*" in
  "api repos/"*"issues?state=open"*)  printf '%s\n' "${FAKE_OPEN_ISSUES:-}"; exit 0 ;;
  "api repos/"*"pulls?state=closed"*) printf '%b\n' "${FAKE_CLOSED_PRS:-}"; exit 0 ;;
  "api -X "*) exit 0 ;;
  "api repos/"*"/issues/"*)           printf '%b\n' "${FAKE_ISSUE_INFO:-}"; exit 0 ;;
esac
echo "https://github.com/keyorixhq/fuzz-corpus/pull/9999"
EOF
  cat > "$T/bin/curl" <<'EOF'
#!/usr/bin/env bash
echo "curl $*" >> "$T/curl.log"
EOF
  cat > "$T/bin/process-stub" <<'EOF'
#!/usr/bin/env bash
echo "process argc=$#" >> "$T/process.log"
EOF
  chmod +x "$T/bin/"*
  : > "$T/gh.log"; : > "$T/ssh.log"
}
cpr_teardown() { rm -rf "$T"; }

# fixtures
add_crasher() { # <target> <hash>  -> ledger row + quarantine dir
  local d="$CP_QUARANTINE/rig-a/$1/$2"; mkdir -p "$d"
  printf 'go test fuzz v1\n[]byte("x")\n' > "$d/$2"; echo "meta" > "$d/meta.txt"
  printf '%s\trig-a\t%s\t%s\tpulled-ok\t-\n' "$(date -u +%FT%TZ)" "$1" "$2" >> "$CP_LEDGER"
}
run_proc() { PROC_RC=0; "$PROC" "$@" > "$T/out" 2> "$T/err" || PROC_RC=$?; need "processor completed a run (precondition)" grep -q 'run done\|already\|nothing to do' "$T/err"; }
n_gh() { grep -c '^gh pr create' "$T/gh.log" 2>/dev/null || true; }
pr_title() { grep -o -- '--title [^-]*' "$T/gh.log" | head -n1; }
origin_has() { git --git-dir="$T/origin.git" ls-tree -r --name-only "$1" 2>/dev/null | grep -q -- "$2"; }
any_branch() { git --git-dir="$T/origin.git" for-each-ref --format='%(refname:short)' refs/heads | grep -v '^main$' | head -n1; }

add_seed_crasher() { # <target> <hash> <seedname> -> a harvested committed seed (no hash-named file)
  local d="$CP_QUARANTINE/rig-a/$1/$2"; mkdir -p "$d"
  printf 'go test fuzz v1\n[]byte("x")\n' > "$d/$3"
  printf '%s\trig-a\t%s\t%s\tpulled-ok\t-\n' "$(date -u +%FT%TZ)" "$1" "$2" >> "$CP_LEDGER"
}

# --- scenarios: processing ------------------------------------------------------------
sc_fixed_on_main() {
  add_crasher FuzzFoo $HASH
  export FAKE_MAIN_LINE=$'PASS\t0/3\tinternal/foo\t0\t-'
  run_proc
  need "exactly one PR opened" test "$(n_gh)" = 1 || return 1
  need "title says fixed on main" grep -q 'fixed on main' "$T/gh.log" || return 1
  need "PR is a draft" grep -q -- '--draft' "$T/gh.log" || return 1
  need "reproducer filed under crashers/<project>/<module_pkg>/<Func>/<file> on a pushed branch" origin_has "$(any_branch)" "crashers/keyorix/example.com_mod_internal_foo/FuzzFoo/$HASH" || return 1
  need "processed row written with PR url" grep -q 'pull/9999' "$CPR_PROCESSED" || return 1
  need "exit 0" test "$PROC_RC" = 0
}
sc_reproduces_on_main() {
  add_crasher FuzzFoo $HASH
  run_proc
  need "title says reproduces on main (needs triage)" grep -q 'reproduces on main' "$T/gh.log" || return 1
  need "no claim of a fix" not grep -q 'fixed on main' "$T/gh.log"
}
sc_skip_is_unverified() {
  add_crasher FuzzFoo $HASH
  export FAKE_MAIN_LINE=$'SKIP\t0/3\tinternal/foo\t3\t-'
  export FAKE_LANE_LINE=$'FAIL\t3/3\tinternal/foo\t0\tboom'
  run_proc
  need "a skipped test is UNVERIFIED" grep -q 'UNVERIFIED' "$T/gh.log" || return 1
  need "a skipped test is never reported as fixed" not grep -q 'fixed on main' "$T/gh.log"
}
sc_second_run_idempotent() {
  add_crasher FuzzFoo $HASH
  run_proc; run_proc
  need "one PR in total after two runs" test "$(n_gh)" = 1 || return 1
  need "one processed row" test "$(wc -l < "$CPR_PROCESSED" | tr -d ' ')" = 1
}
sc_replay_host_down_retries() {
  add_crasher FuzzFoo $HASH
  FAKE_REPLAY_DOWN=1 run_proc
  need "no PR while the replay host is down" test "$(n_gh)" = 0 || return 1
  need "no processed row, so it is retried" not test -s "$CPR_PROCESSED" || return 1
  need "non-zero exit" test "$PROC_RC" != 0 || return 1
  unset FAKE_REPLAY_DOWN; run_proc
  need "retry files it" test "$(n_gh)" = 1
}
sc_pr_failure_not_marked_done() {
  add_crasher FuzzFoo $HASH
  FAKE_GH_FAIL=1 run_proc
  need "PR creation failed: not marked processed" not test -s "$CPR_PROCESSED" || return 1
  need "non-zero exit" test "$PROC_RC" != 0
}
sc_hostile_ledger_ignored() {
  # rows whose names would break out of a path or a remote command, WITH a matching quarantine dir
  # so that only the name validation (not a missing dir) can keep them out of the ssh command line
  local evil="FuzzFoo'; touch PWNED #" d
  d="$CP_QUARANTINE/rig-a/$evil/$HASH"; mkdir -p "$d"; printf 'go test fuzz v1\n[]byte("x")\n' > "$d/$HASH"
  printf '%s\trig-a\t%s\t%s\tpulled-ok\t-\n' "$(date -u +%FT%TZ)" "$evil" "$HASH" >> "$CP_LEDGER"
  printf '%s\trig-a\tFuzzFoo\t%s\tpulled-ok\t-\n' "$(date -u +%FT%TZ)" '$(touch PWNED)' >> "$CP_LEDGER"
  run_proc
  need "no PR for hostile rows" test "$(n_gh)" = 0 || return 1
  need "hostile name never reached a replay command line" not grep -q 'PWNED' "$T/ssh.log" || return 1
  need "nothing executed from a ledger field" not test -e "$T/PWNED"
}
sc_no_arguments_accepted() {
  PROC_RC=0; "$PROC" --host evil > "$T/out" 2> "$T/err" || PROC_RC=$?
  need "arguments are refused (64)" test "$PROC_RC" = 64 || return 1
  need "nothing ran on the replay host" not test -s "$T/ssh.log"
}
sc_unknown_host_left_unprocessed() {
  add_crasher FuzzFoo $HASH
  : > "$CPR_CONF"
  run_proc
  need "no config for the host: no PR, not marked done" test "$(n_gh)" = 0 || return 1
  need "not marked done" not test -s "$CPR_PROCESSED"
}

# --- scenarios: health watchdog --------------------------------------------------------------
hb() { printf '%s\t2\t%s\t%s\n' "$1" "${2:-0}" "${3:-0}" > "$CP_STATE/heartbeat"; }
NOW=1800000000
run_health() { HEALTH_RC=0; CH_NOW=$NOW "$HEALTH" > "$T/out" 2> "$T/err" || HEALTH_RC=$?; }
sc_health_ok() {
  hb $((NOW - 300)); run_health
  need "exit 0" test "$HEALTH_RC" = 0 || return 1
  need "says ok" grep -q '^ok' "$T/out" || return 1
  need "no push" not test -s "$T/curl.log"
}
sc_health_stale_alerts() {
  echo 'https://ntfy.example/topic-x' > "$CH_NTFY_FILE"
  hb $((NOW - 4000)); run_health
  need "exit 1" test "$HEALTH_RC" = 1 || return 1
  need "says puller stopped" grep -q 'puller stopped' "$T/out" || return 1
  need "push sent" grep -q 'ntfy.example' "$T/curl.log"
}
sc_health_missing_heartbeat_alerts() {
  run_health
  need "exit 1" test "$HEALTH_RC" = 1 || return 1
  need "says never completed" grep -q 'never completed' "$T/out"
}
sc_health_realert_throttled() {
  echo 'https://ntfy.example/topic-x' > "$CH_NTFY_FILE"
  hb $((NOW - 4000)); run_health; run_health
  need "one push for two identical hourly runs" test "$(grep -c ntfy.example "$T/curl.log")" = 1
}
sc_health_failed_crashers_alert() {
  hb $((NOW - 100)) 1 2; run_health
  need "exit 1" test "$HEALTH_RC" = 1 || return 1
  need "mentions crashers left on a host" grep -q 'left or failed' "$T/out"
}
epoch_of() { date -u -j -f '%Y-%m-%dT%H:%M:%SZ' "$1" +%s 2>/dev/null || date -u -d "$1" +%s; }
sc_health_backlog_alerts_and_retries() {
  printf '2027-01-15T07:00:00Z\trig-a\tFuzzFoo\t%s\tpulled-ok\t-\n' "$HASH" > "$CP_LEDGER"
  NOW=$(epoch_of 2027-01-15T12:00:00Z); hb $((NOW - 100)); run_health
  need "exit 1" test "$HEALTH_RC" = 1 || return 1
  need "says not processed" grep -q 'not processed' "$T/out" || return 1
  need "processing step re-run once with no arguments" grep -qx 'process argc=0' "$T/process.log"
}
sc_health_processed_backlog_clear() {
  printf '2027-01-15T07:00:00Z\trig-a\tFuzzFoo\t%s\tpulled-ok\t-\n' "$HASH" > "$CP_LEDGER"
  printf '2027-01-15T08:00:00Z\trig-a\tFuzzFoo\t%s\tFAIL\tFAIL\turl\n' "$HASH" > "$CPR_PROCESSED"
  NOW=$(epoch_of 2027-01-15T12:00:00Z); hb $((NOW - 100)); run_health
  need "a processed crasher is not a backlog" test "$HEALTH_RC" = 0
}

sc_main_refreshed_before_replay() {
  add_crasher FuzzFoo $HASH
  run_proc
  local f r; f=$(grep -n "git -C '/wt/main' fetch" "$T/ssh.log" | head -n1 | cut -d: -f1); r=$(grep -n "bash -s -- '/wt/main'" "$T/ssh.log" | head -n1 | cut -d: -f1)
  need "main checkout refreshed on the replay host" test -n "$f" || return 1
  need "refresh happens before the main replay" test "$f" -lt "$r"
}
sc_stale_main_fails_closed() {
  add_crasher FuzzFoo $HASH
  FAKE_FETCH_FAIL=1 run_proc
  need "main could not be refreshed: nothing filed" test "$(n_gh)" = 0 || return 1
  need "not marked processed (retried)" not test -s "$CPR_PROCESSED"
}

age_row() { # <target> <hash> <ts>: ledger row with an explicit time
  local d="$CP_QUARANTINE/rig-a/$1/$2"; mkdir -p "$d"; printf 'go test fuzz v1\n[]byte("x")\n' > "$d/$2"
  printf '%s\trig-a\t%s\t%s\tpulled-ok\t-\n' "$3" "$1" "$2" >> "$CP_LEDGER"
}
sc_first_run_baselines_history() {
  rm -f "$CPR_PROCESSED"
  age_row FuzzOld 0000000000000001 2020-01-01T00:00:00Z
  age_row FuzzOlder 0000000000000002 2020-01-02T00:00:00Z
  run_proc
  need "no PR for historic rows on a first run" test "$(n_gh)" = 0 || return 1
  need "processed.tsv created with both rows baselined" test "$(grep -c baseline "$CPR_PROCESSED")" = 2 || return 1
  need "no replay was run" not grep -q "bash -s" "$T/ssh.log" || return 1
  need "says so in the log" grep -q 'baselined 2' "$T/err"
}
sc_first_run_still_processes_recent() {
  rm -f "$CPR_PROCESSED"
  age_row FuzzOld 0000000000000001 2020-01-01T00:00:00Z
  age_row FuzzNew 0000000000000003 "$(date -u +%FT%TZ)"
  run_proc
  need "the recent crasher is filed" test "$(n_gh)" = 1 || return 1
  need "the PR is for the recent one" grep -q 'FuzzNew' "$T/gh.log" || return 1
  need "the old one is only baselined" grep -q 'FuzzOld.*baseline\|baseline.*FuzzOld' "$CPR_PROCESSED"
}
sc_baseline_only_once() {
  rm -f "$CPR_PROCESSED"
  age_row FuzzOld 0000000000000001 2020-01-01T00:00:00Z
  run_proc
  age_row FuzzLate 0000000000000004 2020-01-03T00:00:00Z   # old timestamp, but added AFTER the first run
  run_proc
  need "after the first run an unprocessed row is work, however old its timestamp" test "$(n_gh)" = 1 || return 1
  need "and it is the late one" grep -q 'FuzzLate' "$T/gh.log"
}
sc_seed_passing_is_artifact() {
  add_seed_crasher FuzzFoo $HASH seed_mixed_program
  export FAKE_LANE_LINE=$'PASS\t0/3\tinternal/foo\t0\t-' FAKE_MAIN_LINE=$'PASS\t0/3\tinternal/foo\t0\t-'
  run_proc
  need "no PR for a passing harvested seed" test "$(n_gh)" = 0 || return 1
  need "no branch pushed" test -z "$(any_branch)" || return 1
  need "recorded as processed with an artifact marker" grep -q 'artifact:seed-only' "$CPR_PROCESSED" || return 1
  need "second run does not reprocess it" test "$(grep -c "$HASH" "$CPR_PROCESSED")" = 1
}
sc_seed_failing_still_filed() {
  add_seed_crasher FuzzFoo $HASH seed_mixed_program
  run_proc
  need "a failing seed is NOT skipped: PR opened" test "$(n_gh)" = 1
}

sc_missing_tool_pushes_nothing() {
  add_crasher FuzzFoo $HASH
  PROC_RC=0; CPR_GH="$T/bin/no-such-gh" "$PROC" > "$T/out" 2> "$T/err" || PROC_RC=$?
  need "run refused with a non-zero exit" test "$PROC_RC" != 0 || return 1
  need "nothing pushed to the corpus" test -z "$(any_branch)" || return 1
  need "says which tool is missing" grep -q 'required tool not found' "$T/err" || return 1
  need "not marked processed" not test -s "$CPR_PROCESSED"
}
sc_pr_failure_leaves_no_branch() {
  add_crasher FuzzFoo $HASH
  FAKE_GH_FAIL=1 run_proc
  need "a branch was pushed before the PR step (precondition: the shim saw the PR attempt)" grep -q '^gh pr create' "$T/gh.log" || return 1
  need "the pushed branch is removed again, so retries cannot pile up orphans" test -z "$(any_branch)"
}
sc_launchd_path_finds_gh() {
  # launchd PATH has no Homebrew: gh lives only in an extra dir that the script must add itself
  mkdir -p "$T/extra"; cp "$T/bin/gh" "$T/extra/gh"
  add_crasher FuzzFoo $HASH
  PROC_RC=0; env -u CPR_GH PATH=/usr/bin:/bin CPR_PATH_EXTRA="$T/extra" "$PROC" > "$T/out" 2> "$T/err" || PROC_RC=$?
  need "gh found through the added PATH, PR opened" test "$(n_gh)" = 1 || return 1
  need "exit 0" test "$PROC_RC" = 0
}

# The refresh must MOVE the main checkout, not just run a fetch. Real git, no mocks: a clone without the
# fetch refspec (pve01's state on 2026-12-04, where `fetch origin` left origin/main 237 commits behind),
# and a newer commit on the remote. The ssh shim runs the refresh command for real because the worktree
# path is not /wt/main.
sc_main_checkout_really_moves() {
  git clone -q "$T/origin.git" "$T/wtreal" 2>/dev/null
  git -C "$T/wtreal" config --unset-all remote.origin.fetch
  ( cd "$T/seed" && echo newer > NEWER && git add NEWER && git commit -q -m newer && git push -q origin HEAD:main )
  local want; want=$(git --git-dir="$T/origin.git" rev-parse main)
  printf 'rig-a\tkeyorix\treplayhost\t/wt/lane\t%s\texample.com/mod\n' "$T/wtreal" > "$CPR_CONF"
  add_crasher FuzzFoo $HASH
  run_proc
  need "a refspec-less clone: the main checkout is the remote's current commit" test "$(git -C "$T/wtreal" rev-parse HEAD)" = "$want" || return 1
  need "the crasher was filed against that main" test "$(n_gh)" = 1
}

# --- scenarios: the crash issue follows its intake PR ----------------------------------
n_patch() { grep -c '^gh api -X PATCH .*issues/' "$T/gh.log" 2>/dev/null || true; }
sc_pr_links_the_open_crash_issue() {
  add_crasher FuzzFoo $HASH
  export FAKE_OPEN_ISSUES=275
  run_proc
  need "one PR opened" test "$(n_gh)" = 1 || return 1
  need "PR body carries 'Closes #275'" grep -q '^Closes #275$' "$T/gh.log" || return 1
  need "PR body says the issue closes with the PR" grep -q 'crash issue closes when this PR is merged' "$T/gh.log"
}
sc_pr_no_link_when_ambiguous() {
  add_crasher FuzzFoo $HASH
  export FAKE_OPEN_ISSUES=$'275\n281'
  run_proc
  need "one PR opened" test "$(n_gh)" = 1 || return 1
  need "two open crash issues: no 'Closes' line (we cannot know which one)" not grep -q 'Closes #' "$T/gh.log" || return 1
  need "the human is told to link by hand" grep -q 'Link the crash issue by hand' "$T/gh.log"
}
sc_pr_no_link_when_no_issue() {
  add_crasher FuzzFoo $HASH
  export FAKE_OPEN_ISSUES=""
  run_proc
  need "one PR opened" test "$(n_gh)" = 1 || return 1
  need "no open crash issue: no 'Closes' line" not grep -q 'Closes #' "$T/gh.log"
}
sc_closed_unmerged_intake_pr_closes_issue() {
  add_crasher FuzzFoo $HASH
  export FAKE_CLOSED_PRS=$'276\tAutomatic intake. Closes #275 - target FuzzFoo'
  export FAKE_ISSUE_INFO=$'open\tfuzz(crash): FuzzFoo'
  run_proc
  need "the linked open crash issue is closed (PATCH state=closed)" grep -q '^gh api -X PATCH repos/.*issues/275 .*state=closed' "$T/gh.log" || return 1
  need "a comment names the PR" grep -q 'Closed together with intake PR #276' "$T/gh.log"
}
sc_issue_with_other_title_left_alone() {
  add_crasher FuzzFoo $HASH
  export FAKE_CLOSED_PRS=$'276\tAutomatic intake. Closes #275 - target FuzzFoo'
  export FAKE_ISSUE_INFO=$'open\tsome human-written issue'
  run_proc
  need "an issue that is not a 'fuzz(crash): ...' issue is never closed" test "$(n_patch)" = 0
}
sc_already_closed_issue_left_alone() {
  add_crasher FuzzFoo $HASH
  export FAKE_CLOSED_PRS=$'276\tAutomatic intake. Closes #275 - target FuzzFoo'
  export FAKE_ISSUE_INFO=$'closed\tfuzz(crash): FuzzFoo'
  run_proc
  need "an already closed issue is not touched again" test "$(n_patch)" = 0
}
sc_pr_without_link_closes_nothing() {
  add_crasher FuzzFoo $HASH
  export FAKE_CLOSED_PRS=$'276\tAutomatic intake. No link here.'
  export FAKE_ISSUE_INFO=$'open\tfuzz(crash): FuzzFoo'
  run_proc
  need "a closed intake PR without a 'Closes #N' line closes nothing" test "$(n_patch)" = 0
}
