# shellcheck shell=bash
# lib-alert.sh: what the triage bot does when its own run fails (no verdict). Sourced by triage-intake.sh.
# Why: on 2026-12-18 the bot's Claude login expired; every run wrote "no verdict" to a log nobody reads and marked the PR done,
# so two intake PRs sat without a verdict for a day. Now: a failure streak, one loud ntfy line, and ONE issue that is
# commented (not duplicated) and closed when a run works again.
# Needs from the caller: BASE (state dir), T (token), api() (curl wrapper with auth), log(), notify_alert() (ntfy, priority 4).
# Env: ALERT_REPO (default keyorixhq/corobix-private), ALERT_STREAK_MIN (default 2 failures in a row).
ALERT_REPO=${ALERT_REPO:-keyorixhq/corobix-private}
ALERT_STREAK_MIN=${ALERT_STREAK_MIN:-2}
ALERT_TITLE="fz-orch: triage bot is failing"

# alert_reason <rc> <out.md> <err.log> -> one line, no secrets (only the first matching line, cut to 200 chars)
alert_reason() {
  local r
  r=$(cat "$2" "$3" 2>/dev/null | grep -m1 -iE 'authenticat|API Error|login|rate limit|usage limit|limit reached|overloaded|credit' | cut -c1-200)
  [ -n "$r" ] || r=$(head -c 200 "$2" 2>/dev/null | tr '\n' ' ' | sed 's/ *$//')
  [ -n "$r" ] || r="no output"
  echo "exit $1: $r"
}

alert_issue_number() { # number of the open alert issue, or empty
  api "https://api.github.com/repos/$ALERT_REPO/issues?state=open&per_page=100" 2>/dev/null \
    | jq -r --arg t "$ALERT_TITLE" '[.[]|select(.title==$t)|.number][0] // empty' 2>/dev/null
}
alert_comment() { api -X POST "https://api.github.com/repos/$ALERT_REPO/issues/$1/comments" -d "$(jq -n --arg b "$2" '{body:$b}')" >/dev/null 2>&1; }

# triage_failed <reason>: call once per failed run
triage_failed() {
  local s n body
  s=$(( $(cat "$BASE/fail-streak" 2>/dev/null || echo 0) + 1 )); echo "$s" > "$BASE/fail-streak"
  [ "$s" -ge "$ALERT_STREAK_MIN" ] || return 0
  if [ -z "$(find "$BASE/alert-ntfy" -mmin -360 2>/dev/null)" ]; then
    touch "$BASE/alert-ntfy"
    notify_alert "triage bot failed $s runs in a row: $1 (fix the cause, then FORCE=1 for PRs that were marked done)"
  fi
  body="The triage bot failed $s runs in a row (intake PRs get no verdict, and the dispatcher waits for one).

Last reason: \`$1\`

Usual cause: the Claude login on fz-orch expired. Fix: \`claude setup-token\` as user fz and put the token in ~/triage/env as CLAUDE_CODE_OAUTH_TOKEN. PRs that hit the try limit were marked done; re-run them with FORCE=1 ONLY=<pr>. This issue closes itself when a run works again."
  n=$(alert_issue_number)
  if [ -z "$n" ]; then
    api -X POST "https://api.github.com/repos/$ALERT_REPO/issues" -d "$(jq -n --arg t "$ALERT_TITLE" --arg b "$body" '{title:$t,body:$b}')" >/dev/null 2>&1 \
      && { touch "$BASE/alert-comment"; log "alert issue opened in $ALERT_REPO"; } || log "alert issue could not be opened in $ALERT_REPO (token rights?)"
  elif [ -z "$(find "$BASE/alert-comment" -mmin -1440 2>/dev/null)" ]; then
    touch "$BASE/alert-comment"; alert_comment "$n" "Still failing ($s runs in a row). Last reason: \`$1\`"
  fi
}

# triage_ok: call after a run that produced a verdict
triage_ok() {
  local s n
  s=$(cat "$BASE/fail-streak" 2>/dev/null || echo 0)
  rm -f "$BASE/fail-streak" "$BASE/alert-ntfy" "$BASE/alert-comment"
  [ "$s" -ge "$ALERT_STREAK_MIN" ] || return 0
  n=$(alert_issue_number)
  if [ -n "$n" ]; then
    alert_comment "$n" "Recovered: a triage run produced a verdict again."
    api -X PATCH "https://api.github.com/repos/$ALERT_REPO/issues/$n" -d '{"state":"closed","state_reason":"completed"}' >/dev/null 2>&1
  fi
  log "triage recovered after $s failed runs"
}
