#!/bin/bash
# Checks lib-alert.sh: streak, one ntfy per 6 h, ONE issue (opened once, then commented at most daily), closed on recovery.
# Fake api() and notify_alert(); no network.
here=$(cd "$(dirname "$0")" && pwd)
T0=$(mktemp -d); trap 'rm -rf "$T0"' EXIT
BASE=$T0; ALERT_REPO=o/r; export BASE ALERT_REPO
LOGF=$T0/calls; : > "$LOGF"
log(){ echo "log: $*" >> "$LOGF"; }
notify_alert(){ echo "ntfy: $1" >> "$LOGF"; }
OPEN=$T0/open-issue   # exists = an open alert issue #7
api(){
  local m=GET; [ "$1" = -X ] && { m=$2; shift 2; }
  local url=$1; shift
  echo "api: $m $url" >> "$LOGF"
  case "$m $url" in
    "GET "*"/issues?state=open"*) [ -e "$OPEN" ] && echo '[{"number":7,"title":"fz-orch: triage bot is failing"},{"number":8,"title":"other"}]' || echo '[{"number":8,"title":"other"}]' ;;
    "POST "*"/repos/o/r/issues") touch "$OPEN"; echo '{"number":7}' ;;
    *) echo '{}' ;;
  esac
}
. "$here/lib-alert.sh"
fail=0; ck(){ eval "$2" || { echo "FAIL: $1"; fail=1; }; }
cnt(){ grep -c -- "$1" "$LOGF"; }

printf 'Failed to authenticate: this login reached its time limit\n' > "$T0/out.md"; : > "$T0/err.log"
r=$(alert_reason 1 "$T0/out.md" "$T0/err.log")
ck "reason names the cause" '[ "${r#exit 1: Failed to authenticate}" != "$r" ]'
printf 'secret-free noise\n' > "$T0/out.md"; r=$(alert_reason 2 "$T0/out.md" "$T0/err.log"); ck "reason falls back to the first output" '[ "$r" = "exit 2: secret-free noise" ]'
: > "$T0/out.md"; r=$(alert_reason 3 "$T0/out.md" "$T0/err.log"); ck "reason says no output" '[ "$r" = "exit 3: no output" ]'

triage_failed "r1"
ck "one failure: no ntfy, no issue call" '[ "$(cnt "ntfy:")" = 0 ] && [ "$(cnt "POST")" = 0 ]'
triage_failed "r2"
ck "second failure: one ntfy" '[ "$(cnt "ntfy:")" = 1 ]'
ck "second failure: issue opened once" '[ "$(cnt "POST .*repos/o/r/issues$")" = 1 ]'
triage_failed "r3"
ck "third failure: no second ntfy within 6 h" '[ "$(cnt "ntfy:")" = 1 ]'
ck "third failure: no duplicate issue" '[ "$(cnt "POST .*repos/o/r/issues$")" = 1 ]'
ck "third failure: no comment within 24 h" '[ "$(cnt "issues/7/comments")" = 0 ]'
touch -t "$(date -d '2 days ago' +%Y%m%d%H%M 2>/dev/null || date -v-2d +%Y%m%d%H%M)" "$T0/alert-comment" "$T0/alert-ntfy"
triage_failed "r4"
ck "a day later: one comment on the same issue" '[ "$(cnt "POST .*issues/7/comments")" = 1 ] && [ "$(cnt "POST .*repos/o/r/issues$")" = 1 ]'
ck "a day later: ntfy repeats" '[ "$(cnt "ntfy:")" = 2 ]'
triage_ok
ck "recovery: comment and close" '[ "$(cnt "POST .*issues/7/comments")" = 2 ] && [ "$(cnt "PATCH .*issues/7")" = 1 ]'
ck "recovery: streak reset" '[ ! -e "$T0/fail-streak" ]'
triage_ok
ck "second ok does nothing more" '[ "$(cnt "PATCH .*issues/7")" = 1 ]'
rm -f "$OPEN"; : > "$LOGF"
triage_failed "x"; triage_ok
ck "a single failure that recovers touches no issue" '[ "$(cnt "api:")" = 0 ]'
[ $fail = 0 ] && echo "failure alert OK"; exit $fail
