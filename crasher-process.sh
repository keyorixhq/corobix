#!/usr/bin/env bash
# crasher-process.sh — second half of the crasher pipeline. crasher-pull.sh moves a crasher
# off the fuzz host into the Mac quarantine and writes a ledger line; this script takes every
# ledger "pulled-ok" crasher that has not been processed yet and:
#   1. replays it 3x on the replay host (a box with real Postgres and the code), on BOTH the
#      lane commit (what the fuzz rig built) and current main — crasher-replay.sh;
#   2. files it into a local clone of the PRIVATE keyorixhq/fuzz-corpus under
#      crashers/<project>/<module-pkg>/<Func>/<hash file>, on a branch;
#   3. opens a DRAFT pull request there whose body carries the two verdicts.
# It makes NO judgement: no KFZ record, no severity, no "real bug / false positive". That is the
# human (or a reviewed session) step; the PR title says "needs triage". What it does decide:
#   lane FAIL + main PASS  -> "fixed on main"          (still filed: the reproducer is evidence)
#   lane FAIL + main FAIL  -> "reproduces on main"     (needs triage)
#   a SKIP on either side  -> "UNVERIFIED (test skipped)", never "passes"
#
# Trust: like the puller it takes NO arguments naming a path, host or command. Hosts, worktrees and
# module paths come from the shipped config (CPR_CONF); crasher/target names are re-validated.
# Idempotent: ledger rows already in processed.tsv are skipped; a failure before the PR exists
# leaves the crasher unprocessed so the next run (or the health watchdog) retries it.
# SC2015: "A && B || C" below is "if A and B fail, report and return", intended.
# SC2016: the single-quoted temp-dir command is a script for the REMOTE shell on purpose.
# shellcheck disable=SC2015,SC2016
set -uo pipefail

# launchd starts jobs with PATH=/usr/bin:/bin:/usr/sbin:/sbin, where Homebrew's gh is not found.
# Found 2026-12-04: five crashers failed every run with "gh: command not found" AFTER their branch
# was already pushed, leaving 23 orphan crash-intake-* branches in fuzz-corpus (one per retry).
CPR_PATH_EXTRA=${CPR_PATH_EXTRA-/opt/homebrew/bin:/usr/local/bin}
[ -z "$CPR_PATH_EXTRA" ] || PATH="$CPR_PATH_EXTRA:$PATH" # GUARD:path-extra

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_STATE=${CP_STATE:-$HOME/.crasher-pull}
CP_QUARANTINE=${CP_QUARANTINE:-$HOME/crasher-quarantine}
CP_LEDGER=${CP_LEDGER:-$CP_STATE/ledger.tsv}
CPR_CONF=${CPR_CONF:-$SELF_DIR/deploy/mac/crasher-process.conf}
CPR_REPLAY_SCRIPT=${CPR_REPLAY_SCRIPT:-$SELF_DIR/scripts/crasher-replay.sh}
CPR_PROCESSED=${CPR_PROCESSED:-$CP_STATE/processed.tsv}
CPR_CORPUS=${CPR_CORPUS:-$CP_STATE/fuzz-corpus}
CPR_CORPUS_REMOTE=${CPR_CORPUS_REMOTE:-git@github.com:keyorixhq/fuzz-corpus.git}
CPR_PG_DSN_FILE=${CPR_PG_DSN_FILE:-}     # path ON the replay host, optional
CPR_SSH=${CPR_SSH:-ssh}
CPR_KEEPER=${CPR_KEEPER:-}   # runner-keeper.sh: when set, the keeper owns the replay host's lane/main checkouts (fz-runner mode)
CPR_GIT=${CPR_GIT:-git}
CPR_GH=${CPR_GH:-gh}
CPR_ISSUE_REPO=${CPR_ISSUE_REPO:-keyorixhq/fuzz-corpus}   # where the rig opens "fuzz(crash): <Func>" issues
CPR_MAX_PER_RUN=${CPR_MAX_PER_RUN:-20}
CPR_BASELINE_SECS=${CPR_BASELINE_SECS:-3600}   # first run only: ledger rows older than this are history, not work

plog() { echo "[$(date -u +%FT%TZ)] crasher-process: $*" >&2; }
ssh_to() { local dest="$1"; shift; "$CPR_SSH" -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=yes "$dest" "$@"; }

epoch_of() { date -u -j -f '%Y-%m-%dT%H:%M:%SZ' "$1" +%s 2>/dev/null || date -u -d "$1" +%s 2>/dev/null || echo 0; }

# First run on a machine (no processed.tsv yet): everything already in the ledger is history that was
# handled by hand or by an earlier tool. Without this the first run would replay and file the whole
# ledger (2026-12-03: 50 crashers, 47 already in the corpus). Rows older than CPR_BASELINE_SECS are
# marked "baseline"; a crasher pulled within the last hour is still real work and is processed.
baseline_if_first_run() {
  [ ! -e "$CPR_PROCESSED" ] || return 0
  local now ts host target hash status _tp n=0 e
  now=$(date -u +%s)
  : > "$CPR_PROCESSED" || return 1 # GUARD:baseline-once
  [ -f "$CP_LEDGER" ] || return 0
  while IFS=$'\t' read -r ts host target hash status _tp; do
    [ "$status" = "pulled-ok" ] || continue
    e=$(epoch_of "$ts")
    if [ "$e" -gt 0 ] && [ $((now - e)) -gt "$CPR_BASELINE_SECS" ]; then
      printf '%s\t%s\t%s\t%s\tbaseline\tbaseline\thistory at first run, not filed\n' "$(date -u +%FT%TZ)" "$host" "$target" "$hash" >> "$CPR_PROCESSED"; n=$((n+1))
    fi
  done < "$CP_LEDGER"
  plog "first run: baselined $n historic ledger row(s) as already handled (younger than $((CPR_BASELINE_SECS / 60)) min are still processed)"
}

processed_has() { [ -f "$CPR_PROCESSED" ] && awk -F'\t' -v h="$1" -v t="$2" -v x="$3" '$2==h && $3==t && $4==x {f=1} END{exit !f}' "$CPR_PROCESSED"; }

# input_file <dir>: the reproducer inside a quarantine dir: the 16-hex-named file, else the first
# regular file that starts with the Go fuzz header. meta.txt / logs are never chosen.
input_file() {
  local d="$1" f
  for f in "$d"/*; do
    [ -f "$f" ] || continue
    [[ "$(basename "$f")" =~ ^[0-9a-f]{16}$ ]] && { echo "$f"; return 0; }
  done
  for f in "$d"/*; do
    [ -f "$f" ] && head -n1 "$f" | grep -q '^go test fuzz v1' && { echo "$f"; return 0; }
  done
  return 1
}

# replay_both <dest> <lane_wt> <main_wt> <func> <file> -> sets LANE_LINE, MAIN_LINE (tab separated)
replay_both() {
  local dest="$1" lane="$2" mainwt="$3" fn="$4" file="$5" dsnfile="${6:-$CPR_PG_DSN_FILE}" proj="${7:-}" rd runpre=""
  rd=$(ssh_to "$dest" 'd=$(mktemp -d) && cat > "$d/input" && echo "$d"' < "$file") || return 1
  [[ "$rd" =~ ^/[A-Za-z0-9._/-]+$ ]] || { plog "replay host returned an unsafe temp dir — nothing run"; return 1; }
  local pre=""
  [ -z "$dsnfile" ] || pre="CR_PG_DSN_FILE=$dsnfile "
  # "reproduces on main" must mean the CURRENT main: refresh the replay host's main checkout first,
  # and fail closed (crasher stays unprocessed, retried) if that is not possible
  # Fetches the branch by name and checks out FETCH_HEAD: `fetch origin` + `origin/main` only moves if the clone has
  # a fetch refspec, and pve01's did not (origin/main sat 237 commits behind, 2026-12-04). The last test compares the
  # checked-out commit with the remote's own answer, so a ref that did not move fails closed instead of lying.
  if [ -n "$CPR_KEEPER" ]; then
    # fz-runner mode: the orchestrator's keeper puts lane (the commit the rig is fuzzing) and main (origin/main
    # right now) on the runner and fails closed the same way. The replay takes the tree lock shared, so a tree
    # swap never happens under a running test, and runs with the module proxy off (modules are pre-fetched).
    "$CPR_KEEPER" ensure-repo "$proj" >&2 \
      || { plog "runner keeper could not bring $proj lane/main up to date — will retry"; ssh_to "$dest" "rm -rf '$rd'" </dev/null; return 1; } # GUARD:refresh-main
    runpre='flock -s "$HOME/.fz-tree.lock" env GOPROXY=off '
  else
    ssh_to "$dest" "git -C '$mainwt' fetch -q origin main && git -C '$mainwt' checkout -q --detach FETCH_HEAD && [ \"\$(git -C '$mainwt' rev-parse HEAD)\" = \"\$(git -C '$mainwt' ls-remote origin refs/heads/main | cut -f1)\" ]" </dev/null \
      || { plog "cannot refresh the main checkout on the replay host — will retry"; ssh_to "$dest" "rm -rf '$rd'" </dev/null; return 1; } # GUARD:refresh-main
  fi
  LANE_LINE=$(ssh_to "$dest" "${pre}${runpre}bash -s -- '$lane' '$fn' '$rd/input'" < "$CPR_REPLAY_SCRIPT") || { ssh_to "$dest" "rm -rf '$rd'" </dev/null; return 1; }
  MAIN_LINE=$(ssh_to "$dest" "${pre}${runpre}bash -s -- '$mainwt' '$fn' '$rd/input'" < "$CPR_REPLAY_SCRIPT") || { ssh_to "$dest" "rm -rf '$rd'" </dev/null; return 1; }
  ssh_to "$dest" "rm -rf '$rd'" </dev/null || true
  [ -n "$LANE_LINE" ] && [ -n "$MAIN_LINE" ]
}

field() { printf '%s' "$1" | awk -F'\t' -v n="$2" '{print $n}'; }

# verdict_text <lane> <main>
verdict_text() {
  case "$1/$2" in
    SKIP/*|*/SKIP|ERROR/*|*/ERROR|NO_TARGET/*|*/NO_TARGET|NOT_GOFUZZ/*) echo "UNVERIFIED (test skipped, did not run, or target not found on one side)" ;;
    FAIL/PASS)  echo "fixed on main (fails on the lane commit, passes on main)" ;;
    FAIL/FAIL)  echo "reproduces on main (needs triage)" ;;
    FLAKY/*|*/FLAKY) echo "flaky (needs triage)" ;;
    PASS/*)     echo "does not reproduce on the lane commit (needs a look)" ;;
    *)          echo "unclassified (needs triage)" ;;
  esac
}

# crash_issue_for <func> -> prints the number of THE open crash issue for this target, else nothing.
# The rig keeps one open "fuzz(crash): <Func>" issue (label vcd-auto) per target and comments on repeats
# (fuzz-runner.sh report_crash_issue), so exactly one match is unambiguous; zero or several -> no link.
# REST only: gh's GraphQL path needs more than the Issues scope of the rig token.
crash_issue_for() {
  local fn="$1" nums n
  nums=$("$CPR_GH" api "repos/$CPR_ISSUE_REPO/issues?state=open&labels=vcd-auto&per_page=100" \
    --jq ".[] | select(.title == \"fuzz(crash): $fn\") | .number" 2>/dev/null) || return 0
  nums=$(printf '%s\n' "$nums" | grep -E '^[0-9]+$' || true)
  n=$(printf '%s' "$nums" | grep -c . || true)
  [ "$n" = 1 ] && printf '%s\n' "$nums"
  return 0
}

# close_linked_issues: an intake PR that links its crash issue ("Closes #N") closes it when MERGED (GitHub
# does that itself). Most intake PRs are closed WITHOUT merging (known upstream, false positive, fixed),
# and GitHub leaves the issue open then, so close it here, with a comment that names the PR.
# Only PRs this script wrote (title prefix) and only issues titled "fuzz(crash): ..." are touched.
close_linked_issues() {
  local rows pr body num info
  rows=$("$CPR_GH" api "repos/$CPR_ISSUE_REPO/pulls?state=closed&per_page=30" \
    --jq '.[] | select(.merged_at == null) | select(.title | startswith("intake (needs triage)")) | "\(.number)\t\(.body // "" | gsub("[\r\n]+"; " "))"' 2>/dev/null) || return 0
  while IFS=$'\t' read -r pr body; do
    [[ "$pr" =~ ^[0-9]+$ ]] || continue
    [[ "$body" =~ Closes\ \#([0-9]+) ]] || continue
    num=${BASH_REMATCH[1]}
    info=$("$CPR_GH" api "repos/$CPR_ISSUE_REPO/issues/$num" --jq '"\(.state)\t\(.title)"' 2>/dev/null) || continue
    [ "$(printf '%s' "$info" | cut -f1)" = open ] || continue
    [[ "$(printf '%s' "$info" | cut -f2)" == "fuzz(crash): "* ]] || continue # GUARD:issue-title
    "$CPR_GH" api -X POST "repos/$CPR_ISSUE_REPO/issues/$num/comments" \
      -f body="Closed together with intake PR #$pr (closed without merge)." >/dev/null 2>&1 || true
    if "$CPR_GH" api -X PATCH "repos/$CPR_ISSUE_REPO/issues/$num" -f state=closed -f state_reason=not_planned >/dev/null 2>&1; then
      plog "closed crash issue #$num together with intake PR #$pr"
    else
      plog "could not close crash issue #$num (intake PR #$pr) — will retry next run"
    fi
  done <<< "$rows"
  return 0
}

# file_pr <project> <module> <host> <func> <hash> <file> -> prints PR url; 0 on success
file_pr() {
  local project="$1" module="$2" host="$3" fn="$4" hash="$5" file="$6"
  local pkg lane_v main_v rel dirname branch short vt url body issue_no issue_note todo_tail
  pkg=$(field "$LANE_LINE" 3); [ "$pkg" != "-" ] || pkg=$(field "$MAIN_LINE" 3)
  [ "$pkg" != "-" ] || { plog "$fn/$hash: package unknown (target not found in either checkout) — not filed"; return 1; }
  lane_v=$(field "$LANE_LINE" 1); main_v=$(field "$MAIN_LINE" 1)
  dirname=$(printf '%s/%s' "$module" "$pkg" | sed 's#/#_#g')
  rel="crashers/$project/$dirname/$fn"
  short=${hash:0:12}
  branch="crash-intake-$(date -u +%Y%m%dT%H%M%SZ)-$short"
  vt=$(verdict_text "$lane_v" "$main_v")
  if [ ! -d "$CPR_CORPUS/.git" ]; then
    mkdir -p "$(dirname "$CPR_CORPUS")" && "$CPR_GIT" clone -q "$CPR_CORPUS_REMOTE" "$CPR_CORPUS" || { plog "cannot clone fuzz-corpus"; return 1; }
  fi
  ( cd "$CPR_CORPUS" || exit 1
    "$CPR_GIT" fetch -q origin main && "$CPR_GIT" checkout -q -B "$branch" origin/main || exit 1
    mkdir -p "$rel" && cp "$file" "$rel/$(basename "$file")" || exit 1
    "$CPR_GIT" add -- "$rel" && "$CPR_GIT" commit -q -s -m "crashers: $fn $short ($vt)" || exit 1
    "$CPR_GIT" push -q origin "$branch" || exit 1 ) || { plog "$fn/$hash: could not commit or push to fuzz-corpus"; return 1; }
  issue_no=$(crash_issue_for "$fn")
  issue_note=""; todo_tail=" Link the crash issue by hand (none or several open ones for this target)."
  if [ -n "$issue_no" ]; then # GUARD:issue-link
    issue_note=$'\n\nCloses #'"$issue_no"; todo_tail=" The crash issue closes when this PR is merged; if the PR is closed without merging, the crash issue is closed automatically within about 10 minutes."
  fi
  body=$(printf '%s\n' \
    "Automatic intake by crasher-process.sh. Nothing here is triaged: no KFZ record, severity or class.$issue_note" \
    "" \
    "- target: \`$fn\` ($module/$pkg)" \
    "- rig host: $host, reproducer \`$(basename "$file")\`" \
    "- lane commit (what the rig built): $lane_v $(field "$LANE_LINE" 2), skipped tests: $(field "$LANE_LINE" 4)" \
    "- current main: $main_v $(field "$MAIN_LINE" 2), skipped tests: $(field "$MAIN_LINE" 4)" \
    "- first failure line (main): \`$(field "$MAIN_LINE" 5)\`" \
    "" \
    "**Verdict: $vt.**" \
    "" \
    "To do (human): decide real bug / oracle false positive / not reachable, create or attach the KFZ record.$todo_tail")
  url=$("$CPR_GH" pr create -R keyorixhq/fuzz-corpus --draft --base main --head "$branch" \
        --title "intake (needs triage): $fn $short — $vt" --body "$body") || {
    plog "$fn/$hash: PR creation failed — removing the pushed branch so a retry does not leave one orphan per run"
    ( cd "$CPR_CORPUS" && "$CPR_GIT" push -q origin --delete "$branch" ) </dev/null >/dev/null 2>&1 || plog "$fn/$hash: could not delete branch $branch (remove by hand)" # GUARD:branch-cleanup
    return 1; }
  printf '%s\n' "$url"
}

process_one() { # <host> <target> <hash>
  local host="$1" target="$2" hash="$3" project dest lane mainwt module dsn dir file url
  while read -r chost cproject cdest clane cmain cmodule cdsn _; do
    case "$chost" in ''|'#'*) continue ;; esac
    [ "$chost" = "$host" ] && { project=$cproject; dest=$cdest; lane=$clane; mainwt=$cmain; module=$cmodule; dsn=${cdsn:-}; break; }
  done < "$CPR_CONF"
  [ -n "${project:-}" ] || { plog "$host $target/$hash: no replay config for this host — left unprocessed"; return 1; }
  dir="$CP_QUARANTINE/$host/$target/$hash"
  [ -d "$dir" ] || { plog "$host $target/$hash: not in quarantine — left unprocessed"; return 1; }
  file=$(input_file "$dir") || { plog "$host $target/$hash: no Go fuzz reproducer file inside — left unprocessed"; return 1; }
  replay_both "$dest" "$lane" "$mainwt" "$target" "$file" "${dsn:-}" "$project" || { plog "$host $target/$hash: replay failed (host down?) — will retry"; return 1; }
  # A committed seed that was harvested (name seed_*: Go itself names a failing input by hash) which
  # does not fail on either side is not a crasher: record it, open no PR. A seed that DOES fail still
  # goes through file_pr below, so the skip never hides a real failure.
  if [[ "$(basename "$file")" == seed_* ]] && [[ "$(field "$LANE_LINE" 1)" == PASS ]] && [[ "$(field "$MAIN_LINE" 1)" == PASS ]]; then # GUARD:seed-artifact
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$host" "$target" "$hash" PASS PASS "artifact:seed-only" >> "$CPR_PROCESSED"
    plog "$host $target/$hash: ARTIFACT (harvested seed $(basename "$file"), passes on lane and main) — no PR"
    return 0
  fi
  url=$(file_pr "$project" "$module" "$host" "$target" "$hash" "$file") || return 1
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$host" "$target" "$hash" "$(field "$LANE_LINE" 1)" "$(field "$MAIN_LINE" 1)" "$url" >> "$CPR_PROCESSED"
  plog "$host $target/$hash: filed $url (lane $(field "$LANE_LINE" 1), main $(field "$MAIN_LINE" 1))"
}

main() {
  [ $# -eq 0 ] || { echo "usage: $0   (no arguments: everything comes from the ledger and $CPR_CONF)" >&2; return 64; }
  [ -f "$CPR_CONF" ] || { plog "no config at $CPR_CONF"; return 1; }
  [ -f "$CP_LEDGER" ] || { plog "no ledger yet — nothing to do"; return 0; }
  local t
  for t in "$CPR_GIT" "$CPR_GH" "$CPR_SSH"; do
    command -v "$t" >/dev/null 2>&1 || { plog "required tool not found: $t (PATH=$PATH) — nothing processed, nothing pushed"; return 1; } # GUARD:preflight-tools
  done
  umask 077; mkdir -p "$CP_STATE" || return 1
  if ! mkdir "$CP_STATE/process.lock" 2>/dev/null; then
    if kill -0 "$(cat "$CP_STATE/process.lock/pid" 2>/dev/null)" 2>/dev/null; then plog "another run is active — skip"; return 0; fi
    rm -rf "$CP_STATE/process.lock"; mkdir "$CP_STATE/process.lock" || return 1
  fi
  echo $$ > "$CP_STATE/process.lock/pid"; trap 'rm -rf "$CP_STATE/process.lock"' EXIT
  local _ts host target hash status _tp n=0 done_n=0 failed=0
  baseline_if_first_run || { plog "cannot create $CPR_PROCESSED"; return 1; }
  plog "run start"
  while IFS=$'\t' read -r _ts host target hash status _tp <&3; do
    [ "$status" = "pulled-ok" ] || continue
    [[ "$host" =~ ^[a-z0-9][a-z0-9-]*$ ]] && [[ "$target" =~ ^Fuzz[A-Za-z0-9_]{0,80}$ ]] && [[ "$hash" =~ ^[0-9a-f]{8,64}$ ]] || { plog "ledger row with unsafe names ignored"; continue; }
    processed_has "$host" "$target" "$hash" && continue
    n=$((n+1)); [ "$n" -le "$CPR_MAX_PER_RUN" ] || { plog "more than $CPR_MAX_PER_RUN pending — rest next run"; break; }
    if process_one "$host" "$target" "$hash"; then done_n=$((done_n+1)); else failed=$((failed+1)); fi
  done 3< "$CP_LEDGER"
  close_linked_issues || true
  plog "run done: filed=$done_n failed=$failed"
  printf '%s\t%s\t%s\n' "$(date -u +%s)" "$done_n" "$failed" > "$CP_STATE/process.heartbeat"
  [ "$failed" -eq 0 ]
}

main "$@"
