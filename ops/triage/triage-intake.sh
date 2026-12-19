#!/bin/bash
# First-pass triage of open "intake (needs triage)" PRs in keyorixhq/fuzz-corpus.
# Level 1: reads GitHub, never pushes, never touches main, never merges. Writes a verdict file and
# sends one ntfy line. With POST=1 it also adds ONE comment to the PR (marker below).
# Env: ONLY=<pr number> (run a single PR, also merged/closed), FORCE=1 (ignore done-state),
#      CORPUS_REF/SRC_REF (validation on old cases: check out these refs instead of main),
#      POST=1, MAXRUN (default 2 PRs per run), DAILY_CAP (default 12 per 24h).
set -u
export PATH=/usr/local/go/bin:/usr/local/bin:$PATH
export HOME=${HOME:-/root}
BASE=${TRIAGE_BASE:-/mnt/data/triage}
T=$(cat "${TRIAGE_TOKEN_FILE:-/root/.config/triage/gh_token}") || exit 1
NTFY=$(cat "${TRIAGE_NTFY_FILE:-/root/.config/fuzz-lane/ntfy-url}" 2>/dev/null || true)
RUNNER=${RUNNER-bench@192.168.10.230}
POST=${POST:-0}; MAXRUN=${MAXRUN:-2}; DAILY_CAP=${DAILY_CAP:-12}; ONLY=${ONLY:-}; FORCE=${FORCE:-0}
OWNER=keyorixhq; FC=fuzz-corpus
MARK='<!-- triage-bot:v1 -->'
mkdir -p "$BASE"/{state,verdicts,work,repos,logs}
exec 9>"$BASE/lock"; flock -n 9 || exit 0
log(){ echo "$(date -u +%FT%TZ) $*" >> "$BASE/logs/triage.log"; }
api(){ curl -fsS -m 40 -H "Authorization: Bearer $T" -H "Accept: application/vnd.github+json" "$@"; }
gitx(){ git -c credential.helper= -c "http.https://github.com/.extraheader=AUTHORIZATION: basic $(printf 'x-access-token:%s' "$T" | base64 -w0)" "$@"; }
notify(){ [ -n "$NTFY" ] && curl -s -m 10 -H "Title: fuzz triage" -d "$1" "$NTFY" >/dev/null 2>&1; }
# verdict_prio <verdict text> -> "<ntfy priority> <tags>". Only a verdict that needs a person is loud; noise (oracle
# false positives, duplicates, flaky, fixed on main) is a quiet line, because the dispatcher or the registry handles it.
verdict_prio(){ case "$1" in
  live-bug*) echo "5 rotating_light" ;;
  needs-human*) echo "3 warning" ;;
  *) echo "2 white_check_mark" ;; esac; }
notify_verdict(){ # <verdict without the VERDICT: prefix> <message>
  [ -n "$NTFY" ] || return 0
  local pt; pt=$(verdict_prio "$1")
  curl -s -m 10 -H "Title: fuzz triage" -H "Priority: ${pt%% *}" -H "Tags: ${pt#* }" -d "$2" "$NTFY" >/dev/null 2>&1; }

notify_alert(){ [ -n "$NTFY" ] && curl -s -m 10 -H "Title: fuzz triage FAILING" -H "Priority: 4" -H "Tags: rotating_light" -d "$1" "$NTFY" >/dev/null 2>&1; }
MAXTRIES=${MAXTRIES:-3}   # a PR whose triage run fails is retried on the next runs, up to this many times, then marked done as before
. "$(dirname "${BASH_SOURCE[0]}")/lib-alert.sh"
cleanup_pr(){ # pr repo W
  git -C "$BASE/repos/$FC" worktree remove --force "$3/corpus" 2>/dev/null
  [ -n "$2" ] && git -C "$BASE/repos/$2" worktree remove --force "$3/src/$2" 2>/dev/null
  return 0; }

sync_repo(){ # name
  local d="$BASE/repos/$1"
  if [ -d "$d/.git" ]; then gitx -C "$d" fetch -q origin '+refs/heads/main:refs/remotes/origin/main' 2>>"$BASE/logs/git.err"
  else gitx clone -q "https://github.com/$OWNER/$1.git" "$d" 2>>"$BASE/logs/git.err"; fi
}

if [ -n "$ONLY" ]; then
  LIST=$(api "https://api.github.com/repos/$OWNER/$FC/pulls/$ONLY" | jq -r '"\(.number) \(.head.sha)"')
else
  LIST=$(api "https://api.github.com/repos/$OWNER/$FC/pulls?state=open&per_page=60" | jq -r '.[]|select(.title|startswith("intake (needs triage)"))|"\(.number) \(.head.sha)"')
fi
[ -z "$LIST" ] && exit 0

done_today=$(find "$BASE/state" -type f -mmin -1440 | wc -l)
ran=0
while read -r n sha; do
  [ -z "$n" ] && continue
  if [ "$FORCE" != 1 ] && [ -e "$BASE/state/$n-$sha" ]; then continue; fi
  [ "$ran" -ge "$MAXRUN" ] && break
  [ "$done_today" -ge "$DAILY_CAP" ] && { log "daily cap reached"; break; }
  W="$BASE/work/pr$n"; rm -rf "$W"; mkdir -p "$W/src"
  api "https://api.github.com/repos/$OWNER/$FC/pulls/$n" | jq -r '.body' > "$W/pr.md"
  api "https://api.github.com/repos/$OWNER/$FC/pulls/$n/files?per_page=100" | jq -r '.[].filename' > "$W/files.txt"
  sync_repo "$FC"
  git -C "$BASE/repos/$FC" worktree prune
  git -C "$BASE/repos/$FC" worktree add -q --detach "$W/corpus" "${CORPUS_REF:-origin/main}" 2>>"$BASE/logs/git.err"
  # the registry tool code lives here (corobix-private), not in the data repo: place it in the checkout so
  # corpus/registry/fz.py is the current tool whether or not fuzz-corpus still carries a copy
  TOOLS=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
  bash "$TOOLS/ops/overlay-tools.sh" "$TOOLS" "$W/corpus" >>"$BASE/logs/git.err" 2>&1 || log "overlay-tools failed for PR $n"
  # overlay the PR crasher directory onto the checkout (registry stays as at the ref)
  gitx -C "$BASE/repos/$FC" fetch -q origin "+pull/$n/head:refs/triage/pr$n" 2>>"$BASE/logs/git.err" && git -C "$W/corpus" checkout -q "refs/triage/pr$n" -- crashers 2>>"$BASE/logs/git.err"
  repo=$(grep -oE "github\.com/$OWNER/[A-Za-z0-9_.-]+" "$W/pr.md" | head -1 | awk -F/ '{print $3}')
  if [ -n "$repo" ]; then
    sync_repo "$repo" && git -C "$BASE/repos/$repo" worktree prune && git -C "$BASE/repos/$repo" worktree add -q --detach "$W/src/$repo" "${SRC_REF:-origin/main}" 2>>"$BASE/logs/git.err"
  fi
  # deterministic reproduction by the script (3 runs on the checked-out source), result goes to repro.txt
  rp=$(grep -m1 '^crashers/' "$W/files.txt"); : > "$W/repro.txt"
  pkg=$(grep -oE "github\.com/$OWNER/$repo/[A-Za-z0-9_./-]+" "$W/pr.md" | head -1 | sed "s#github.com/$OWNER/$repo/##")
  tgt=$(basename "$(dirname "${rp:-x/x}")"); nm=$(basename "${rp:-x}")
  safe=1; for v in "$repo" "$pkg" "$tgt" "$nm"; do [[ "$v" =~ ^[A-Za-z0-9_./-]+$ ]] || safe=0; done
  RD=/mnt/fztmp/triage/pr$n
  if [ "$safe" = 1 ] && [ -n "$rp" ] && [ -n "$repo" ] && [ -n "$pkg" ] && [ -f "$W/corpus/$rp" ] && [ -d "$W/src/$repo" ] && [ -n "$RUNNER" ] && ! ssh -o BatchMode=yes -o ConnectTimeout=10 "$RUNNER" true 2>/dev/null; then
    echo "reproducer not run: isolated runner $RUNNER unreachable (not falling back to running on this host)" >> "$W/repro.txt"
  elif [ "$safe" = 1 ] && [ -n "$rp" ] && [ -n "$repo" ] && [ -n "$pkg" ] && [ -f "$W/corpus/$rp" ] && [ -d "$W/src/$repo" ]; then
    mkdir -p "$W/src/$repo/$pkg/testdata/fuzz/$tgt" && cp "$W/corpus/$rp" "$W/src/$repo/$pkg/testdata/fuzz/$tgt/$nm"
    if [ -n "$RUNNER" ]; then
      ssh -o BatchMode=yes "$RUNNER" "rm -rf $RD && mkdir -p $RD" && tar -C "$W/src/$repo" --exclude=.git -cf - . | ssh -o BatchMode=yes "$RUNNER" "tar -C $RD -xf -"
    fi
    # the package may sit in a nested module (keyorix: migrate/ has its own go.mod and is not in go.work): run from the module root
    # of the package with GOWORK=off, as crasher-replay.sh does; otherwise `go test` fails at setup and nothing is reproduced
    mrel=.; d=$pkg; while [ "$d" != . ] && [ ! -f "$W/src/$repo/$d/go.mod" ]; do d=$(dirname "$d"); done
    [ -f "$W/src/$repo/$d/go.mod" ] && mrel=$d
    if [ "$mrel" = . ]; then mpkg="./$pkg"; genv=""; else mpkg="./${pkg#"$mrel"/}"; [ "$pkg" = "$mrel" ] && mpkg="."; genv="GOWORK=off "; fi
    for i in 1 2 3; do
      echo "== run $i: ${genv}go test -run ^$tgt\$/^$nm\$ $mpkg (module root $mrel)" >> "$W/repro.txt"
      if [ -n "$RUNNER" ]; then
        ssh -o BatchMode=yes "$RUNNER" ". /etc/profile.d/fz-egress.sh; . /etc/profile.d/fz-tmpdir.sh; export GOFLAGS=-buildvcs=false; cd $RD/$mrel && ${genv}timeout 600 go test -count=1 -run '^${tgt}\$/^${nm}\$' $mpkg" > "$W/repro-$i.log" 2>&1; echo "exit=$?" >> "$W/repro-$i.log"
      else
        ( cd "$W/src/$repo/$mrel" && env ${genv:+GOWORK=off} timeout 600 go test -count=1 -run "^${tgt}\$/^${nm}\$" "$mpkg" > "$W/repro-$i.log" 2>&1; echo "exit=$?" >> "$W/repro-$i.log" )
      fi
      { grep -nE -- '^(--- |=== |ok |FAIL|PASS|panic:|exit=)|LEAK|INVALID|SKIP|_test\.go:[0-9]+:' "$W/repro-$i.log" | cut -c1-300 | head -30; echo "(full log: repro-$i.log, $(wc -l < "$W/repro-$i.log") lines)"; } >> "$W/repro.txt"
    done
    [ -n "$RUNNER" ] && ssh -o BatchMode=yes "$RUNNER" "rm -rf $RD" 2>/dev/null
  else
    echo "reproducer not staged: rp='$rp' repo='${repo:-}' pkg='${pkg:-}'" >> "$W/repro.txt"
  fi
  cp "$BASE/prompt.md" "$W/prompt.md"
  log "PR #$n sha ${sha:0:8} repo=${repo:-third-party}: running claude"
  ( cd "$W" && env -u GH_TOKEN -u GITHUB_TOKEN timeout 1800 claude -p "$(cat prompt.md)" \
      --max-turns 60 \
      --allowedTools "Read" "Grep" "Glob" "Bash(cd:*)" "Bash(find:*)" "Bash(git log:*)" "Bash(git show:*)" "Bash(git diff:*)" "Bash(git -C:*)" "Bash(grep:*)" "Bash(ls:*)" "Bash(cat:*)" "Bash(head:*)" "Bash(wc:*)" "Bash(cp:*)" "Bash(mkdir:*)" "Bash(python3 corpus/registry/fz.py:*)" \
      --disallowedTools "WebFetch" "WebSearch" "Edit" "Write" \
      > out.md 2> err.log < /dev/null )
  rc=$?
  V="$BASE/verdicts/pr$n.md"
  { echo "# triage PR #$n (head ${sha:0:8}), $(date -u +%FT%TZ), exit $rc"; echo; cat "$W/out.md"; } > "$V"
  verdict=$(grep -m1 -E '^VERDICT:' "$W/out.md" | cut -c1-160)
  if [ "$rc" != 0 ] || [ -z "$verdict" ]; then
    reason=$(alert_reason "$rc" "$W/out.md" "$W/err.log"); triage_failed "$reason"
    mkdir -p "$BASE/fails"; nf=$(( $(cat "$BASE/fails/$n-$sha" 2>/dev/null || echo 0) + 1 )); echo "$nf" > "$BASE/fails/$n-$sha"
    log "PR #$n triage run failed (try $nf/$MAXTRIES): $reason"
    if [ "$nf" -lt "$MAXTRIES" ]; then cleanup_pr "$n" "$repo" "$W"; ran=$((ran+1)); continue; fi
  else
    triage_ok
  fi
  [ -z "$verdict" ] && verdict="VERDICT: needs-human (triage run produced no verdict, exit $rc)"
  notify_verdict "${verdict#VERDICT: }" "PR #$n: ${verdict#VERDICT: } -> https://github.com/$OWNER/$FC/pull/$n"
  if [ "$POST" = 1 ] && [ "$rc" = 0 ]; then
    body=$(printf '%s\n**Automated first-pass triage** (read-only; a human decides).\n\n%s\n' "$MARK" "$(cat "$W/out.md")")
    api -X POST "https://api.github.com/repos/$OWNER/$FC/issues/$n/comments" -d "$(jq -n --arg b "$body" '{body:$b}')" >/dev/null && log "PR #$n comment posted"
  fi
  touch "$BASE/state/$n-$sha"
  git -C "$BASE/repos/$FC" worktree remove --force "$W/corpus" 2>/dev/null
  [ -n "$repo" ] && git -C "$BASE/repos/$repo" worktree remove --force "$W/src/$repo" 2>/dev/null
  ran=$((ran+1)); done_today=$((done_today+1))
  log "PR #$n done: $verdict"
done <<< "$LIST"
