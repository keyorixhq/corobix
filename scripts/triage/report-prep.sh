#!/bin/bash
# Stage 2: report preparation for triaged intake PRs whose verdict is live-bug (or duplicate).
# Drafts only. Never files an issue, never opens a PR upstream, never contacts anyone.
# First-party module (github.com/keyorixhq/*): no upstream report, writes a one-line internal-fix note.
# Third-party module: gathers public upstream facts through the GitHub API (read only), then runs
# headless claude (read-only, no network) to choose the route and write the draft.
# Env: ONLY=<pr number>, FORCE=1, POST=1 (comment on the intake PR), MAXRUN (default 2).
set -u
export PATH=/usr/local/go/bin:/usr/local/bin:$PATH
export HOME=${HOME:-/root}
BASE=${TRIAGE_BASE:-/mnt/data/triage}
T=$(cat "${TRIAGE_TOKEN_FILE:-/root/.config/triage/gh_token}") || exit 1
NTFY=$(cat "${TRIAGE_NTFY_FILE:-/root/.config/fuzz-lane/ntfy-url}" 2>/dev/null || true)
POST=${POST:-0}; MAXRUN=${MAXRUN:-2}; ONLY=${ONLY:-}; FORCE=${FORCE:-0}
OWNER=keyorixhq; FC=fuzz-corpus
MARK='<!-- report-prep:v1 -->'
mkdir -p "$BASE"/{state,reports,work,logs}
exec 8>"$BASE/lock-report"; flock -n 8 || exit 0
log(){ echo "$(date -u +%FT%TZ) report-prep $*" >> "$BASE/logs/triage.log"; }
api(){ curl -fsS -m 40 -H "Authorization: Bearer $T" -H "Accept: application/vnd.github+json" "$@"; }
notify(){ [ -n "$NTFY" ] && curl -s -m 10 -H "Title: fuzz report-prep" -d "$1" "$NTFY" >/dev/null 2>&1; }
raw(){ api -H "Accept: application/vnd.github.raw+json" "$1" 2>/dev/null | head -c "${2:-6000}"; }

ran=0
for v in "$BASE"/verdicts/pr*.md; do
  [ -e "$v" ] || continue
  n=$(basename "$v" .md); n=${n#pr}
  [ -n "$ONLY" ] && [ "$ONLY" != "$n" ] && continue
  verdict=$(grep -m1 -E '^VERDICT:' "$v" | sed 's/^VERDICT: *//')
  case "$verdict" in live-bug*|duplicate*|false-positive-oracle*|needs-human*) ;; *) continue;; esac
  if [ "$FORCE" != 1 ] && [ -e "$BASE/state/report-$n" ]; then continue; fi
  [ "$ran" -ge "$MAXRUN" ] && break
  W="$BASE/work/rep$n"; rm -rf "$W"; mkdir -p "$W"
  cp "$v" "$W/verdict.md"
  prmd="$BASE/work/pr$n/pr.md"
  [ -f "$prmd" ] && cp "$prmd" "$W/pr.md" || api "https://api.github.com/repos/$OWNER/$FC/pulls/$n" | jq -r .body > "$W/pr.md"
  mod=$(grep -m1 -oE '\(github\.com/[^) ]+\)' "$W/pr.md" | tr -d '()')
  R="$BASE/reports/pr$n.md"
  harness=0; case "$mod" in */fuzz/thirdparty/*|*/internal/thirdpartyfuzz/*) harness=1;; esac
  case "$verdict" in false-positive-oracle*|needs-human*) [ "$harness" = 1 ] || { touch "$BASE/state/report-$n"; continue; };; esac
  if [ -z "$mod" ]; then
    printf '# report-prep PR #%s\n\nROUTE: hold (module not found in the PR body)\n' "$n" > "$R"; notify "report PR #$n: hold, module unknown"; touch "$BASE/state/report-$n"; continue
  fi
  # registry record (if the verdict names one) decides module and scope; harness packages under fuzz/thirdparty are ours
  kfz=$(grep -m1 -oE 'KFZ-2026-[0-9]+' "$W/verdict.md"); : > "$W/record.json"
  if [ -n "$kfz" ]; then
    git -C "$BASE/repos/$FC" fetch -q origin main 2>/dev/null
    git -C "$BASE/repos/$FC" show "origin/main:registry/findings/$kfz.json" > "$W/record.json" 2>/dev/null
    rmod=$(jq -r '.module // empty' "$W/record.json" 2>/dev/null); rscope=$(jq -r '.scope // empty' "$W/record.json" 2>/dev/null)
    [ -n "$rmod" ] && mod="$rmod"
    [ "$rscope" = "first-party" ] && mod="github.com/$OWNER/${mod#github.com/$OWNER/}"
  fi
  : > "$W/verify.md"
  case "$mod" in */fuzz/thirdparty/*|*/internal/thirdpartyfuzz/*)
      um=$("$BASE/upstream-verify.sh" "$n" "$W/verify.md" 2>>"$BASE/logs/git.err" | sed -n 's/^MODULE=//p')
      if [ -z "$um" ]; then
        printf '# report-prep PR #%s\n\nROUTE: hold (harness package %s: no third-party module found or the isolated runner was unavailable)\n\n%s\n' "$n" "$mod" "$(cat "$W/verify.md" 2>/dev/null)" > "$R"
        notify "report PR #$n: hold, upstream module unknown"; touch "$BASE/state/report-$n"; ran=$((ran+1)); continue; fi
      mod=$um;;
  esac
  own=$(echo "$mod" | awk -F/ '{print $2}'); rn=$(echo "$mod" | awk -F/ '{print $3}')
  if [ "$own" = "$OWNER" ]; then
    printf '# report-prep PR #%s\n\nROUTE: internal-fix (first-party module %s)\n\nNo upstream report. Next: fix in our repository with a regression test; see verdict.md for the evidence.\n\n---\n\n%s\n' "$n" "$mod" "$(cat "$W/verdict.md")" > "$R"
    notify "report PR #$n: internal fix (first-party $rn), no upstream report"
    touch "$BASE/state/report-$n"; ran=$((ran+1)); log "PR #$n internal-fix"; continue
  fi
  # third-party: public facts about the upstream repository (read only)
  U="$W/upstream.md"; : > "$U"
  {
    echo "# upstream facts for $own/$rn (module $mod)"
    api "https://api.github.com/repos/$own/$rn" | jq -r '"default_branch: \(.default_branch)\narchived: \(.archived)\nlicense: \(.license.spdx_id // "none")\nhas_issues: \(.has_issues)\nsecurity_policy_enabled: \(.security_and_analysis.secret_scanning.status // "n/a")\npushed_at: \(.pushed_at)"' 2>&1 | head -10
    echo "latest_release: $(api "https://api.github.com/repos/$own/$rn/releases/latest" 2>/dev/null | jq -r '.tag_name // "none"')"
    echo "latest_tag: $(api "https://api.github.com/repos/$own/$rn/tags?per_page=1" 2>/dev/null | jq -r '.[0].name // "none"')"
    for f in SECURITY.md .github/SECURITY.md CONTRIBUTING.md .github/CONTRIBUTING.md; do
      c=$(raw "https://api.github.com/repos/$own/$rn/contents/$f" 4000); [ -n "$c" ] && { echo; echo "## $f (first 4000 bytes)"; echo "$c"; }
    done
    echo; echo "## issue templates"
    api "https://api.github.com/repos/$own/$rn/contents/.github/ISSUE_TEMPLATE" 2>/dev/null | jq -r '.[]?.name' | head -10
    t=$(api "https://api.github.com/repos/$own/$rn/contents/.github/ISSUE_TEMPLATE" 2>/dev/null | jq -r '[.[]?|select(.name|test("bug";"i"))][0].path // empty')
    [ -n "$t" ] && { echo "## $t"; raw "https://api.github.com/repos/$own/$rn/contents/$t" 3000; }
    echo; echo "## possible duplicates (issues and PRs, open and closed)"
    kw=$(grep -m1 '^Target:' "$W/verdict.md" | grep -oE 'Fuzz[A-Za-z0-9]+' | head -1)
    for q in $(grep -m3 -iE '^(Evidence|- )' "$W/verdict.md" | grep -oE '`[A-Za-z_./]+`' | tr -d '`' | head -3); do
      echo "-- query: $q"
      api -G "https://api.github.com/search/issues" --data-urlencode "q=repo:$own/$rn is:issue $q" --data-urlencode "per_page=5" 2>/dev/null | jq -r '.items[]?|"\(.number) \(.state) \(.pull_request|if . then "PR" else "issue" end) \(.user.login): \(.title[0:100]) \(.html_url)"'
    done
    echo "-- our own earlier contributions (author aibeshkov)"
    api -G "https://api.github.com/search/issues" --data-urlencode "q=repo:$own/$rn is:pull-request author:aibeshkov" --data-urlencode "per_page=10" 2>/dev/null | jq -r '.items[]?|"\(.number) \(.state) \(.title[0:100]) \(.html_url)"'
  } >> "$U" 2>&1
  cp "$BASE/prompt-report.md" "$W/prompt.md"
  [ -s "$W/verify.md" ] || rm -f "$W/verify.md"
  [ -s "$W/record.json" ] || rm -f "$W/record.json"
  log "PR #$n third-party $own/$rn: running claude"
  ( cd "$W" && env -u GH_TOKEN -u GITHUB_TOKEN timeout 1200 claude -p "$(cat prompt.md)" --max-turns 30 \
      --allowedTools "Read" "Grep" "Glob" \
      --disallowedTools "WebFetch" "WebSearch" "Edit" "Write" "Bash" > out.md 2> err.log < /dev/null )
  rc=$?
  { echo "# report-prep PR #$n ($mod), $(date -u +%FT%TZ), exit $rc"; echo; cat "$W/out.md"; [ -s "$W/verify.md" ] && { echo; cat "$W/verify.md"; }; } > "$R"
  route=$(grep -m1 -E '^ROUTE:' "$W/out.md" | cut -c1-160); [ -z "$route" ] && route="ROUTE: hold (no route produced, exit $rc)"
  hold=""; echo "$route" | grep -qiE 'private|hold' && hold=" [HOLD: needs your decision]"
  notify "report PR #$n ($rn): ${route#ROUTE: }$hold -> $R on pve01"
  if [ "$POST" = 1 ] && [ "$rc" = 0 ]; then
    body=$(printf '%s\n**Upstream check and report preparation (draft only, nothing was sent upstream; a human decides).**\n\n%s\n\n%s\n' "$MARK" "$(cat "$W/out.md")" "$(cat "$W/verify.md" 2>/dev/null)")
    api -X POST "https://api.github.com/repos/$OWNER/$FC/issues/$n/comments" -d "$(jq -n --arg b "$body" '{body:$b}')" >/dev/null && log "PR #$n report comment posted"
  fi
  touch "$BASE/state/report-$n"; ran=$((ran+1)); log "PR #$n report done: $route"
done
