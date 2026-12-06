#!/bin/bash
# Orchestrator side (pve01): isolated upstream verification for one intake PR.
# Stages the reproducer on the runner, finds the third-party module(s), checks the used version,
# the latest release and every candidate fix PR, searches upstream issues/PRs, writes <out.md>.
# Prints "MODULE=<path>" (first candidate) on stdout. Never executes dependency code on this host.
# usage: upstream-verify.sh <pr> <out.md>
set -u
BASE=${TRIAGE_BASE:-/mnt/data/triage}; OWNER=keyorixhq; FC=fuzz-corpus
RUNNER=${RUNNER-bench@192.168.10.230}
n=${1:?pr}; out=${2:?out}
T=$(cat "${TRIAGE_TOKEN_FILE:-/root/.config/triage/gh_token}") || exit 1
api(){ curl -fsS -m 40 -H "Authorization: Bearer $T" -H "Accept: application/vnd.github+json" "$@"; }
gitx(){ git -c credential.helper= -c "http.https://github.com/.extraheader=AUTHORIZATION: basic $(printf 'x-access-token:%s' "$T" | base64 -w0)" "$@"; }
rexec(){ ssh -o BatchMode=yes -o ConnectTimeout=10 "$RUNNER" "$@"; }
rverify(){ rexec "bash -s -- $RD $pkg $tgt $nm $*" < "$BASE/remote-verify.sh"; }
scrub(){ sed -E 's/"[^"]*"/"<input>"/g; s/`[^`]*`/`<x>`/g' | cut -c1-240; }

P=$BASE/work/pr$n; mkdir -p "$P"
[ -s "$P/pr.md" ] || api "https://api.github.com/repos/$OWNER/$FC/pulls/$n" | jq -r .body > "$P/pr.md"
[ -s "$P/files.txt" ] || api "https://api.github.com/repos/$OWNER/$FC/pulls/$n/files?per_page=100" | jq -r '.[].filename' > "$P/files.txt"
repo=$(grep -oE "github\.com/$OWNER/[A-Za-z0-9_.-]+" "$P/pr.md" | head -1 | awk -F/ '{print $3}')
rp=$(grep -m1 '^crashers/' "$P/files.txt")
pkg=$(grep -oE "github\.com/$OWNER/$repo/[A-Za-z0-9_./-]+" "$P/pr.md" | head -1 | sed "s#github.com/$OWNER/$repo/##")
tgt=$(basename "$(dirname "${rp:-x/x}")"); nm=$(basename "${rp:-x}")
for v in "$repo" "$pkg" "$tgt" "$nm"; do [[ "$v" =~ ^[A-Za-z0-9_./-]+$ ]] || { echo "# upstream verification PR #$n: skipped (could not derive repo/package/target safely)" > "$out"; exit 2; }; done
[ -n "$RUNNER" ] && rexec true 2>/dev/null || { echo "# upstream verification PR #$n: skipped (isolated runner unreachable; not running on this host)" > "$out"; exit 3; }

# stage: product repo at main + the PR's reproducer, no .git, tarred to the runner
S=$BASE/work/ver$n; rm -rf "$S"; mkdir -p "$S"
d=$BASE/repos/$repo
[ -d "$d/.git" ] || gitx clone -q "https://github.com/$OWNER/$repo.git" "$d" 2>/dev/null
gitx -C "$d" fetch -q origin '+refs/heads/main:refs/remotes/origin/main' 2>/dev/null
git -C "$d" worktree prune; git -C "$d" worktree add -q --detach "$S/src" origin/main 2>/dev/null || { echo "# upstream verification PR #$n: skipped (worktree failed)" > "$out"; exit 4; }
git -C "$BASE/repos/$FC" rev-parse -q --verify "refs/triage/pr$n" >/dev/null || gitx -C "$BASE/repos/$FC" fetch -q origin "+pull/$n/head:refs/triage/pr$n" 2>/dev/null
mkdir -p "$S/src/$pkg/testdata/fuzz/$tgt"; git -C "$BASE/repos/$FC" show "refs/triage/pr$n:$rp" > "$S/src/$pkg/testdata/fuzz/$tgt/$nm"
mainsha=$(git -C "$d" rev-parse --short origin/main)
RD=/mnt/fztmp/ver/pr$n
rexec "rm -rf $RD && mkdir -p $RD" && tar -C "$S/src" --exclude=.git -cf - . | rexec "tar -C $RD -xf -"
git -C "$d" worktree remove --force "$S/src" 2>/dev/null

mods=$(rverify detect | grep '^MOD ' | awk '{print $2" "$3}' | head -3)
{
  echo "# Upstream verification (isolated runner), PR #$n, $(date -u +%FT%TZ)"
  echo "Product: $OWNER/$repo at main $mainsha. Harness package: $pkg. Target: $tgt."
  echo "Everything below ran on the isolated runner (no secrets, egress allowlist); nothing was sent upstream."
  [ -z "$mods" ] && echo && echo "No third-party module imported by the harness package was found (first-party target or detection failed)."
} > "$out"
first=""
while read -r mod usedv; do
  [ -z "$mod" ] && continue
  [ -z "$first" ] && first=$mod
  o=$(echo "$mod" | awk -F/ '{print $2}'); r=$(echo "$mod" | awk -F/ '{print $3}')
  case "$mod" in github.com/*) ;; *) { echo; echo "## $mod $usedv"; echo "Not hosted on GitHub: no issue search or PR check done."; } >> "$out"; continue;; esac
  lat=$(rverify latest "$mod" | grep -m1 '^LATEST'); latv=$(echo "$lat" | awk '{print $2}'); latt=$(echo "$lat" | awk '{print $3}')
  age=""; [ -n "$latt" ] && [ "$latt" != "null" ] && age=$(( ( $(date +%s) - $(date -d "$latt" +%s 2>/dev/null || echo 0) ) / 86400 ))
  # search upstream for the same root cause: identifiers from the failure and the triage verdict
  idents=$( { grep -hoE '[A-Z][a-z]+[A-Za-z0-9]{2,}' "$P/repro-1.log" 2>/dev/null; grep -hoE '`[^`]+`' "$BASE/verdicts/pr$n.md" 2>/dev/null | grep -oE '[A-Z][a-z]+[A-Za-z0-9]{2,}'; } | grep -vE '^(Fuzz[A-Za-z0-9]*|Test[A-Za-z0-9]*|FAIL|PASS|Skip|Fatal|Error|Input|Expected|Actual|Evidence|Target|Reproduces|Suggested|Confidence|Verdict)$' | sort | uniq -c | sort -rn | awk '{print $2}' | head -3 | tr '\n' ' ')
  : > "$S/found.txt"
  for q in "$(echo $idents | awk '{print $1" "$2}')" "$(echo $idents | awk '{print $1}')" "$(echo $idents | awk '{print $2}')"; do
    [ -z "${q// /}" ] && continue
    for kind in is:issue is:pull-request; do
      api -G "https://api.github.com/search/issues" --data-urlencode "q=repo:$o/$r $kind $q" --data-urlencode "per_page=6" 2>/dev/null \
        | jq -r '.items[]?|"\(.number)\t\(.state)\t\(if .pull_request then "PR" else "issue" end)\t\(.title[0:110])\t\(.html_url)"' >> "$S/found.txt"
    done
  done
  sort -u "$S/found.txt" -o "$S/found.txt"
  # candidate fix PRs: open/merged PRs in the results, plus PRs referenced from the open issues' text
  : > "$S/prs.txt"; : > "$S/prio.txt"
  # PRs whose title mentions one of the identifiers, and PRs referenced from the best-matching open issues (most identifier hits in the title)
  while IFS=$'\t' read -r num st kind title url; do
    c=0; for id in $idents; do echo "$title" | grep -qi "$id" && c=$((c+1)); done
    [ "$kind" = PR ] && echo "$num" >> "$S/prs.txt"
    [ "$c" -gt 0 ] && [ "$kind" = issue ] && [ "$st" = open ] && echo "$c $num" >> "$S/iss.txt"
  done < "$S/found.txt"
  for i in $(sort -rn "$S/iss.txt" 2>/dev/null | awk '{print $2}' | head -3); do
    api "https://api.github.com/repos/$o/$r/issues/$i" 2>/dev/null | jq -r '.body // ""' | head -c 8000 | grep -oE '(#|/pull/)[0-9]{2,6}' | grep -oE '[0-9]+' >> "$S/prio.txt"
    # PRs that reference this issue: timeline cross-references and PR bodies that mention "#N" (e.g. "Fixes #N")
    api "https://api.github.com/repos/$o/$r/issues/$i/timeline?per_page=100" 2>/dev/null | jq -r '.[]? | select(.event=="cross-referenced") | .source.issue? | select(.pull_request) | .number' >> "$S/prio.txt"
    api -G "https://api.github.com/search/issues" --data-urlencode "q=repo:$o/$r is:pull-request $i in:body" --data-urlencode "per_page=8" 2>/dev/null | jq -r '.items[]?.number' >> "$S/prio.txt"
  done
  rm -f "$S/iss.txt"
  : > "$S/prs.ok"
  for p in $( { sort -urn "$S/prio.txt" 2>/dev/null; sort -urn "$S/prs.txt"; } | awk '!s[$0]++' | head -14); do
    j=$(api "https://api.github.com/repos/$o/$r/issues/$p" 2>/dev/null) || continue
    echo "$j" | jq -e '.pull_request' >/dev/null 2>&1 || continue
    echo "$j" | jq -r '.title' | grep -qiE '^(chore|build|ci)\(deps|^bump |^dependabot' && continue
    m=$(api "https://api.github.com/repos/$o/$r/pulls/$p" 2>/dev/null | jq -r 'if .merged then "merged" else .state end')
    echo "$p $m $(echo "$j" | jq -r '.title[0:100]')" >> "$S/prs.ok"
  done
  {
    echo; echo "## $mod"
    echo "- Version in use: ${usedv:-?}"
    echo "- Latest release: ${latv:-unknown}${latt:+ (published $latt${age:+, $age days ago})}"
    [ -n "$age" ] && [ "$age" -lt 7 ] && echo "- Note: the latest release is under 7 days old (bump policy: verified here, adoption waits for 7 days unless it is the minimal fixing version)"
  } >> "$out"
  res=$(rverify run used "$mod" used); echo "- Reproducer on the version in use: $(echo "$res" | grep -m1 '^RESULT' | sed 's/.*result=//')" >> "$out"
  [ -n "$latv" ] && { res=$(rverify run latest "$mod" latest); echo "- Reproducer on latest ($latv): $(echo "$res" | grep -m1 '^RESULT' | sed 's/.*result=//')$(echo "$res" | grep -m1 '^NOTE' | sed 's/^NOTE / (/;s/$/)/' | cut -c1-200)" >> "$out"
    fl=$(echo "$res" | grep -m1 '^FAILLINE' | sed 's/^FAILLINE //' | scrub); [ -n "$fl" ] && echo "  - failure line (input redacted): $fl" >> "$out"; }
  echo "- Candidate upstream issues and PRs found by search (same identifiers as the failure):" >> "$out"
  if [ -s "$S/found.txt" ]; then awk -F'\t' '{printf "  - %s #%s [%s] %s %s\n", $3,$1,$2,$4,$5}' "$S/found.txt" | head -12 >> "$out"; else echo "  - none found (search may miss differently worded reports)" >> "$out"; fi
  echo "- Candidate fix PRs checked against the reproducer (each applied to the module on the runner):" >> "$out"
  if [ -s "$S/prs.ok" ]; then
    while read -r p st title; do
      [ "$st" = "closed" ] && { echo "  - #$p closed without merge: $title (not tested)" >> "$out"; continue; }
      res=$(rverify run "pr$p" "$mod" pr "$o/$r#$p")
      echo "  - #$p [$st] $title -> reproducer: $(echo "$res" | grep -m1 '^RESULT' | sed 's/.*result=//')$(echo "$res" | grep -m1 '^NOTE' | sed 's/^NOTE / (/;s/$/)/' | cut -c1-160)" >> "$out"
    done < <(head -5 "$S/prs.ok")
    echo "  - note: PASS only means the reproducer passes with that PR applied to the module; it does not prove the PR is the fix. FAIL means that PR does not change the behaviour." >> "$out"
  else echo "  - none" >> "$out"; fi
done <<< "$mods"
rexec "rm -rf $RD" 2>/dev/null
echo "MODULE=$first"
