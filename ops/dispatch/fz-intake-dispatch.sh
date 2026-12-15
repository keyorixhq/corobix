#!/bin/zsh
# fz-intake-dispatch.sh -- 2026-12-06, moved to corobix-private ops/dispatch on 2026-12-08 (Andrei: "we built the automation so there would be no questions, only a ready triage").
# The orchestrator's triage-bot (corobix-private ops/triage) stops at a comment: VERDICT + evidence on the intake PR in
# keyorixhq/fuzz-corpus. For FIRST-PARTY modules nothing consumed that verdict, so the PR stayed "needs triage" until a human
# asked for a fix. This script is the missing consumer: for each open intake PR with a triage-bot verdict on a first-party
# module it starts ONE fix session (brief built from the verdict) and marks the PR so it is never dispatched twice.
#   verdicts handled: live-bug*, duplicate*, false-positive-oracle*, needs-human* (the session decides itself after verifying;
#   it stops with NEEDS DECISION only for security-sensitive or design questions). flaky / fixed-on-main / does-not-reproduce /
#   false-positive-generator / third-party: left alone, logged.
# The script lives here, the session machinery (start-session, brief_new, NO-NEW-SESSIONS, watchdog state, brief template)
# stays in the harness checkout: HARNESS=<dir> (default ~/proj/prompts).
# It never closes or merges anything. Off switch: touch watchdog/FZ-INTAKE-DISPATCH-OFF.  Dry run: DRY=1.  Log: watchdog/fz-intake-dispatch.log
setopt null_glob
P=${HARNESS:-$HOME/proj/prompts}; W=$P/watchdog; export PATH=${FZ_TEST_PATH:+$FZ_TEST_PATH:}/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin; unset GH_TOKEN GITHUB_TOKEN
FC=keyorixhq/fuzz-corpus; ST=$W/fz-intake-dispatch.state; LOG=$W/fz-intake-dispatch.log; MARK='<!-- fz-dispatch:v1 -->'
DRY=${DRY:-0}; MAXRUN=${MAXRUN:-1}; ran=0
. $P/bin/lib-dispatch.sh
mkdir -p $ST
log() { echo "$(date -u +%FT%TZ) $*" >> $LOG; [ "$DRY" = 1 ] && echo "$*"; }
[ -f $W/FZ-INTAKE-DISPATCH-OFF ] && exit 0
[ -f $P/NO-NEW-SESSIONS ] && { log "NO-NEW-SESSIONS set, nothing started"; exit 0; }

prs=$(gh pr list -R $FC --state open --limit 60 --json number,title -q '.[]|select(.title|startswith("intake (needs triage)"))|.number') || { log "gh pr list failed"; exit 1; }
for n in ${(f)prs}; do
  [ "$ran" -ge "$MAXRUN" ] && break
  [ -e $ST/$n ] && continue
  j=$(gh pr view $n -R $FC --json body,comments) || { log "PR #$n: gh view failed"; continue; }
  if print -r -- "$j" | jq -e --arg m "$MARK" '[.comments[].body|contains($m)]|any' >/dev/null; then echo "marked in a comment" > $ST/$n; continue; fi
  comment=$(print -r -- "$j" | jq -r '[.comments[]|select(.body|contains("<!-- triage-bot:v1 -->"))][-1].body // empty')
  verdict=$(print -r -- "$comment" | grep -m1 '^VERDICT:' | sed 's/^VERDICT: *//')
  if [ -z "$verdict" ]; then log "PR #$n: no triage-bot verdict yet, waiting"; continue; fi
  mod=$(print -r -- "$j" | jq -r .body | grep -m1 -oE '\(github\.com/[^) ]+\)' | tr -d '()')
  repo=$(echo "$mod" | awk -F/ '$2=="keyorixhq"{print $3}')
  # kind=first: our own code (fix session). kind=third: a library we found a defect in (disclosure-package session, never touches upstream).
  tpmod=$mod; [ -n "$tpmod" ] || tpmod=$(print -r -- "$j" | jq -r .body | grep -m1 -oE 'github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+')
  kind=first
  case "$repo" in keyorix|dashdiag) ;; *)
    case "$tpmod" in ""|github.com/keyorixhq/*) log "PR #$n: cannot tell which module this is ('$mod'), left to a human"; echo "not first-party" > $ST/$n; continue;; esac
    kind=third;;
  esac
  # The fuzz target can live in our repo while the defect is in a library: the bot then writes "third-party module, github.com/x/y ..."
  # in the verdict. Such a live-bug/needs-human is a disclosure package (FZT), not a first-party fix (FZI); the brief also asks for our own mitigation.
  mitnote=""
  if [ "$kind" = first ]; then
    case "$verdict" in live-bug*|needs-human*)
      vtp=$(print -r -- "$verdict" | grep -m1 -oE 'third-party module,? github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' | grep -oE 'github\.com/.*')
      case "$vtp" in ""|github.com/keyorixhq/*) ;; *) kind=third; tpmod=$vtp
        mitnote="The fuzz target lives in our repo keyorixhq/$repo but the defect is in the library. If our own code can reach it, ALSO open a separate mitigation PR in keyorixhq/$repo (a guard or an error path) and say so in the registry record; the upstream report stays a package for Andrei to send.";; esac;;
    esac
  fi
  nh=0
  if [ "$kind" = third ]; then
    case "$verdict" in
      live-bug*|needs-human*) ;;
      *) log "PR #$n: third-party verdict '${verdict[1,60]}' needs a human, not dispatched"; echo "needs human" > $ST/$n; continue;;
    esac
  else
    case "$verdict" in
      live-bug*|duplicate*|false-positive-oracle*) ;;
      needs-human*) nh=1 ;;
      *) log "PR #$n: verdict '${verdict[1,60]}' needs a human, not dispatched"; echo "needs human" > $ST/$n; continue;;
    esac
  fi
  tag=FZI-$n; [ "$kind" = third ] && tag=FZT-$n   # FZT-* is never auto-closed: Andrei closes it after he has decided about the report
  if pgrep -f "generated/$tag.json" >/dev/null 2>&1; then log "PR #$n: $tag already running"; continue; fi
  f=$P/sessions/SESSION-$tag.md
  [ "$DRY" = 1 ] && f=${BRIEF_OUT:-/dev/null}
  {
    nhnote=""
    [ "$nh" = 1 ] && nhnote="THE BOT COULD NOT DECIDE (verdict needs-human). Its comment below says what it could not establish. Settle that question yourself in step 1 by replaying and reading the oracle and the code; then continue as for the class you find. Stop with NEEDS DECISION (root cause, options, your recommendation) only if the answer depends on a product or security judgement that evidence cannot settle. Do not hand the question back just because the bot did."
    if [ "$kind" = third ]; then
    cat <<EOF3
[$tag] Auto-started by fz-intake-dispatch: the triage bot gave a verdict on a THIRD-PARTY finding (library $tpmod) and nobody had acted on it. $mitnote Turn it into a disclosure package Andrei can send in one step: verified facts, a minimal reproducer, the steps, and the text of the notification to upstream. NOTHING goes to upstream from this session: no issue, PR, email, advisory or comment on their repository. Andrei sends it himself.

Recommended model: Sonnet — the verdict is researched; the work is verifying it, reading the library source for the root cause, writing a small reproducer and the report text, and a registry record.

SANDBOXED SESSION. Before anything else read ~/proj/prompts/sandbox/README-session.md (it overrides COMMON-RULES on clone location, gh->kgh, git push->kpush). Read ~/proj/prompts/sessions/COMMON-RULES.md and follow it (one PR per topic, based on main). Report ~/proj/prompts/reports/SESSION-$tag.md, start every message to Andrei with [$tag]. No Claude/AI attribution anywhere (commits, PR bodies, source), DCO -s.

INPUT: intake PR https://github.com/$FC/pull/$n (private). Read it and its comments with kgh. The triage bot's first-pass verdict, which you must VERIFY yourself, not trust:

$comment

STEPS
1. Verify. Reproduce through the library public API at least 3 times on the version in the finding, on the latest release and on the default branch (the library code is untrusted: run it only in your sandbox). Say whether a newer release or branch already fixes it. Decide: real defect / not reproducible / already fixed upstream / duplicate of an existing KFZ record (python3 registry/fz.py list --all). If it is not a real, open defect: say so with the evidence, skip to step 6 and do not write a report.
2. Root cause. Read the library source: name the function(s) and line(s) that do the work and explain in a few sentences why. Give a fix direction (a sketch). If you can make a small, tested patch, include it as git format-patch output that applies with git am on a named upstream commit; otherwise a sketch is enough.
3. Minimal reproducer. The smallest standalone Go program or test: own go.mod, pinned library version, public API only, a control case that must pass, a clear signal (a timing ratio, a panic, a size), the exact command and the expected output. Generators such as strings.Repeat are fine; raw payload files are not (rule 2 of registry/README.md: never store crash bytes). Keep it next to the finding in the crasher directory of the intake PR.
4. Duplicate and channel check. Search the upstream tracker (issues in any state, PRs, security advisories) and read the project security policy (SECURITY.md or the security tab). Record the result in duplicate_check. Decide the channel by registry/README.md rule 7: a private channel when a security policy exists and the impact is a vulnerability; say so plainly when there is no policy. Decide security: an untrusted-input crash or resource exhaustion is a vulnerability class (the 90-day clock then runs from the report date); set security=false with a security_note only for a defect that has no security impact (then a public issue is fine and there is no clock).
5. Registry PR in $FC, separate from the intake PR. Create or update the KFZ record (python3 registry/fz.py new ...; set cwe, severity, class, fix_direction, duplicate_check, reachability for keyorix and dashdiag from go mod why, repro.private_path as a path only, and progression so the weekly fz-progress run watches for the upstream fix). Put two files in the crasher directory: REPORT-TO-UPSTREAM.md (start from python3 registry/fz.py disclosure-draft ID; follow rules 7 and 8 of registry/README.md: everything in the first message, reproducer inline as fenced files, exact command, control case, honest severity, the timing line; no KFZ id in the subject) and STEPS.md (where exactly to send it: the URL of the advisory form, the email or the issue form; what to attach; and the one command Andrei runs after sending: python3 registry/fz.py reported ID --channel TEXT --url URL). Run python3 registry/fz.py check, python3 registry/fz.py render and the registry tests. Full https links in the links field.
6. Comment once on the intake PR with the registry PR link, the classification and a two-line summary of what Andrei has to do. Do NOT close or merge anything. Do NOT contact upstream in any way.
7. Report: classification, what you verified and how, the registry PR link, anything NEEDS DECISION.

EOF3
    sed -n '/^## Hard rules for anything you push/,$p' $P/sessions/TEMPLATE-MERGE-FIX.md
    else
    cat <<EOF
[$tag] Auto-started by fz-intake-dispatch: the triage bot gave a verdict on a first-party fuzz finding and nobody had acted on it. Turn it into a finished result: a fix PR in keyorixhq/$repo plus the registry record, so Andrei has nothing to decide but a merge.

$nhnote

Recommended model: Sonnet — the verdict is already researched (or, for needs-human, the open question is narrow); the work is verifying it, a small test or code fix with a red-green proof, and a registry record. Anything security-sensitive or needing design: stop and report NEEDS DECISION with the proposal.

SANDBOXED SESSION. Before anything else read ~/proj/prompts/sandbox/README-session.md (it overrides COMMON-RULES on clone location, gh->kgh, git push->kpush). Read ~/proj/prompts/sessions/COMMON-RULES.md and follow it (one PR per topic, based on main). Report ~/proj/prompts/reports/SESSION-$tag.md, start every message to Andrei with [$tag]. No Claude/AI attribution anywhere (commits, PR bodies, source), DCO -s.

INPUT: intake PR https://github.com/$FC/pull/$n (private). Read it and its comments with kgh. The triage bot's first-pass verdict, which you must VERIFY yourself, not trust:

$comment

STEPS
1. Verify. Replay the crasher on current main of $repo: copy the input from the intake PR into <pkg>/testdata/fuzz/<FuzzName>/<hash> in your clone, run go test -count=1 -run '^<FuzzName>\$/^<hash>\$' ./<pkg>, then remove ONLY that one file again (never rm the directory, it holds tracked seeds). Read the oracle and the code the verdict names. Decide: oracle false positive / product defect / duplicate of an existing KFZ record. If the bot is wrong, say so with the evidence and follow the real cause.
2. Fix in keyorixhq/$repo, one PR, based on main:
   - oracle false positive: fix the oracle (test file only), pin the shape with a hand-built seed or unit test (NOT the private crash bytes), and prove red then green (the new check fails on the old oracle, passes on the new). Grep for sibling copies of the same helper and fix them in the same PR.
   - product defect: fix with a regression test and the finding doc CLAUDE.md asks for; red-proof by reverting the fix. If it is security-sensitive (auth, crypto, audit, secrets) do NOT push: report NEEDS DECISION with root cause, severity and proposed fix.
   - duplicate: no code PR unless the known record's fix is missing; then attach it (step 3).
3. Registry. In a separate PR in $FC: attach this finding to the KFZ record it belongs to (or create the record when it is new) following registry/README.md; run python3 registry/fz.py check and the registry tests; use full https links in the links field. Never store crash bytes in a record.
4. Comment once on the intake PR with the links to both PRs and the final classification. Do NOT close or merge anything; Andrei merges.
5. Report: classification, what you verified and how, both PR links, anything NEEDS DECISION.

EOF
    sed -n '/^## Hard rules for anything you push/,$p' $P/sessions/TEMPLATE-MERGE-FIX.md
    fi
  } | { if [ "$DRY" = 1 ]; then cat > $f; else brief_new $f; fi; } || { log "PR #$n: brief exists or empty, not started"; continue; }
  if [ "$DRY" = 1 ]; then log "DRY would start $tag for PR #$n repo=$repo verdict='${verdict[1,100]}'"; ran=$((ran+1)); continue; fi
  echo $tag >> $P/SESSIONS-FROZEN-ALLOW; echo $tag >> $P/NO-NEW-SESSIONS-ALLOW
  if zsh $P/bin/start-session $tag >> $W/start-when.log 2>&1; then
    echo "$(date -u +%FT%TZ) $tag" > $ST/$n
    gh pr comment $n -R $FC --body "$MARK Fix session $tag started automatically for verdict: ${verdict[1,120]}. It verifies the verdict, opens the fix PR and the registry PR, and comments here. Nothing is closed or merged automatically." >/dev/null 2>&1
    log "PR #$n: started $tag (verdict ${verdict[1,80]})"; ran=$((ran+1))
  else log "PR #$n: start-session failed for $tag"; fi
done

# --- auto-close (Andrei OK 2026-12-06): close a dispatched intake PR once its fix PR(s) AND the registry PR are all merged.
# Only PRs this script handled (state file starts with FZI- or "manual"), never live-bug (its reproducer must be in the registry first),
# never needs-human. Closing is reversible (reopen). Off switch: touch watchdog/FZ-INTAKE-AUTOCLOSE-OFF.
if [ ! -f $W/FZ-INTAKE-AUTOCLOSE-OFF ]; then
  for sf in $ST/*(N); do
    n=${sf:t}; first=$(head -c 6 $sf)
    case "$first" in FZI-*|manual*|20??-* ) ;; *) continue;; esac
    case "$(cat $sf)" in *FZT-*) continue;; esac   # third-party disclosure package: Andrei closes it after deciding about the report
    case "$(cat $sf)" in *closed*) continue;; esac
    st=$(gh pr view $n -R $FC --json state -q .state 2>/dev/null) || continue
    [ "$st" = OPEN ] || continue
    j=$(gh pr view $n -R $FC --json comments 2>/dev/null) || continue
    vd=$(print -r -- "$j" | jq -r '[.comments[]|select(.body|contains("<!-- triage-bot:v1 -->"))][-1].body // empty' | grep -m1 '^VERDICT:' | sed 's/^VERDICT: *//')
    case "$vd" in live-bug*|needs-human*|"") continue;; esac
    urls=$(print -r -- "$j" | jq -r '.comments[]|select(.body|contains("triage-bot:v1")|not).body' | grep -oE 'https://github\.com/keyorixhq/(keyorix|dashdiag|fuzz-corpus)/pull/[0-9]+' | sort -u)
    code=0; reg=0; allm=1
    for u in ${(f)urls}; do
      r=${u#https://github.com/}; r=${r%/pull/*}; num=${u##*/}
      [ "$r" = "$FC" ] && [ "$num" = "$n" ] && continue
      ms=$(gh pr view $num -R $r --json state -q .state 2>/dev/null) || { allm=0; continue; }
      [ "$ms" = MERGED ] || { allm=0; continue; }
      [ "$r" = "$FC" ] && reg=1 || code=1
    done
    [ "$allm" = 1 ] && [ "$code" = 1 ] && [ "$reg" = 1 ] || continue
    if [ "$DRY" = 1 ]; then log "DRY would close intake PR #$n (fix and registry PRs merged: ${(j: :)urls})"; continue; fi
    gh pr close $n -R $FC --comment "Closing: the fix and the registry record are merged ($(print -r -- $urls | tr '\n' ' ')). Reopen if this is wrong. (fz-intake-dispatch auto-close)" >/dev/null 2>&1 && { echo "$(cat $sf) closed $(date -u +%FT%TZ)" > $sf; log "PR #$n closed (all linked PRs merged)"; }
  done
fi
exit 0
