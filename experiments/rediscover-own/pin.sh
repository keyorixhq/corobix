#!/bin/zsh
# pin.sh <KFZ-id> : check out the VULNERABLE commit of one set.tsv row by hash into a scratch dir
# and print `git rev-parse HEAD` of it.
#
#   REDISCOVER_KEYORIX  keyorix clone to take the commit from (default ../../../keyorix-ro relative to cwd's workspace)
#   REDISCOVER_PINS     scratch parent dir (default ./tmp/pins)
#   REDISCOVER_PIN_MODE worktree | archive | auto (default auto)
#
# worktree: `git worktree add --detach` (needs a writable .git; the server day). The printed hash is the
#           real `git rev-parse HEAD` of the new worktree.
# archive : `git archive` export without .git (the sandbox cannot write .git/config, so no worktree).
#           The commit is written to <dir>/.pinned and the printed hash is read back from that file after
#           verifying `git rev-parse <hash>^{tree}` against the source clone. Labelled "archive".
# Never runs a harness, never builds, never touches the source clone's working tree.
. $HOME/proj/prompts/bin/lib-log.sh 2>/dev/null
KLOG_NAME=rediscover-pin
# the shared logger's redirect error is not swallowed under `set -e` (watchdog/ is not writable in the sandbox): fail open here
klog() { { print -r -- "$(date -u +%FT%TZ) rediscover-pin: $*" >> ${KLOG_FILE:-$HOME/proj/prompts/watchdog/rediscover-pin.log} } 2>/dev/null || true; }
klog_act() { klog "ACT $1 ${2:+-> $2}"; }
set -eu

id=${1:?usage: pin.sh <KFZ-id>}
here=${0:A:h}
tsv=$here/set.tsv
clone=${REDISCOVER_KEYORIX:-$PWD/keyorix-ro}
pins=${REDISCOVER_PINS:-$PWD/tmp/pins}
mode=${REDISCOVER_PIN_MODE:-auto}

row=$(awk -F'\t' -v id="$id" 'NR==1{for(i=1;i<=NF;i++)c[$i]=i} $1==id{print $c["vulnerable_parent"] "\t" $c["parent_of_pr"] "\t" $c["status"]}' $tsv)
if [[ -z $row ]]; then print -u2 "pin.sh: $id is not in set.tsv"; klog "skip $id: not in set.tsv"; exit 2; fi
hash=${row%%$'\t'*}; rest=${row#*$'\t'}; pr=${rest%%$'\t'*}; rstatus=${rest#*$'\t'}
if [[ $hash == UNRESOLVED || $pr != keyorixhq/keyorix#* ]]; then
  print -u2 "pin.sh: $id has no Go vulnerable commit in keyorixhq/keyorix (parent_of_pr=$pr)"; klog "skip $id: no go parent"; exit 3
fi
if ! git -C $clone cat-file -e "$hash^{commit}" 2>/dev/null; then
  print -u2 "pin.sh: commit $hash not present in $clone: run 'git -C $clone fetch origin' first"; klog "skip $id: $hash missing in clone"; exit 4
fi
dir=$pins/$id-${hash[1,12]}
print -u2 "pin.sh: $id status=$rstatus vulnerable parent of $pr = $hash -> $dir"
mkdir -p $pins

if [[ -e $dir/.pinned || -e $dir/.git ]]; then
  print -u2 "pin.sh: $dir already exists, reusing it"
elif [[ $mode == worktree || ( $mode == auto && -w $clone/.git/config ) ]]; then
  git -C $clone worktree add --detach $dir $hash >/dev/null
  klog_act "worktree add $hash" $dir
else
  mkdir -p $dir
  git -C $clone archive $hash -- . ':(exclude).claude' | tar -x -C $dir
  print -r -- $hash > $dir/.pinned
  klog_act "archive export $hash" $dir
fi

if [[ -e $dir/.git ]]; then
  print -r -- "$id worktree HEAD=$(git -C $dir rev-parse HEAD)"
else
  want=$(git -C $clone rev-parse "$hash^{commit}")
  got=$(<$dir/.pinned)
  [[ $got == $want ]] || { print -u2 "pin.sh: .pinned ($got) != $want"; exit 5; }
  print -r -- "$id archive HEAD=$want tree=$(git -C $clone rev-parse "$hash^{tree}")"
fi
