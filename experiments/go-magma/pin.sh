#!/bin/zsh
# pin.sh <GM-id> : export the VULNERABLE parent of one candidates.tsv row by hash into a scratch dir,
# print its commit and tree hash, and run the compile-only check.
#
#   GOMAGMA_CACHE     bare-clone cache used by build_candidates.py (default ./tmp/gomagma-cache)
#   GOMAGMA_PINS      scratch parent dir (default ./tmp/gomagma-pins)
#   GOMAGMA_PIN_MODE  worktree | archive | auto (default auto)
#   GOMAGMA_NO_BUILD  set to 1 to skip the compile-only check
#
# worktree: `git worktree add --detach` (needs a writable .git; the server day); prints `git rev-parse HEAD`.
# archive : `git archive` export without .git (the sandbox cannot write .git/config). The commit goes to
#           <dir>/.pinned and the printed hash is read back from it after checking `rev-parse <hash>^{tree}`.
# Same design as experiments/rediscover-own/pin.sh. The tree is untrusted third-party code: this script runs
# only git and a compile-only `go build` (CGO_ENABLED=0, GOTOOLCHAIN=local). It never runs a harness, a test,
# `go generate`, or any script or Makefile of the project. std rows print the hash and stop: building the
# toolchain at the parent is a server-day step.
. $HOME/proj/prompts/bin/lib-log.sh 2>/dev/null
KLOG_NAME=gomagma-pin
klog() { { print -r -- "$(date -u +%FT%TZ) gomagma-pin: $*" >> ${KLOG_FILE:-$HOME/proj/prompts/watchdog/gomagma-pin.log} } 2>/dev/null || true; }
klog_act() { klog "ACT $1 ${2:+-> $2}"; }
set -eu

id=${1:?usage: pin.sh <GM-id>}
here=${0:A:h}
tsv=$here/candidates.tsv
cache=${GOMAGMA_CACHE:-$PWD/tmp/gomagma-cache}
pins=${GOMAGMA_PINS:-$PWD/tmp/gomagma-pins}
mode=${GOMAGMA_PIN_MODE:-auto}

row=$(awk -F'\t' -v id="$id" 'NR==1{for(i=1;i<=NF;i++)c[$i]=i} $1==id{print $c["repo"] "\t" $c["vulnerable_parent"] "\t" $c["module"] "\t" $c["reach_marker"] "\t" $c["build_scope"] "\t" $c["status"]}' $tsv)
if [[ -z $row ]]; then print -u2 "pin.sh: $id is not in candidates.tsv"; klog "skip $id: not in candidates.tsv"; exit 2; fi
f=("${(@ps:\t:)row}")
repo=$f[1] hash=$f[2] module=$f[3] mk=$f[4] scope=$f[5] rstatus=$f[6]
if [[ ! $hash =~ ^[0-9a-f]{40}$ ]]; then print -u2 "pin.sh: $id has no 40-char vulnerable parent ($rstatus)"; klog "skip $id: no parent"; exit 3; fi
slug=${repo#https://github.com/}
clone=$cache/${slug%%/*}__${slug#*/}.git
if ! git --git-dir $clone cat-file -e "$hash^{commit}" 2>/dev/null; then
  print -u2 "pin.sh: commit $hash not in $clone: run build_candidates.py --only $id first"; klog "skip $id: $hash missing"; exit 4
fi
dir=$pins/$id-${hash[1,12]}
print -u2 "pin.sh: $id status=$rstatus vulnerable parent=$hash -> $dir"
mkdir -p $pins

if [[ -e $dir/.pinned || -e $dir/.git ]]; then
  print -u2 "pin.sh: $dir already exists, reusing it"
elif [[ $mode == worktree || ( $mode == auto && -w $clone/config ) ]] && git --git-dir $clone worktree add --detach $dir $hash >/dev/null 2>&1; then
  klog_act "worktree add $hash" $dir
else
  rm -rf $dir 2>/dev/null || true
  mkdir -p $dir
  git --git-dir $clone archive $hash | tar -x --exclude .gitmodules -C $dir  # the sandbox refuses to write .gitmodules
  print -r -- $hash > $dir/.pinned
  klog_act "archive export $hash" $dir
fi

if [[ -e $dir/.git ]]; then
  head=$(git -C $dir rev-parse HEAD); how=worktree
else
  head=$(git --git-dir $clone rev-parse "$hash^{commit}"); how=archive
  got=$(<$dir/.pinned)
  [[ $got == $head ]] || { print -u2 "pin.sh: .pinned ($got) != $head"; exit 5; }
fi
tree=$(git --git-dir $clone rev-parse "$hash^{tree}")

if [[ $module == std ]]; then
  print -r -- "$id $how HEAD=$head tree=$tree build=std-toolchain(server)"; exit 0
fi
if [[ ${GOMAGMA_NO_BUILD:-0} == 1 ]]; then
  print -r -- "$id $how HEAD=$head tree=$tree build=skipped"; exit 0
fi
# compile-only check, same rules as build_candidates.py: nearest go.mod above the marker's package
pkgdir=${${mk%%:*}:h}; [[ $pkgdir == ${mk%%:*} ]] && pkgdir=.
m=$pkgdir
while [[ ! -f $dir/$m/go.mod && $m != . ]]; do m=${m:h}; done
modinit=""
if [[ ! -f $dir/$m/go.mod ]]; then
  m=.; modinit=-modinit
  (cd $dir && GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=mod go mod init $module >/dev/null 2>&1 && GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=mod go mod tidy -e >/dev/null 2>&1) || true
fi
rel=${pkgdir#$m}; rel=${rel#/}
modflag=mod; [[ -f $dir/$m/vendor/modules.txt ]] && modflag=vendor
# SELECTION.md: compile the marker's package; build_scope=module builds ./...
target=.; [[ -n $rel ]] && target=./$rel; [[ $scope == module ]] && target=./...
export GOMODCACHE=${GOMODCACHE:-$HOME/go/pkg/mod} GOPATH=${GOMAGMA_GOPATH:-$PWD/tmp/gomagma-gopath}  # writable sumdb cache
if (cd $dir/$m && CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off GOFLAGS="-trimpath -mod=$modflag" go build $target) >$dir.build.log 2>&1; then
  b=ok$modinit
else
  b=fail$modinit
fi
klog_act "compile-only go build $target $b" $dir
print -r -- "$id $how HEAD=$head tree=$tree build=$b($target)"
