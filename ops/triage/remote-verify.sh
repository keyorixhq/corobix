#!/bin/bash
# Runs ON the isolated fz-runner (no secrets there). Piped over ssh by upstream-verify.sh.
# usage: bash -s -- <stage dir> <pkg> <target> <case> <mode> [args]   (stdin = this script)
#   detect                         -> MOD <module> <version> lines (third-party modules the harness package imports)
#   latest <module>                -> LATEST <version> <time>
#   run <label> <module> <kind> [arg]  kind: used | latest | pr (arg owner/repo#N)
. /etc/profile.d/fz-egress.sh; . /etc/profile.d/fz-tmpdir.sh
export GOFLAGS=-buildvcs=false
RD=$1; pkg=$2; tgt=$3; nm=$4; mode=$5; shift 5
cd "$RD" || { echo "ERR stage dir missing"; exit 9; }
case $mode in
detect)
  go list -f '{{range .Imports}}{{.}}{{"\n"}}{{end}}{{range .TestImports}}{{.}}{{"\n"}}{{end}}{{range .XTestImports}}{{.}}{{"\n"}}{{end}}' "./$pkg" 2>/dev/null \
    | grep -E '^[a-z0-9.-]+\.[a-z]+/' | grep -v '^github.com/keyorixhq/' | sort -u \
    | while read -r ip; do go list -f '{{with .Module}}{{.Path}} {{.Version}}{{end}}' "$ip" 2>/dev/null; done \
    | sort -u | grep -v '^$' | sed 's/^/MOD /' ;;
latest)
  go list -m -f 'LATEST {{.Version}} {{.Time}}' "$1@latest" 2>/dev/null | head -1 | grep . || echo "LATEST error" ;;
run)
  label=$1; mod=$2; kind=$3; arg=${4:-}
  W="$RD-$label"; rm -rf "$W"; cp -a "$RD" "$W"; cd "$W" || exit 9
  setup=""
  case $kind in
    used) ;;
    latest) go get "$mod@latest" > get.log 2>&1 || setup="go get failed: $(tail -2 get.log | tr '\n' ' ' | cut -c1-200)" ;;
    pr)
      o=${arg%%/*}; rest=${arg#*/}; r=${rest%%#*}; num=${arg##*#}
      mkdir -p _pr && ( cd _pr && curl -fsSL -o pr.tgz "https://github.com/$o/$r/archive/refs/pull/$num/head.tar.gz" && tar -xzf pr.tgz ) 2> pr.err \
        || setup="PR archive download failed: $(head -c 150 pr.err)"
      if [ -z "$setup" ]; then
        top=$(ls -d _pr/*/ 2>/dev/null | head -1); sub=${mod#github.com/$o/$r}; sub=${sub#/}
        dir="$W/${top}${sub}"; [ -f "$dir/go.mod" ] || { sub2=$(echo "$sub" | sed -E 's#/?v[0-9]+$##'); dir="$W/${top}${sub2}"; }
        if [ -f "$dir/go.mod" ]; then go mod edit -replace "$mod=$dir"; go mod tidy -e > tidy.log 2>&1
        else setup="go.mod for $mod not found in the PR archive"; fi
      fi ;;
  esac
  if [ -n "$setup" ]; then
    echo "RESULT label=$label kind=$kind module=$mod version=- result=SETUP-FAIL"; echo "NOTE $setup"
  else
    v=$(go list -m -f '{{.Version}}' "$mod" 2>/dev/null); [ "$kind" = pr ] && v="replaced by PR $arg"
    out=$(timeout 600 go test -count=1 -run "^${tgt}\$/^${nm}\$" "./$pkg" 2>&1); rc=$?
    res=FAIL; [ $rc = 0 ] && res=PASS
    echo "$out" | grep -q 'no tests to run' && res=NOTESTS
    if [ $rc != 0 ] && ! echo "$out" | grep -qE '^\s*--- FAIL'; then res=BUILD-ERROR; fi
    echo "RESULT label=$label kind=$kind module=$mod version=$v result=$res"
    echo "$out" | grep -m1 -E '_test\.go:[0-9]+:' | cut -c1-260 | sed 's/^/FAILLINE /'
    [ "$res" = BUILD-ERROR ] && echo "$out" | head -3 | cut -c1-200 | sed 's/^/NOTE /'
  fi
  cd /; rm -rf "$W" ;;
esac
