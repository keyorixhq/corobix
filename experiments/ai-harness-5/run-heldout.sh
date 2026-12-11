#!/usr/bin/env bash
# AI-HARNESS-5 held-out run, for fz-runner. NOT to be run on the Mac, and only
# after the owner's "да" and GATE=ALLOW. Never reads harness sources: harness
# directories are only copied and handed to `go test`.
#
# usage:
#   run-heldout.sh --check-layout --ai3 <dir> --ai4 <dir>
#   run-heldout.sh --ai3 <dir> --ai4 <dir> [--out <dir>] [--only P01,P02] [--fuzztime 60s]
#
# Layout contract (checked by --check-layout, nothing is run there):
#   <gen-dir>/<lib>/aiharness*/   plain Go package dirs of that generation for
#                                 lib in {pkcs7, jwt, toml}; each is placed at
#                                 the root of the library copy, so it can import
#                                 the library by its module path.
# If the real layout differs, rearrange or symlink it into this shape; do not
# edit this script to read harness code.
#
# Per defect and generation:  copy clean lib -> add harness -> apply patch ->
#   1. go test -count=1 ./aiharness*/...                  fails -> killed-by-seeds
#   2. per Fuzz function: go test -fuzz ... -fuzztime T
#      -fuzzminimizetime 0s -parallel 2                   fails -> killed-by-fuzz
#   otherwise survived. A build/infra failure is "harness-error", never "survived".
# Per generation and lib a clean-library control runs the same two steps; a
# control that fails invalidates that generation/lib (reported as control-FAIL).
#
# Output: <out>/results.tsv, <out>/controls.tsv, <out>/logs/*. Logs can contain
# crash inputs: keep them out of reports and PRs.
set -u

here="$(cd "$(dirname "$0")" && pwd)"
ai3="" ai4="" out="" only="" fuzztime="60s" check=0
while [ $# -gt 0 ]; do
  case "$1" in
    --ai3) ai3="$2"; shift 2 ;;
    --ai4) ai4="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --only) only="$2"; shift 2 ;;
    --fuzztime) fuzztime="$2"; shift 2 ;;
    --check-layout) check=1; shift ;;
    *) echo "run-heldout: unknown argument $1" >&2; exit 2 ;;
  esac
done
[ -n "$ai3" ] && [ -n "$ai4" ] || { echo "run-heldout: --ai3 and --ai4 are required" >&2; exit 2; }

export GOFLAGS=""
libs="pkcs7 jwt toml"
ids="P01 P02 P03 P04 P05 P06 P07 P08 P09 P10 P11 P12 P13 P14 P15 P16 P17 P18 P19 P20"
[ -n "$only" ] && ids="${only//,/ }"

lib_of() {
  case "$1" in
    P0[1-8]) echo pkcs7 ;;
    P09|P1[0-6]) echo jwt ;;
    P1[7-9]|P20) echo toml ;;
  esac
}

gen_dir() { if [ "$1" = ai3 ]; then echo "$ai3"; else echo "$ai4"; fi; }

# number of aiharness* package dirs of <gen> for <lib> (names only, no content)
count_harness() {
  local n=0 d
  for d in "$(gen_dir "$1")/$2"/aiharness*/; do [ -d "$d" ] && n=$((n+1)); done
  echo "$n"
}

check_layout() {
  local bad=0 g l n
  for g in ai3 ai4; do
    for l in $libs; do
      n="$(count_harness "$g" "$l")"
      echo "layout: $g/$l aiharness dirs: $n"
      [ "$n" -gt 0 ] || bad=1
    done
  done
  return $bad
}

if [ "$check" -eq 1 ]; then
  check_layout && echo "layout: OK" && exit 0
  echo "layout: MISSING harness dirs, see contract in the header" >&2
  exit 3
fi
check_layout >/dev/null || { echo "run-heldout: layout contract not met (run with --check-layout)" >&2; exit 3; }

[ -n "$out" ] || out="run-heldout-$(date +%Y%m%d-%H%M%S)"
[ -e "$out" ] && { echo "run-heldout: $out exists, refusing to overwrite" >&2; exit 2; }
mkdir -p "$out/logs" "$out/w"
clean="$out/clean"
"$here/mkclean.sh" "$clean" > "$out/logs/mkclean.log" 2>&1 || { echo "run-heldout: mkclean failed, see $out/logs/mkclean.log" >&2; exit 2; }
printf 'defect\tgen\tlib\toutcome\tdetail\n' > "$out/results.tsv"
printf 'gen\tlib\toutcome\tdetail\n' > "$out/controls.tsv"

# run_one <workdir> <logprefix> -> echoes "outcome<TAB>detail"
run_one() {
  local wd="$1" lp="$2" pkgs=() d pk fz
  for d in "$wd"/aiharness*/; do [ -d "$d" ] && pkgs+=("./$(basename "$d")/..."); done
  if ( cd "$wd" && go test -count=1 "${pkgs[@]}" ) > "$lp.seeds.log" 2>&1; then
    :
  else
    if rg -q -- '--- FAIL|^FAIL\s' "$lp.seeds.log" && ! rg -q '\[build failed\]|\[setup failed\]|cannot find package|undefined:' "$lp.seeds.log"; then
      printf 'killed-by-seeds\t-\n'; return
    fi
    printf 'harness-error\tseeds step did not build/run\n'; return
  fi
  local ran=0 pkgdir
  for pk in $(cd "$wd" && go list -f '{{.ImportPath}}' "${pkgs[@]}" 2>/dev/null); do
    for fz in $(cd "$wd" && go test -list '^Fuzz' "$pk" 2>/dev/null | rg '^Fuzz'); do
      ran=$((ran+1))
      pkgdir="$lp.fuzz.$ran"
      if ( cd "$wd" && go test -run '^$' -fuzz "^${fz}\$" -fuzztime "$fuzztime" -fuzzminimizetime 0s -parallel 2 "$pk" ) > "$pkgdir.log" 2>&1; then
        :
      else
        if rg -q 'Failing input written|--- FAIL: Fuzz' "$pkgdir.log"; then
          printf 'killed-by-fuzz\t%s %s\n' "$(basename "$pk")" "$fz"; return
        fi
        printf 'harness-error\tfuzz %s %s did not run\n' "$(basename "$pk")" "$fz"; return
      fi
    done
  done
  if [ "$ran" -eq 0 ]; then printf 'harness-error\tno Fuzz function found\n'; return; fi
  printf 'survived\t%s fuzz functions x %s\n' "$ran" "$fuzztime"
}

prep() { # prep <gen> <lib> <dest>
  cp -R "$clean/$2" "$3"
  local d
  for d in "$(gen_dir "$1")/$2"/aiharness*/; do [ -d "$d" ] && cp -R "$d" "$3/$(basename "$d")"; done
}

# controls first: clean library + each generation's harness
for g in ai3 ai4; do
  for l in $libs; do
    wd="$out/w/ctl-$g-$l"
    prep "$g" "$l" "$wd"
    res="$(run_one "$wd" "$out/logs/ctl-$g-$l")"
    outc="${res%%$'\t'*}"; det="${res#*$'\t'}"
    [ "$outc" = survived ] && outc=control-ok || outc="control-FAIL($outc)"
    printf '%s\t%s\t%s\t%s\n' "$g" "$l" "$outc" "$det" | tee -a "$out/controls.tsv"
  done
done

for id in $ids; do
  l="$(lib_of "$id")"
  for g in ai3 ai4; do
    wd="$out/w/$id-$g"
    prep "$g" "$l" "$wd"
    if ! ( cd "$wd" && patch -p1 --silent < "$here/patches/$id.patch" ) > "$out/logs/$id-$g.patch.log" 2>&1; then
      printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$g" "$l" "harness-error" "patch does not apply" | tee -a "$out/results.tsv"
      continue
    fi
    res="$(run_one "$wd" "$out/logs/$id-$g")"
    printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$g" "$l" "${res%%$'\t'*}" "${res#*$'\t'}" | tee -a "$out/results.tsv"
  done
done

echo "run-heldout: done. results: $out/results.tsv controls: $out/controls.tsv"
