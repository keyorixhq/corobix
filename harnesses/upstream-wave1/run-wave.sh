#!/usr/bin/env bash
# run-wave.sh: run every wave-1 fuzz target, sized from the machine it runs on.
#
#   run-wave.sh [--fuzztime 5m] [--parallel 2] [--jobs N] [--reserve N]
#               [--mem-per-job MB] [--rounds 1] [--only REGEX] [--private DIR]
#               [--target pin|latest|head|both] [--no-pins] [--dry-run]
#
# Target version (--target, default pin):
#   pin     the dependency versions committed in each harness go.mod (what the
#           consumers ship; check-pins.sh must pass). Today's behavior.
#   latest  the latest released tag of the module(s) under test (go list -m
#           mod@latest), built in a throw-away copy of the harness; the committed
#           go.mod/go.sum are never touched and check-pins.sh is skipped.
#   head    the default-branch tip (mod@master, else mod@main), same mechanism.
#   both    pin, then latest, each with half of the default --fuzztime (a given
#           --fuzztime is used in full for each of the two runs).
# Only the "module(s) under test" of a harness are moved (see primary_mods);
# every other dependency stays at its committed version, except what Go's
# minimal version selection must raise to build the new version. Sibling
# harnesses that import several libraries move only their primary one(s).
# Output of a non-pin target goes to <private>/targets/<target>/ (same
# crashers/ and runs/ layout, plus versions.tsv recording the exact
# module@version each run used). Pass that directory to
# `fz.py intake --wave1 --private-root` to triage it; intake still replays
# against the pinned harness, so a crasher that does NOT reproduce there is
# new on latest/head only.
#
# Sizing (printed first, never silent):
#   cores    = nproc (Linux) or hw.ncpu (macOS)
#   reserve  = cores kept free for the OS and other sessions (default 2 when
#              cores >= 8, else 1)
#   parallel = fuzz workers per target (default 2, as in the wave-1 sanity runs)
#   jobs     = targets run at the same time = (cores - reserve) / parallel,
#              capped by free memory / mem-per-job (default 1500 MB), at least 1
# Override any of them on the command line. Nothing here was measured on PVE;
# see RUNBOOK.md.
#
# Privacy: a failing input is an undisclosed third-party reproducer. It is moved
# out of <module>/testdata/fuzz/<Func>/ into
#   <private>/crashers/<module>/<Func>/<UTC timestamp>/
# and every log goes to <private>/runs/<run id>/. Only counts and result words
# are printed; log lines are never echoed. <private> defaults to
# ~/proj/fuzz-upstream-wave1/private (not a git repo). Do not point it inside
# the fuzz-corpus checkout.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
CORPUS_REPO="$(cd "$here/../.." && pwd)"
# Targets: module dir (under harnesses/upstream-wave1 unless it has a slash) : Func
TARGETS=(
  "cbor:FuzzCBORWebAuthnModeAny"
  "cbor:FuzzCBORWebAuthnTyped"
  "gomail:FuzzGoMailHostileSMTPServer"
  "goxmldsig:FuzzXMLDSigSignedContentMutation"
  "goxmldsig:FuzzXMLDSigGeneratedContentMutation"
  "etree-xmldsig-sibling:FuzzEtreeParseSiblings"
  "etree-xmldsig-sibling:FuzzDsigCanonSiblings"
  "etree-xmldsig-sibling:FuzzDsigSignVerifySiblings"
  "saml-wrapping:FuzzSAMLWrapping"
  "groupd:FuzzGotenv"
  "groupd:FuzzTerminfoDecode"
  "groupd:FuzzTerminfoPrintf"
  "jsonschema:FuzzJSONSchemaDifferential"
  "jsonschema:FuzzJSONSchemaV6CompileValidate"
  "jsonschema:FuzzGoogleJSONSchemaResolveValidate"
  "mongoscram:FuzzSASLprepIdempotent"
  "mongoscram:FuzzMongoSCRAMHostileServer"
  "pkcs8:FuzzPKCS8"
  "redis:FuzzRedisRESP3TypedHelpers"
  "uritemplate:FuzzURITemplate"
  "webauthn-sibling:FuzzWebAuthnSiblingAuthData"
  "webauthn-sibling:FuzzWebAuthnSiblingKey"
  "webauthn-sibling:FuzzWebAuthnSiblingEnvelope"
  "webauthn-sibling:FuzzWebAuthnSiblingBody"
  "yaml:FuzzYAMLv3FamilyDifferential"
  "kinopenapi-sibling:FuzzKinSiblingLoad"
  "kinopenapi-sibling:FuzzKinSiblingVisit"
  "kinopenapi-sibling:FuzzKinLegacyVs2020"
  "digitorus-sibling:FuzzPKCS7VerifyRoutes"
  "digitorus-sibling:FuzzTimestampParseRoutes"
  "../dashdiag-libs:FuzzCellbufWrapProperties"
  "crossimpl:FuzzCrossC14N"
  "crossimpl:FuzzCrossCMS"
  "crossimpl:FuzzCrossJSONSchema"
)

fuzztime=5m parallel=2 jobs="" reserve="" memjob=1500 rounds=1 only=""
private="${WAVE1_PRIVATE:-$HOME/proj/fuzz-upstream-wave1/private}"
pins=1 dry=0 target=pin ft_given=0

die() { echo "run-wave.sh: $*" >&2; exit 2; }

ncores() { nproc 2>/dev/null || sysctl -n hw.ncpu; }
avail_mb() {
  if [ -r /proc/meminfo ]; then
    awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo
  else
    # macOS: free + inactive + speculative pages
    local ps; ps=$(sysctl -n hw.pagesize)
    vm_stat | awk -v ps="$ps" '/Pages (free|inactive|speculative)/ {gsub("\\.","",$NF); s+=$NF} END {print int(s*ps/1048576)}'
  fi
}

# Module(s) under test per harness: the only ones moved by --target latest|head.
primary_mods() {
  case "$1" in
    cbor)                  echo "github.com/fxamacker/cbor/v2" ;;
    gomail)                echo "github.com/wneessen/go-mail" ;;
    goxmldsig)             echo "github.com/russellhaering/goxmldsig" ;;
    etree-xmldsig-sibling) echo "github.com/russellhaering/goxmldsig github.com/beevik/etree" ;;
    groupd)                echo "github.com/subosito/gotenv github.com/xo/terminfo" ;;
    jsonschema)            echo "github.com/google/jsonschema-go github.com/santhosh-tekuri/jsonschema/v6" ;;
    mongoscram)            echo "github.com/xdg-go/stringprep go.mongodb.org/mongo-driver/v2" ;;
    pkcs8)                 echo "github.com/youmark/pkcs8" ;;
    redis)                 echo "github.com/redis/go-redis/v9" ;;
    uritemplate)           echo "github.com/yosida95/uritemplate/v3" ;;
    yaml)                  echo "github.com/oasdiff/yaml github.com/oasdiff/yaml3 go.yaml.in/yaml/v3 gopkg.in/yaml.v3" ;;
    kinopenapi-sibling)    echo "github.com/getkin/kin-openapi" ;;
    digitorus-sibling)     echo "github.com/digitorus/pkcs7 github.com/digitorus/timestamp" ;;
    saml-wrapping)         echo "github.com/crewjam/saml github.com/russellhaering/goxmldsig" ;;
    webauthn-sibling)      echo "github.com/go-webauthn/webauthn" ;;
    ../dashdiag-libs)      echo "github.com/charmbracelet/x/cellbuf" ;;
    crossimpl)             echo "github.com/russellhaering/goxmldsig github.com/digitorus/pkcs7 github.com/santhosh-tekuri/jsonschema/v6" ;;
    *) echo "" ;;
  esac
}

# resolve <harness dir> <module> <latest|head>  -> version on stdout, empty on failure
resolve_version() {
  local dir=$1 m=$2 kind=$3 v=""
  local env=(GOWORK=off GOFLAGS=-mod=mod GOTOOLCHAIN="${GOTOOLCHAIN:-local}")
  case "$kind" in
    latest) v=$(cd "$dir" && env "${env[@]}" go list -m -f '{{.Version}}' "$m@latest" 2>/dev/null) || v="" ;;
    head)   # default branch is main or master; a stale one may exist too, so take the newer commit
            local best="" t cand b
            for b in main master; do
              cand=$(cd "$dir" && env "${env[@]}" go list -m -f '{{.Time}} {{.Version}}' "$m@$b" 2>/dev/null) || cand=""
              [ -n "$cand" ] || continue
              if [ -z "$best" ] || [[ "$cand" > "$best" ]]; then best=$cand; fi
            done
            v=${best##* } ;;
  esac
  printf '%s' "$v"
}

# output root for a target: pin keeps the historical layout
root_for() { if [ "$2" = pin ]; then echo "$1"; else echo "$1/targets/$2"; fi; }

# vdiff.py sources this file for primary_mods / resolve_version without running a wave
if [ "${RUN_WAVE_SOURCE_ONLY:-}" = 1 ]; then return 0 2>/dev/null || exit 0; fi

# ---- one job: internal, called through xargs ---------------------------------
if [ "${1:-}" = "--run-one" ]; then
  shift
  jobspec=$1 ft=$2 par=$3 priv=$4 runid=$5
  spec=${jobspec%%#*} tgt=${jobspec#*#}
  mod=${spec%%:*} fn=${spec#*:}
  dir="$here/$mod"
  name=$(basename "$mod")
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  root=$(root_for "$priv" "$tgt")
  log="$root/runs/$runid/$name.$fn.$ts.log"
  mkdir -p "$root/runs/$runid"
  rc=0 tmp="" vers=""
  if [ "$tgt" = pin ]; then
    run_dir=$dir
  else
    # throw-away copy; relative replace directives are rewritten to absolute paths
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/run-wave.XXXXXX")
    trap '[ -n "$tmp" ] && rm -rf "$tmp"' EXIT
    cp -R "$dir" "$tmp/h"
    run_dir="$tmp/h"
    rm -rf "$run_dir/testdata/fuzz"
    while read -r _ old _ rel; do
      case "$rel" in
        ../*|./*) abs=$(cd "$dir" && cd "$rel" && pwd)
                  (cd "$run_dir" && GOWORK=off go mod edit -replace "$old=$abs") ;;
      esac
    done < <(grep -E '^replace [^ ]+ => \.\.?/' "$dir/go.mod" || true)
    : >"$log"
    for m in $(primary_mods "$mod"); do
      v=$(resolve_version "$run_dir" "$m" "$tgt")
      if [ -z "$v" ]; then rc=97; echo "could not resolve $m@$tgt" >>"$log"; break; fi
      (cd "$run_dir" && GOWORK=off GOFLAGS=-mod=mod GOTOOLCHAIN="${GOTOOLCHAIN:-local}" go get "$m@$v") >>"$log" 2>&1 || { rc=98; break; }
      vers="$vers$m@$v "
    done
  fi
  if [ "$rc" -eq 0 ]; then
    if [ "$tgt" = pin ]; then
      ( cd "$run_dir" && GOTOOLCHAIN="${GOTOOLCHAIN:-local}" \
          go test -run '^$' -fuzz "^${fn}\$" -fuzztime "$ft" -parallel "$par" . ) >>"$log" 2>&1 || rc=$?
    else
      ( cd "$run_dir" && GOWORK=off GOFLAGS=-mod=mod GOTOOLCHAIN="${GOTOOLCHAIN:-local}" \
          go test -run '^$' -fuzz "^${fn}\$" -fuzztime "$ft" -parallel "$par" . ) >>"$log" 2>&1 || rc=$?
    fi
  fi
  execs=$(grep -o 'execs: [0-9]*' "$log" | tail -1 | grep -o '[0-9]*' || true)
  : "${execs:=0}"
  seeds="$run_dir/testdata/fuzz/$fn"
  result=PASS
  if [ "$rc" -eq 97 ] || [ "$rc" -eq 98 ]; then
    result="ERROR(rc=$rc, could not resolve or fetch the $tgt version)"
  elif [ -d "$seeds" ] && [ -n "$(ls -A "$seeds" 2>/dev/null)" ]; then
    dest="$root/crashers/$name/$fn/$ts"
    mkdir -p "$dest"
    n=$(ls "$seeds" | wc -l | tr -d ' ')
    mv "$seeds"/* "$dest"/
    result="CRASHER($n)"
  elif [ "$rc" -ne 0 ]; then
    result="ERROR(rc=$rc, no crasher: build or harness failure)"
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$fn" "$ft" "$execs" "$result" >>"$root/runs/$runid/results.tsv"
  [ "$tgt" = pin ] || printf '%s\t%s\t%s\t%s\n' "$name" "$fn" "$ts" "${vers:-unresolved}" >>"$root/versions.tsv"
  exit 0
fi

# ---- arguments ---------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --fuzztime) fuzztime=$2; ft_given=1; shift 2 ;;
    --target) target=$2; shift 2 ;;
    --parallel) parallel=$2; shift 2 ;;
    --jobs) jobs=$2; shift 2 ;;
    --reserve) reserve=$2; shift 2 ;;
    --mem-per-job) memjob=$2; shift 2 ;;
    --rounds) rounds=$2; shift 2 ;;
    --only) only=$2; shift 2 ;;
    --private) private=$2; shift 2 ;;
    --no-pins) pins=0; shift ;;
    --dry-run) dry=1; shift ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

case "$private" in
  "$CORPUS_REPO"/*|*/fuzz-corpus/*) die "--private must not be inside the fuzz-corpus checkout (undisclosed reproducers would be one 'git add -A' from being committed)" ;;
esac

cores=$(ncores)
[ -n "$reserve" ] || { if [ "$cores" -ge 8 ]; then reserve=2; else reserve=1; fi; }
usable=$(( cores - reserve ))
[ "$usable" -ge 1 ] || usable=1
memfree=$(avail_mb)
if [ -z "$jobs" ]; then
  by_cpu=$(( usable / parallel )); [ "$by_cpu" -ge 1 ] || by_cpu=1
  by_mem=$(( memfree / memjob )); [ "$by_mem" -ge 1 ] || by_mem=1
  jobs=$by_cpu; [ "$by_mem" -lt "$jobs" ] && jobs=$by_mem
fi

sel=()
for t in "${TARGETS[@]}"; do
  if [ -z "$only" ] || echo "$t" | grep -Eq "$only"; then sel+=("$t"); fi
done
[ "${#sel[@]}" -gt 0 ] || die "--only matched no target"

case "$target" in
  pin|latest|head) tgts=("$target") ;;
  both) tgts=(pin latest) ;;
  *) die "--target must be pin, latest, head or both" ;;
esac

# duration halving for --target both without an explicit --fuzztime
half_time() {
  local v=$1 n u
  n=${v%%[!0-9]*}; u=${v#"$n"}
  [ -n "$n" ] || { echo "$v"; return; }
  case "$u" in
    h) echo "$(( n * 1800 ))s" ;;
    m) echo "$(( n * 30 ))s" ;;
    s) echo "$(( (n + 1) / 2 ))s" ;;
    x) echo "$(( (n + 1) / 2 ))x" ;;
    *) echo "$v" ;;
  esac
}
run_ft=$fuzztime
if [ "$target" = both ] && [ "$ft_given" = 0 ]; then run_ft=$(half_time "$fuzztime"); fi

echo "cores=$cores reserve=$reserve free_mem_mb=$memfree parallel=$parallel jobs=$jobs"
echo "targets=${#sel[@]} target=$target fuzztime=$run_ft rounds=$rounds private=$private"
if [ "$dry" = 1 ]; then
  for tg in "${tgts[@]}"; do
    for t in "${sel[@]}"; do
      if [ "$tg" = pin ]; then
        echo "plan  ${t#*:}  (${t%%:*})  pin: committed go.mod"
      else
        d="$here/${t%%:*}"; res=""
        for m in $(primary_mods "${t%%:*}"); do
          v=$(resolve_version "$d" "$m" "$tg"); res="$res$m@${v:-UNRESOLVED} "
        done
        echo "plan  ${t#*:}  (${t%%:*})  $tg: ${res:-no primary module mapped}"
      fi
    done
  done
  exit 0
fi

need_pins=0; for tg in "${tgts[@]}"; do [ "$tg" = pin ] && need_pins=1; done
if [ "$pins" = 1 ] && [ "$need_pins" = 1 ]; then
  "$here/check-pins.sh" >/dev/null || die "check-pins.sh failed: a harness builds different dependency versions than the consumer binary (run it without redirection to see which)"
fi
runid="$(date -u +%Y%m%dT%H%M%SZ)"
for tg in "${tgts[@]}"; do mkdir -p "$(root_for "$private" "$tg")/crashers" "$(root_for "$private" "$tg")/runs"; done
echo "run id: $runid"

jobs_list=()
for tg in "${tgts[@]}"; do for t in "${sel[@]}"; do jobs_list+=("$t#$tg"); done; done
r=1
while [ "$r" -le "$rounds" ]; do
  printf '%s\n' "${jobs_list[@]}" | xargs -P "$jobs" -I{} "$0" --run-one {} "$run_ft" "$parallel" "$private" "$runid"
  r=$((r + 1))
done

for tg in "${tgts[@]}"; do
  root=$(root_for "$private" "$tg")
  echo "== target $tg: result  module  target  fuzztime  execs"
  sort "$root/runs/$runid/results.tsv" | awk -F'\t' '{printf "%s  %s  %s  %s  %s\n", $5, $1, $2, $3, $4}'
  if grep -q 'CRASHER' "$root/runs/$runid/results.tsv"; then
    echo "NEW CRASHERS under $root/crashers ($tg): triage with fz.py intake --wave1 --private-root $root; do not paste inputs anywhere."
  fi
  if grep -q 'ERROR' "$root/runs/$runid/results.tsv"; then
    echo "ERROR rows ($tg): read the log in $root/runs/$runid (private) before treating them as PASS."
  fi
done
