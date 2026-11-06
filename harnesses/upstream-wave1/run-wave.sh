#!/usr/bin/env bash
# run-wave.sh: run every wave-1 fuzz target, sized from the machine it runs on.
#
#   run-wave.sh [--fuzztime 5m] [--parallel 2] [--jobs N] [--reserve N]
#               [--mem-per-job MB] [--rounds 1] [--only REGEX] [--private DIR]
#               [--no-pins] [--dry-run]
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
)

fuzztime=5m parallel=2 jobs="" reserve="" memjob=1500 rounds=1 only=""
private="${WAVE1_PRIVATE:-$HOME/proj/fuzz-upstream-wave1/private}"
pins=1 dry=0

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

# ---- one job: internal, called through xargs ---------------------------------
if [ "${1:-}" = "--run-one" ]; then
  shift
  spec=$1 ft=$2 par=$3 priv=$4 runid=$5
  mod=${spec%%:*} fn=${spec#*:}
  dir="$here/$mod"
  name=$(basename "$mod")
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  log="$priv/runs/$runid/$name.$fn.$ts.log"
  mkdir -p "$priv/runs/$runid"
  rc=0
  ( cd "$dir" && GOTOOLCHAIN="${GOTOOLCHAIN:-local}" \
      go test -run '^$' -fuzz "^${fn}\$" -fuzztime "$ft" -parallel "$par" . ) >"$log" 2>&1 || rc=$?
  execs=$(grep -o 'execs: [0-9]*' "$log" | tail -1 | grep -o '[0-9]*' || true)
  : "${execs:=0}"
  seeds="$dir/testdata/fuzz/$fn"
  result=PASS
  if [ -d "$seeds" ] && [ -n "$(ls -A "$seeds" 2>/dev/null)" ]; then
    dest="$priv/crashers/$name/$fn/$ts"
    mkdir -p "$dest"
    n=$(ls "$seeds" | wc -l | tr -d ' ')
    mv "$seeds"/* "$dest"/
    result="CRASHER($n)"
  elif [ "$rc" -ne 0 ]; then
    result="ERROR(rc=$rc, no crasher: build or harness failure)"
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$fn" "$ft" "$execs" "$result" >>"$priv/runs/$runid/results.tsv"
  exit 0
fi

# ---- arguments ---------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --fuzztime) fuzztime=$2; shift 2 ;;
    --parallel) parallel=$2; shift 2 ;;
    --jobs) jobs=$2; shift 2 ;;
    --reserve) reserve=$2; shift 2 ;;
    --mem-per-job) memjob=$2; shift 2 ;;
    --rounds) rounds=$2; shift 2 ;;
    --only) only=$2; shift 2 ;;
    --private) private=$2; shift 2 ;;
    --no-pins) pins=0; shift ;;
    --dry-run) dry=1; shift ;;
    -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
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

echo "cores=$cores reserve=$reserve free_mem_mb=$memfree parallel=$parallel jobs=$jobs"
echo "targets=${#sel[@]} fuzztime=$fuzztime rounds=$rounds private=$private"
if [ "$dry" = 1 ]; then
  for t in "${sel[@]}"; do echo "plan  ${t#*:}  (${t%%:*})"; done
  exit 0
fi

if [ "$pins" = 1 ]; then
  "$here/check-pins.sh" >/dev/null || die "check-pins.sh failed: a harness builds different dependency versions than the consumer binary (run it without redirection to see which)"
fi
mkdir -p "$private/crashers" "$private/runs"
runid="$(date -u +%Y%m%dT%H%M%SZ)"
echo "run id: $runid"

r=1
while [ "$r" -le "$rounds" ]; do
  printf '%s\n' "${sel[@]}" | xargs -P "$jobs" -I{} "$0" --run-one {} "$fuzztime" "$parallel" "$private" "$runid"
  r=$((r + 1))
done

echo "result  module  target  fuzztime  execs"
sort "$private/runs/$runid/results.tsv" | awk -F'\t' '{printf "%s  %s  %s  %s  %s\n", $5, $1, $2, $3, $4}'
if grep -q 'CRASHER' "$private/runs/$runid/results.tsv"; then
  echo "NEW CRASHERS under $private/crashers: triage with fz.py intake; do not paste inputs anywhere."
fi
if grep -q 'ERROR' "$private/runs/$runid/results.tsv"; then
  echo "ERROR rows: read the log in $private/runs/$runid (private) before treating them as PASS."
fi
