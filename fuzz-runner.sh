#!/usr/bin/env bash
# fuzz-runner.sh — universal continuous-fuzz rotation runner (native go test -fuzz).
# Config: fuzz.conf beside this script, or $FUZZ_CONF. See README.md and the
# Keyorix project doc claude/2026-09-13-universal-corobix-spec.md.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Both helpers are required: a runner without them cannot classify exits or build
# notification text. Refuse to start rather than run half-working (exit 78 = config error).
for _lib in fuzz-report.sh exit-classify.sh; do
  [ -r "$SCRIPT_DIR/lib/$_lib" ] || { echo "FATAL: $SCRIPT_DIR/lib/$_lib missing (deploy lib/ with the runner)" >&2; exit 78; }
done
# shellcheck source=lib/fuzz-report.sh
source "$SCRIPT_DIR/lib/fuzz-report.sh"
# shellcheck source=lib/exit-classify.sh
source "$SCRIPT_DIR/lib/exit-classify.sh"

log()   { echo "[$(date -u +%FT%TZ)] $*" | tee -a "${LOG_DIR:-/tmp}/rotation.log" >&2; }
# notify <body> [priority] [tags] [title]: an empty body would reach ntfy as the default text
# "triggered" with no host or cause, so never send one; log it instead and send a message that
# names the host. priority is the ntfy level (1 min .. 5 max/urgent, urgent overrides Do Not
# Disturb in the app); tags are ntfy tag names (rendered as emoji); title replaces the default.
# Crashes use notify_crash so they stand out from saturation digests and infra notes.
# Headers stay plain ASCII: ntfy rejects or mangles non-ASCII header values.
notify(){
  [ -n "${NOTIFY_URL:-}" ] || return 0
  local body="$1" prio="${2:-}" tags="${3:-}" title="${4:-}"
  if [ -z "${body//[[:space:]]/}" ]; then
    body="$(hostname): fuzz-runner tried to send an empty notification (bug in the caller; see rotation.log)"
    echo "[$(date -u +%FT%TZ)] notify: empty body replaced" >> "${LOG_DIR:-/tmp}/rotation.log"
  fi
  [ -n "$title" ] || title="fuzz-runner $(hostname)"
  local -a hdr=(-H "Title: $title")
  [ -n "$prio" ] && hdr+=(-H "Priority: $prio")
  [ -n "$tags" ] && hdr+=(-H "Tags: $tags")
  curl -fsS -m 10 "${hdr[@]}" -d "$body" "$NOTIFY_URL" >/dev/null 2>&1 || true
}
# notify_crash <body> <target>: a confirmed crash. Max priority and a siren tag, and the target
# name leads the title so it is readable in the notification shade without opening it.
notify_crash(){ notify "$1" "${NOTIFY_CRASH_PRIORITY:-5}" "rotating_light,skull" "CRASH $2 on $(hostname)"; }
# notify_alert <body> <target>: needs attention but is not a confirmed crash (broken harness,
# a worker killed by a signal with no reproducer).
notify_alert(){ notify "$1" "${NOTIFY_ALERT_PRIORITY:-4}" "warning" "ALERT $2 on $(hostname)"; }

# dur_to_secs <godur> -> integer seconds for an h/m/s go-duration ("1h30m","15m",
# "90s") or a bare integer (already seconds). Unparseable -> 0. (go test -fuzztime
# durations only ever use h/m/s here.)
dur_to_secs() {
  local s="$1" total=0 n
  [[ "$s" =~ ^[0-9]+$ ]] && { echo "$s"; return; }
  n="$(printf '%s' "$s" | grep -oE '[0-9]+h' | grep -oE '[0-9]+')"; [ -n "$n" ] && total=$(( total + n*3600 ))
  n="$(printf '%s' "$s" | grep -oE '[0-9]+m' | grep -oE '[0-9]+')"; [ -n "$n" ] && total=$(( total + n*60 ))
  n="$(printf '%s' "$s" | grep -oE '[0-9]+s' | grep -oE '[0-9]+')"; [ -n "$n" ] && total=$(( total + n ))
  echo "$total"
}

# is_saturated <fn> -> true iff >= CONFIRM_MIN_RUNS recorded runs whose total
# new-coverage growth is at most CONFIRM_MAX_GROWTH (default 0: zero growth, mirrors
# sat_verdict's SATURATED verdict), reading the same $STATE_DIR/sat/<fn> history
# record_saturation writes. By default the whole history counts. With
# CONFIRM_WINDOW=N only the LAST N runs count (and at least N must exist), so a target
# that grew early but has been flat for N runs is judged on what it does now.
# CONFIRM_MAX_GROWTH>0 tolerates a trickle: on a target doing millions of executions
# per slot, 1 or 2 new inputs per slot is noise, not a live frontier. Both knobs are
# opt-in per rig in fuzz.conf; unset, the behavior is unchanged.
is_saturated() {
  local f="$STATE_DIR/sat/$1" n=0 s=0 w="${CONFIRM_WINDOW:-0}" max="${CONFIRM_MAX_GROWTH:-0}"
  [ -r "$f" ] || return 1
  [[ "$w" =~ ^[0-9]+$ ]] || w=0
  [[ "$max" =~ ^[0-9]+$ ]] || max=0
  n="$(awk 'END{print NR+0}' "$f")"
  if [ "$w" -gt 0 ]; then
    [ "$n" -ge "$w" ] || return 1
    s="$(tail -n "$w" "$f" | awk '{t+=$1} END{print t+0}')"
  else
    s="$(awk '{t+=$1} END{print t+0}' "$f")"
  fi
  [ "$n" -ge "${CONFIRM_MIN_RUNS:-3}" ] && [ "$s" -le "$max" ]
}

# measured_exec_rate <fn> -> execs/sec from the target's last run (its last NON-zero
# "(K/sec)" tick; the very last tick prints 0/sec, so zeros are skipped), or 0 if
# unknown. The per-target log is append-only, so tail-most is the latest run.
measured_exec_rate() {
  local r
  r="$(grep -aoE '\([0-9]+/sec\)' "$LOG_DIR/$1.log" 2>/dev/null | grep -oE '[0-9]+' | grep -vxE '0' | tail -1)"
  echo "${r:-0}"
}

# measured_warmup_secs <fn> -> seconds Go spent gathering baseline coverage on the
# last run (the "elapsed: Xs, gathering baseline coverage: N/N completed, now
# fuzzing" line — the corpus-replay warm-up that a slice must dwarf), or 0.
measured_warmup_secs() {
  local e
  e="$(grep -aoE 'elapsed: [0-9hms]+, gathering baseline coverage: [0-9]+/[0-9]+ completed, now fuzzing' "$LOG_DIR/$1.log" 2>/dev/null | tail -1 | grep -oE 'elapsed: [0-9hms]+' | grep -oE '[0-9hms]+$')"
  if [ -n "$e" ]; then dur_to_secs "$e"; else echo 0; fi
}

# resolve_duration <FuzzFunc> -> the fuzztime for the next slice.
#
# Baseline (and the default when REWEIGHT_CONFIRM is off): the per-target override
# DURATION_<fn>, else DEFAULT_FUZZTIME. That is the ACTIVE / new-target budget, kept
# in full while a target is still finding coverage.
#
# With REWEIGHT_CONFIRM=on, once a target has gone SATURATED (is_saturated), its
# slice shrinks to a CONFIRMATION slice sized from that target's OWN throughput:
#   confirm = max( CONFIRM_EXEC_BUDGET/exec_rate , warmup*CONFIRM_WARMUP_MULT ,
#                  CONFIRM_MIN_SLICE ),  capped at the configured budget.
# So a saturated fast parser (tens of k execs/s, ~1s warm-up) collapses to ~1-2m,
# while a saturated slow/crypto target (few k/s, or a long warm-up) stays
# proportionally longer: the per-slice switch cost never dominates, and a "0 new
# coverage" verdict still rests on CONFIRM_EXEC_BUDGET fresh execs. Fail-safe — a
# target still finding, or whose throughput isn't measured yet, keeps its full
# configured budget and is never starved.
resolve_duration() {
  local fn="$1" dv="DURATION_${1}" configured rate warmup budget floor confirm cap
  configured="${!dv:-$DEFAULT_FUZZTIME}"
  [ "${REWEIGHT_CONFIRM:-off}" = on ] || { echo "$configured"; return; }
  is_saturated "$fn" || { echo "$configured"; return; }
  rate="$(measured_exec_rate "$fn")"
  [ "$rate" -gt 0 ] 2>/dev/null || { echo "$configured"; return; }
  warmup="$(measured_warmup_secs "$fn")"
  budget=$(( ${CONFIRM_EXEC_BUDGET:-5000000} / rate ))
  floor=$(( warmup * ${CONFIRM_WARMUP_MULT:-10} ))
  confirm="$budget"
  [ "$floor" -gt "$confirm" ] && confirm="$floor"
  [ "${CONFIRM_MIN_SLICE:-60}" -gt "$confirm" ] && confirm="${CONFIRM_MIN_SLICE:-60}"
  cap="$(dur_to_secs "$configured")"
  { [ "$cap" -gt 0 ] && [ "$confirm" -ge "$cap" ]; } && { echo "$configured"; return; }
  echo "${confirm}s"
}

# effective_report_mode -> local|private|pr|issue. The report SINK for a
# confirmed crash reproducer (renamed from CRASH_MODE, still honored as a
# deprecated alias — see main()). pr and issue are PUBLIC: pr opens a PR on the
# source repo, issue opens a GitHub issue on it. NEITHER is allowed for a
# standalone (third-party) module — a crash there is pre-disclosure 0-day
# material. Such a request is downgraded to private (push to the private
# CORPUS_REPO) when one is configured, else to local (on-box only).
# ALLOW_PUBLIC_FOR_STANDALONE=1 (alias: ALLOW_PR_FOR_STANDALONE=1) overrides.
effective_report_mode() {
  local m="${REPORT_MODE:-${CRASH_MODE:-local}}"   # CRASH_MODE = deprecated alias
  if [ "${SOURCE_MODE:-}" = "standalone" ] && { [ "$m" = "pr" ] || [ "$m" = "issue" ]; } \
     && [ "${ALLOW_PUBLIC_FOR_STANDALONE:-${ALLOW_PR_FOR_STANDALONE:-0}}" != "1" ]; then
    if [ -n "${CORPUS_REPO:-}" ]; then echo private; else echo local; fi
    return
  fi
  echo "$m"
}

sync_main() {   # git mode only; MUST be non-fatal (a fetch blip must never take the rig down)
  local i
  for ((i=1; i<=FETCH_RETRIES; i++)); do
    if git fetch "$GIT_REMOTE" "$GIT_BRANCH" -q 2>/dev/null; then
      git checkout "$GIT_BRANCH" -q 2>/dev/null || true
      git reset --hard "$GIT_REMOTE/$GIT_BRANCH" -q
      git clean -fd -q
      return 0
    fi
    log "fetch $GIT_REMOTE/$GIT_BRANCH failed ($i/$FETCH_RETRIES) — retry in $((FETCH_BACKOFF*i))s"
    sleep "$((FETCH_BACKOFF*i))"
  done
  log "fetch still failing — fuzzing existing checkout ($(git rev-parse --short HEAD 2>/dev/null || echo unknown))"
}

# setup_extra_modules: EXTRA_MODULES="cli migrate" (fuzz.conf, space-separated dirs
# relative to MODULE_DIR) opts nested Go modules into the rotation. `go list ./...`
# and a root `go test <import path>` never see a nested module that go.work does
# not `use`, so those modules' Fuzz targets were silently never fuzzed. We write a
# throwaway workspace (outside the checkout, so git sync never touches it) listing
# MODULE_DIR plus each extra module and export GOWORK at it: every later
# `go test <import path>` then resolves unchanged. Trade-off: the workspace builds
# a nested module against the highest dependency versions across the listed
# modules, not strictly its own go.mod pins; the drift-guard keeps those aligned.
setup_extra_modules() {
  [ -n "${EXTRA_MODULES:-}" ] || return 0
  local gv work="$STATE_DIR/extra-modules.go.work" m
  gv="$(awk '$1=="go" {print $2; exit}' "$MODULE_DIR/go.mod" 2>/dev/null)"
  {
    printf 'go %s\n\nuse (\n\t%s\n' "${gv:-1.22}" "$MODULE_DIR"
    for m in $EXTRA_MODULES; do
      if [ -f "$MODULE_DIR/$m/go.mod" ]; then printf '\t%s\n' "$MODULE_DIR/$m"
      else echo "fuzz-runner: EXTRA_MODULES: $MODULE_DIR/$m has no go.mod — skipped" >&2; fi
    done
    printf ')\n'
  } >"$work"
  export GOWORK="$work"
}

# --- taintoverlay targets (FuzzTaint*): opt-in, need the patched-stdlib overlay ---------------
#
# Fuzz targets behind `//go:build taintoverlay` import runtime/taintsink, a std package that
# only exists inside the overlay generated by fuzzguard/taint/cmd/taintoverlay. Plain
# `go test -list` therefore never sees them, and nothing else ran them: they sat unfuzzed
# (keyorix 5, dashdiag 3). With TAINT_OVERLAY_GEN=<path to taintoverlay's main.go> in
# fuzz.conf the runner generates the overlay once per Go toolchain (cached under
# $STATE_DIR/taintoverlay), lists those targets with the overlay, and gives every target
# whose FUZZ_TAGS_<fn> contains taintoverlay `-overlay <json> -vet=off` (vet cannot resolve
# the overlay-only package). TAINT_OVERLAY_JSON can instead point at a ready overlay.json.
# Unset = unchanged behavior.
TAINT_OVERLAY_JSON="${TAINT_OVERLAY_JSON:-}"
TAINT_DIRS=""

# ensure_taint_overlay: sets TAINT_OVERLAY_JSON (or leaves it empty and logs why). The cache
# key carries GOVERSION and a hash of GOROOT: the overlay names absolute paths of the std
# files it replaces, so a moved toolchain (snap revision bump) needs a fresh one.
ensure_taint_overlay() {
  local gen dir key
  if [ -n "${TAINT_OVERLAY_JSON:-}" ] && [ ! -f "$TAINT_OVERLAY_JSON" ]; then
    log "taint: TAINT_OVERLAY_JSON=$TAINT_OVERLAY_JSON does not exist — taint targets disabled"
    TAINT_OVERLAY_JSON=""; return 0
  fi
  [ -z "${TAINT_OVERLAY_JSON:-}" ] || return 0
  gen="${TAINT_OVERLAY_GEN:-}"; [ -n "$gen" ] || return 0
  [ -d "$gen" ] && gen="$gen/main.go"
  [ -f "$gen" ] || { log "taint: TAINT_OVERLAY_GEN=$gen not found — taint targets disabled"; return 0; }
  key="$(go env GOVERSION)-$(go env GOROOT | sha256sum | cut -c1-8)"
  dir="$STATE_DIR/taintoverlay/$key"
  if [ ! -f "$dir/overlay.json" ]; then
    # Anchored patches: the generator fails loudly if this Go version moved an anchor.
    if ! (cd "$(dirname "$gen")" && GOWORK=off go run "$(basename "$gen")" -out "$dir") >"$LOG_DIR/taintoverlay-gen.log" 2>&1; then
      log "taint: overlay generation FAILED for $key (see $LOG_DIR/taintoverlay-gen.log) — taint targets disabled"
      rm -rf "$dir"; return 0
    fi
    log "taint: generated overlay for $key"
  fi
  TAINT_OVERLAY_JSON="$dir/overlay.json"
}

# discover_taint_extra <pkg> <plain-listing>: when <pkg> has *_test.go files behind the
# taintoverlay tag, list again with the overlay and emit the targets the plain listing lacks.
discover_taint_extra() {
  local pkg="$1" plain="$2" pdir tl rc fn
  [ -n "${TAINT_OVERLAY_JSON:-}" ] || return 0
  if [ -z "$TAINT_DIRS" ]; then
    TAINT_DIRS="$(grep -rl --include='*_test.go' -E '^//go:build .*taintoverlay' "$MODULE_DIR" 2>/dev/null | xargs -n1 dirname 2>/dev/null | sort -u)"
    [ -n "$TAINT_DIRS" ] || TAINT_DIRS="-"
  fi
  pdir="$(go list -f '{{.Dir}}' "$pkg" 2>/dev/null)"
  { [ -n "$pdir" ] && printf '%s\n' "$TAINT_DIRS" | grep -qxF "$pdir"; } || return 0
  tl="$(go test -tags taintoverlay -overlay "$TAINT_OVERLAY_JSON" -vet=off -list '^Fuzz' "$pkg" 2>&1)"; rc=$?
  if [ "$rc" -ne 0 ]; then
    log "discover: WARNING — cannot list taintoverlay targets in $pkg (go test -list rc=$rc): $(printf '%s\n' "$tl" | grep -v '^Fuzz' | grep -m1 -iE 'error|fatal|cannot|undefined|not found|FAIL' | cut -c1-160)"
    return 0
  fi
  printf '%s\n' "$tl" | grep '^Fuzz' | while IFS= read -r fn; do
    printf '%s\n' "$plain" | grep -qxF "$fn" || printf '%s|%s\n' "$pkg" "$fn"
  done
}

# tag_flags <tags> -> fills TAG_FLAGS: -tags <tags>, plus -overlay/-vet=off when the tag set
# contains taintoverlay and an overlay is available. Empty tags -> empty array.
TAG_FLAGS=()
tag_flags() {
  local tags="$1"
  TAG_FLAGS=()
  [ -n "$tags" ] || return 0
  TAG_FLAGS=(-tags "$tags")
  case ",$tags," in
    *,taintoverlay,*) [ -z "${TAINT_OVERLAY_JSON:-}" ] || TAG_FLAGS+=(-overlay "$TAINT_OVERLAY_JSON" -vet=off) ;;
  esac
}

discover() {    # emit "pkg|Func"; drift-proof (same go test -list CI uses)
  local pkg m modpath
  local listing rc
  while IFS= read -r pkg; do
    # A package whose tests do not compile (missing cgo headers, a bad import, a build
    # tag) lists nothing, and with stderr discarded its targets used to vanish from the
    # rotation without a trace (internal/crypto: no openssl headers on the rig, targets
    # unfuzzed for weeks). Say so, once per discovery, and keep going.
    listing="$(go test -list '^Fuzz' "$pkg" 2>&1)"; rc=$?
    if [ "$rc" -ne 0 ]; then
      log "discover: WARNING — cannot list fuzz targets in $pkg (go test -list rc=$rc); its targets are NOT in the rotation: $(printf '%s\n' "$listing" | grep -v '^Fuzz' | grep -m1 -iE 'error|fatal|cannot|undefined|not found|FAIL' | cut -c1-160)"
      continue
    fi
    printf '%s\n' "$listing" | grep '^Fuzz' | while IFS= read -r fn; do
      printf '%s|%s\n' "$pkg" "$fn"
    done
    discover_taint_extra "$pkg" "$listing"
  done < <(go list ./... 2>/dev/null
    # Nested modules from EXTRA_MODULES are not matched by ./... — list each by import path.
    for m in ${EXTRA_MODULES:-}; do
      modpath="$(awk '$1=="module" {print $2; exit}' "$MODULE_DIR/$m/go.mod" 2>/dev/null)"
      [ -n "$modpath" ] && go list "$modpath/..." 2>/dev/null
    done)
}

# --- FUZZ_PREBUILT mode (opt-in via fuzz.conf; default off = unchanged behavior) ---
#
# Line ~413's `go test "$pkg" ... -fuzz=...` recompiles the package's test binary
# on EVERY slice, and discover()'s `go test -list` recompiles again every
# rotation lap — both pay a full build per invocation. FUZZ_PREBUILT=1 builds
# each fuzz-target package's test binary ONCE per commit (`go test -c`), lists
# its targets ONCE from that binary (`<pkg>.test -test.list='^Fuzz'`), and then
# execs that same binary directly for every slice with the identical -test.*
# flags `go test` itself passes — captured for real via `go test -x` against a
# real target (see the Part 2 report for the exact trace):
#   -test.paniconexit0
#   -test.fuzzcachedir=$(go env GOCACHE)/fuzz/<full import path>
#   -test.timeout=10m0s   (go test's own built-in default; empirically
#                          INDEPENDENT of -fuzztime — verified unchanged with
#                          -fuzztime up to 1h30m, because fuzz mode's watchdog
#                          is per-input, not per-invocation)
#   -test.run / -test.fuzz / -test.parallel / -test.fuzztime  (from go test's
#                          own -run/-fuzz/-parallel/-fuzztime)
# Working directory is the package's own source dir (matching go test, which
# cd's there before running) so testdata/fuzz seeds and crasher writes land in
# exactly the same place either mode is used. $GOFLAGS propagates to `go test
# -c` for free via normal environment inheritance — nothing extra to pass.
#
# A build failure on a new commit is logged and NEVER promoted: the rig keeps
# fuzzing (and listing from) the last successfully-built generation and retries
# on the next sync. If no generation has EVER built successfully, discovery and
# execution fall back to the classic go-test path for that cycle — this never
# exits or crash-loops the service over a bad commit.

PREBUILT_ACTIVE_SHA=""   # key of the currently-usable prebuilt generation, or "" if none yet

# prebuilt_dir -> the dedicated binaries root. MUST live outside $(go env
# GOCACHE): Go's own build-cache trimming can evict files under GOCACHE, and a
# prebuilt .test binary disappearing out from under a running rig is exactly
# the failure mode this exists to avoid.
prebuilt_dir() { echo "${PREBUILT_DIR:-${MODULE_DIR}-prebuilt}"; }

# prebuilt_key -> a string that changes exactly when the source does. git SHA
# when MODULE_DIR is a git checkout (every git-mode rig, and most standalone
# ones); otherwise a content hash of go.mod+go.sum+every .go file's bytes
# (portable — no stat(1)/find -printf format differences between BSD and GNU).
prebuilt_key() {
  local sha
  sha="$(git -C "$MODULE_DIR" rev-parse HEAD 2>/dev/null)"
  if [ -n "$sha" ]; then echo "$sha"; return; fi
  find "$MODULE_DIR" -name '*.go' -print0 2>/dev/null | sort -z | xargs -0 cat 2>/dev/null |
    cat "$MODULE_DIR/go.mod" "$MODULE_DIR/go.sum" - 2>/dev/null | sha256sum | cut -d' ' -f1
}

# prebuilt_slug <pkg> -> filesystem-safe name for a package's binary/list files.
prebuilt_slug() { printf '%s' "$1" | tr '/' '_'; }

# env_slug <s> -> s with every character that isn't [A-Za-z0-9_] replaced by
# '_' -- unlike prebuilt_slug (which only replaces '/' and is used to build
# FILESYSTEM paths, where a dot is perfectly legal), this builds a valid bash
# identifier out of an arbitrary Go package import path, which routinely
# contains dots (github.com/..., example.com/...) -- used only for the
# MINIMIZE_TIME_<slug> override variable name below.
env_slug() { printf '%s' "$1" | tr -c 'A-Za-z0-9_' '_'; }

# target_tags <fn> -> the Go build tag(s) FUZZ_TAGS_<fn> in fuzz.conf asks for, or empty.
# A reviewed, per-target knob (like ENV_<fn>): the tag changes what the code under test does
# (e.g. keyorix_fuzz_fastkdf: PBKDF2 with few rounds), so it is NEVER global. Only
# [A-Za-z0-9_,.] is accepted; anything else is ignored.
target_tags() {
  local var="FUZZ_TAGS_${1}" v
  v="${!var:-}"
  [[ "$v" =~ ^[A-Za-z0-9_,.]+$ ]] && printf '%s' "$v"
  return 0
}

# tag_slug <tags> -> filesystem-safe name for a tagged test binary.
tag_slug() { printf '%s' "$1" | tr -c 'A-Za-z0-9_' '_'; }

# prebuilt_build <sha> -> builds every fuzz-target package's test binary + its
# authoritative target list into a STAGING dir, then atomically renames it into
# place only on FULL success. On any package's build/list failure it removes
# the staging dir and returns nonzero — a partial generation is never promoted.
prebuilt_build() {
  local sha="$1" root staging pkg dir slug bin ok=1 tf mb tfn tg tgs
  root="$(prebuilt_dir)"; staging="$root/.building-$sha"
  rm -rf "$staging"; mkdir -p "$staging"
  : > "$staging/manifest.tsv"
  while IFS='|' read -r dir pkg; do
    [ -n "$pkg" ] || continue
    shopt -s nullglob; tf=("$dir"/*_test.go); shopt -u nullglob
    [ "${#tf[@]}" -gt 0 ] || continue
    grep -qE '^func Fuzz[A-Za-z0-9_]*\(' "${tf[@]}" 2>/dev/null || continue
    slug="$(prebuilt_slug "$pkg")"; bin="$staging/$slug.test"
    # -fuzz='^Fuzz$' at BUILD time is required, not cosmetic: `go test` only sets
    # cmd/go's internal FuzzInstrument (-> -d=libfuzzer, the coverage-counter
    # instrumentation the fuzzing engine's mutation guidance depends on) when
    # -fuzz is non-empty (cmd/go/internal/test/test.go: `if testFuzz != ""`).
    # `go test -c` alone builds a binary that runs -fuzz uninstrumented — proven
    # empirically: it prints "warning: ... not built with coverage
    # instrumentation ... fuzzing will run without coverage guidance" and does
    # dumb/random fuzzing (no corpus growth at all in a real run). The pattern
    # here never needs to match anything real — -c never executes a fuzz
    # session, it only flips this one build-time switch for the whole package.
    if ! go test -c -fuzz='^Fuzz$' -o "$bin" "$pkg" >>"$LOG_DIR/prebuilt-build.log" 2>&1; then
      log "prebuilt: BUILD FAILED for $pkg (sha=$sha) — see $LOG_DIR/prebuilt-build.log"
      ok=0; break
    fi
    if ! "$bin" -test.list='^Fuzz' >"$staging/$slug.targets" 2>>"$LOG_DIR/prebuilt-build.log"; then
      log "prebuilt: -test.list FAILED for $pkg (sha=$sha)"
      ok=0; break
    fi
    # Per-target tagged variants (FUZZ_TAGS_<fn>): one extra binary per distinct tag set used
    # by this package's targets. A failed tagged build is logged and skipped, never fatal:
    # run_slice falls back to the plain binary for that target.
    tgs=" "
    while IFS= read -r tfn; do
      tg="$(target_tags "$tfn")"
      [ -n "$tg" ] || continue
      case "$tgs" in *" $tg "*) continue ;; esac
      tgs="$tgs$tg "
      tag_flags "$tg"
      if ! go test -c "${TAG_FLAGS[@]}" -fuzz='^Fuzz$' -o "$staging/$slug.tag_$(tag_slug "$tg").test" "$pkg" >>"$LOG_DIR/prebuilt-build.log" 2>&1; then
        log "prebuilt: tagged build (-tags $tg) FAILED for $pkg (sha=$sha) — its tagged targets run untagged"
        rm -f "$staging/$slug.tag_$(tag_slug "$tg").test"
      fi
    done < "$staging/$slug.targets"
    printf '%s\t%s\t%s\n' "$pkg" "$slug" "$dir" >>"$staging/manifest.tsv"
    # Coverage-map size for the minimize-time cap (see minimize_cap_for). The
    # binary is already instrumented, so this is one nm pass; a miss just means
    # "unknown" and never fails the generation.
    mb="$(mapsize_of_bin "$bin")"
    [ -n "$mb" ] && printf '%s\t%s\n' "$pkg" "$mb" >>"$staging/mapsizes.tsv"
  done < <(go list -f '{{.Dir}}|{{.ImportPath}}' ./... 2>/dev/null)

  if [ "$ok" -eq 1 ] && [ -s "$staging/manifest.tsv" ]; then
    touch "$staging/.ok"
    rm -rf "${root:?}/${sha:?}"
    mv "$staging" "$root/$sha"
    return 0
  fi
  log "prebuilt: build for sha=$sha did not complete cleanly — discarding staging dir"
  rm -rf "$staging"
  return 1
}

# prebuilt_prune -> keep only the current generation + the most recently-built
# other one. Directory mtimes are set once at `mv`-into-place time (a rename
# does not touch a directory's own mtime on any POSIX filesystem this runs on),
# so "newest by mtime" is exactly "most recently successfully built" — the
# generation this function is called right after building is always #1.
prebuilt_prune() {
  local root old; root="$(prebuilt_dir)"
  [ -d "$root" ] || return 0
  find "$root" -maxdepth 1 -mindepth 1 -type d -name '.building-*' -exec rm -rf {} + 2>/dev/null
  # shellcheck disable=SC2012  # a handful of sibling dirs, no adversarial names expected
  while IFS= read -r old; do
    [ -n "$old" ] && rm -rf "${root:?}/${old:?}"
  done < <(ls -1t "$root" 2>/dev/null | tail -n +3)
}

# prebuilt_ensure -> makes PREBUILT_ACTIVE_SHA name a generation with a valid
# .ok marker for the CURRENT source. Cheap (no build) when nothing changed.
prebuilt_ensure() {
  local sha root; sha="$(prebuilt_key)"; root="$(prebuilt_dir)"
  if [ -f "$root/$sha/.ok" ]; then
    PREBUILT_ACTIVE_SHA="$sha"
    return 0
  fi
  log "prebuilt: building generation for sha=$sha"
  if prebuilt_build "$sha"; then
    PREBUILT_ACTIVE_SHA="$sha"
    prebuilt_prune
    return 0
  fi
  if [ -n "$PREBUILT_ACTIVE_SHA" ]; then
    log "prebuilt: keeping previous generation sha=$PREBUILT_ACTIVE_SHA — will retry sha=$sha next sync"
  else
    log "prebuilt: no generation has ever built successfully — falling back to go test for this cycle"
  fi
  return 1
}

# prebuilt_list_targets -> "pkg|Func" lines from PREBUILT_ACTIVE_SHA's manifest.
prebuilt_list_targets() {
  local root pkg slug dir fn
  root="$(prebuilt_dir)/$PREBUILT_ACTIVE_SHA"
  [ -f "$root/manifest.tsv" ] || return 0
  while IFS=$'\t' read -r pkg slug dir; do
    [ -n "$pkg" ] || continue
    while IFS= read -r fn; do
      [ -n "$fn" ] && printf '%s|%s\n' "$pkg" "$fn"
    done < "$root/$slug.targets"
  done < "$root/manifest.tsv"
}

# prebuilt_pkg_info <pkg> -> "slug<TAB>dir" from PREBUILT_ACTIVE_SHA's manifest,
# or empty if <pkg> isn't in it.
prebuilt_pkg_info() {
  awk -F'\t' -v p="$1" '$1==p {print $2"\t"$3; exit}' "$(prebuilt_dir)/$PREBUILT_ACTIVE_SHA/manifest.tsv" 2>/dev/null
}

# discover_targets -> discover() itself when FUZZ_PREBUILT is off (the
# unchanged default); otherwise ensure a prebuilt generation is current and
# list from it, falling back to discover() for one cycle if no generation has
# ever built successfully.
discover_targets() {
  if [ "${FUZZ_PREBUILT:-0}" = 1 ]; then
    if prebuilt_ensure; then
      prebuilt_list_targets
      return
    fi
  fi
  discover
}

# --- Minimize-time cap for heavy coverage maps (opt-in via MINIMIZE_CAP=on) ---
#
# Go's fuzz engine minimizes every new interesting input for up to 60s by
# default, and each minimization step re-scans the WHOLE coverage-counter map.
# A package that transitively imports a lot (keyorix internal/core, server/http,
# ...) has a 250-480 KB map, and on those packages minimization measurably
# stalls the run: 19% and 51% of wall time on two pure internal/core targets,
# 67% on the stateful HTTP sequence fuzzer. Capping it at MINIMIZE_CAP_VALUE
# (default 100x = 100 attempts) removed the stall entirely on the pure targets
# and cut the stateful one to 30%, with byte-identical coverage under the
# default, 100x and 0 on all three (Keyorix project doc
# claude/2026-09-23-coverage-map-leaf-package-ab-results.md). Small-map
# packages (csvsafe ~5 KB, netutil ~18-43 KB) showed no stall, so the cap is
# applied only above MINIMIZE_CAP_THRESHOLD bytes of map.
#
# The map size is MEASURED, never hand-maintained: it is the distance between
# the linker symbols internal/fuzz._counters and internal/fuzz._ecounters in an
# INSTRUMENTED test binary (`go test -c -fuzz=...`; a plain -c build has none).
# FUZZ_PREBUILT=1 records it while building each generation (mapsizes.tsv next
# to manifest.tsv, free: the binary is already there). Otherwise it is measured
# on first use per (source key, package), cached under $STATE_DIR/mapsize/, so
# it tracks every commit on its own. Unknown size (build or nm failure) = no
# cap, logged: this must never stop the rig fuzzing.

# mapsize_of_bin <test-binary> -> coverage-map bytes, or nothing if the binary
# has no fuzz counters (uninstrumented) or can't be read.
mapsize_of_bin() {
  local a b
  read -r a b < <(go tool nm "$1" 2>/dev/null | awk '
    $NF=="internal/fuzz._counters"  {a=$1}
    $NF=="internal/fuzz._ecounters" {b=$1}
    END {if (a!="" && b!="") print a, b}')
  [ -n "${a:-}" ] && [ -n "${b:-}" ] || return 0
  echo $(( 16#$b - 16#$a ))
}

# pkg_map_bytes <pkg> -> the package's coverage-map bytes, or nothing if unknown.
pkg_map_bytes() {
  local pkg="$1" v key slug dir tmp
  if [ "${FUZZ_PREBUILT:-0}" = 1 ] && [ -n "$PREBUILT_ACTIVE_SHA" ]; then
    v="$(awk -F'\t' -v p="$pkg" '$1==p {print $2; exit}' "$(prebuilt_dir)/$PREBUILT_ACTIVE_SHA/mapsizes.tsv" 2>/dev/null)"
    [ -n "$v" ] && { echo "$v"; return 0; }
  fi
  key="$(prebuilt_key)"; slug="$(prebuilt_slug "$pkg")"
  dir="$STATE_DIR/mapsize/$key"
  if [ -f "$dir/$slug" ]; then
    v="$(cat "$dir/$slug" 2>/dev/null)"; [ "$v" = "-" ] || echo "$v"; return 0
  fi
  mkdir -p "$dir"; tmp="$dir/.$slug.test.$$"
  v=""
  if go test -c -fuzz='^Fuzz$' -o "$tmp" "$pkg" >>"$LOG_DIR/mapsize-build.log" 2>&1; then
    v="$(mapsize_of_bin "$tmp")"
  fi
  rm -f "$tmp"
  # "-" caches an unknown result too, so a package that won't build instrumented
  # isn't rebuilt on every slice of this commit.
  echo "${v:--}" > "$dir/$slug"
  # Keep only this key's cache (plus the one just written); old commits pile up otherwise.
  find "$STATE_DIR/mapsize" -mindepth 1 -maxdepth 1 -type d ! -name "$key" -exec rm -rf {} + 2>/dev/null
  [ -n "$v" ] && echo "$v"
  return 0
}

# minimize_cap_for <pkg> [fn] -> the -fuzzminimizetime value to pass for <pkg>, or
# nothing (keep Go's default). Pure decision given pkg_map_bytes.
#
# A per-package override wins over the computed default: MINIMIZE_TIME_<slug>
# (env_slug's identifier-safe form of pkg -- e.g. pkg
# github.com/keyorixhq/keyorix/server/http becomes
# MINIMIZE_TIME_github_com_keyorixhq_keyorix_server_http=0 or =10x; NOT the
# same slug prebuilt_slug/pkg_map_bytes use for filesystem paths, since a
# valid bash variable name can't contain the dots a Go import path routinely
# has). This exists because the default,
# uniform 100x was measured on PURE targets only (2026-09-23 A/B doc); the
# one STATEFUL target measured there (server/http's HTTP sequence fuzzer)
# only dropped from 66.7% to 30.3% stalled at 100x -- a stateful, heavy
# package may need a different cap (10x, or 0 to disable minimization
# entirely) once a real rig's numbers are in, without changing the global
# default every other (pure) package still benefits from. Still gated on
# MINIMIZE_CAP=on -- this overrides WHICH value is used, not whether the
# feature is on at all.
minimize_cap_for() {
  [ "${MINIMIZE_CAP:-off}" = on ] || return 0
  local pkg="$1" fn="${2:-}" ov bytes rate
  ov="MINIMIZE_TIME_$(env_slug "$pkg")"
  if [ -n "${!ov:-}" ]; then
    echo "${!ov}"
    return 0
  fi
  # Slow targets (optional 2nd arg = the fuzz function): a minimization step costs
  # one execution, so at a few executions per second the default 60 s is spent on
  # one input and the engine counts no executions meanwhile. Measured on both rigs
  # (2026-11-29): 45 of 376 keyorix and 15 of 140 dashdiag targets were idle for
  # at least 30% of their slice, the slowest ones for 60 to 91%. A target whose last
  # measured rate is below MINIMIZE_SLOW_RATE gets MINIMIZE_SLOW_VALUE. Unknown rate
  # (0) = no slow cap; the map-size rule below still applies.
  if [ -n "$fn" ]; then
    rate="$(measured_exec_rate "$fn")"
    if [ "$rate" -gt 0 ] 2>/dev/null && [ "$rate" -lt "${MINIMIZE_SLOW_RATE:-100}" ]; then
      echo "${MINIMIZE_SLOW_VALUE:-10x}"
      return 0
    fi
  fi
  bytes="$(pkg_map_bytes "$pkg")"
  [[ "$bytes" =~ ^[0-9]+$ ]] || return 0
  [ "$bytes" -gt "${MINIMIZE_CAP_THRESHOLD:-100000}" ] && echo "${MINIMIZE_CAP_VALUE:-100x}"
  return 0
}

# --- Concurrent-target mode (opt-in via CONCURRENT_TARGETS=on) ---------------
#
# Some targets are fundamentally exec-cost-bound (real DB writes, PBKDF2,
# fsync per iteration): raising -parallel within their OWN go-test process
# barely moves execs/s, because the bottleneck is the shared DB
# handle/file/KDF path every worker goroutine serializes on, not CPU. On a
# multi-core rig that leaves cores idle while one slow target's single
# go-test process fuzzes alone for its whole slice. When on, the runner uses
# the exec-rate history it already records (measured_exec_rate, the same
# history resolve_duration/is_saturated read) to recognize a target as
# "slow", and if the CURRENT rotation target is slow, runs it alongside up
# to CONCURRENT_MAX_TARGETS-1 OTHER slow targets as separate go-test
# processes for the same slice, instead of one at a time.
#
# Grouping is deliberately CONTIGUOUS-ONLY: a group is TARGETS[i..i+k), never
# an arbitrary scan-and-pick across the whole rotation. This keeps "advance i
# by the group size" a correct, in-bounds forward step (the caller's
# resume-position bookkeeping is unaffected by which OTHER targets happen to
# be slow elsewhere in the list), and it never wraps past the end of
# TARGETS -- a group straddling the wrap would re-enter index 0's
# sync/corpus-sync/rediscovery reset mid-group, which this avoids entirely
# by capping the window at len(TARGETS). The tradeoff: two slow targets that
# aren't adjacent in the (sorted) target list are never grouped together.
# That is a real limitation of this v1, not an oversight -- broadening it to
# a non-contiguous pick would need the caller to track and skip specific
# consumed indices out of order instead of a single forward advance, which
# is meaningfully more state to get right for a first cut behind a
# default-off flag.
#
# A target with NO measured rate yet (0, "unknown") is never treated as
# slow -- only a CONFIRMED-slow target (from a prior run) can trigger
# grouping, so a brand-new target's first run is never affected.

# is_slow_target <fn> -> 0 (slow) iff fn has a nonzero measured exec rate
# below CONCURRENT_SLOW_THRESHOLD execs/s; 1 otherwise (including "unknown").
is_slow_target() {
  local fn="$1" rate
  rate="$(measured_exec_rate "$fn")"
  [ "$rate" -gt 0 ] 2>/dev/null || return 1
  [ "$rate" -lt "${CONCURRENT_SLOW_THRESHOLD:-20}" ]
}

# pick_group_size <i> -> how many of TARGETS[i..] (>= 1) to run together this
# round. 1 (no grouping) unless CONCURRENT_TARGETS=on, TARGETS[i] is itself
# slow, and one or more IMMEDIATELY FOLLOWING entries are also slow (see the
# contiguous-only rationale above), up to CONCURRENT_MAX_TARGETS (default 3,
# floored at 2 -- a "group" of 1 is a no-op by construction and isn't a
# valid request). Reads the global TARGETS array set up by main().
pick_group_size() {
  local i="$1" n="${#TARGETS[@]}" cap="${CONCURRENT_MAX_TARGETS:-3}" j size=1
  [ "${CONCURRENT_TARGETS:-off}" = on ] || { echo 1; return; }
  [ "$cap" -ge 2 ] || cap=2
  is_slow_target "${TARGETS[$i]##*|}" || { echo 1; return; }
  for (( j = i + 1; j < n && size < cap; j++ )); do
    is_slow_target "${TARGETS[$j]##*|}" || break
    size=$(( size + 1 ))
  done
  echo "$size"
}

# run_target_group <i> <gsize> -> runs TARGETS[i..i+gsize) for this
# rotation round: each member's own resolve_duration/minimize_cap_for
# (targets in a group are not assumed to share a duration or minimize-time
# override), launched concurrently as separate go-test processes when
# gsize>1 (exactly run_slice's existing invocation, just backgrounded and
# waited on instead of run serially -- same per-target log file, same
# fuzzcachedir, same everything else), then applies the SAME crash-check +
# reverify + record_saturation handling the runner has always done, once
# per group member. Does NOT touch POS_FILE or i -- the caller resolves and
# persists the group size BEFORE calling this, so a kill mid-group still
# resumes at the correct next position exactly as a kill mid-single-target
# slice always has.
run_target_group() {
  local i="$1" gsize="$2" gi gentry gpkg gfn gdur gmt gmbytes newrepro idx rc wkmsg usig
  local -a group_fns=() pids=() offs=()
  for (( gi = 0; gi < gsize; gi++ )); do
    group_fns+=("${TARGETS[$((i + gi))]}")
  done
  [ "$gsize" -gt 1 ] && log "=== concurrent group (${gsize}): ${group_fns[*]} ==="
  for gentry in "${group_fns[@]}"; do
    gpkg="${gentry%%|*}"; gfn="${gentry##*|}"
    gdur="$(resolve_duration "$gfn")"
    gmt=""
    if [ "$MINIMIZE_CAP" = on ]; then
      gmbytes="$(pkg_map_bytes "$gpkg")"
      gmt="$(minimize_cap_for "$gpkg" "$gfn")"
    fi
    [ "$gsize" -eq 1 ] && log "=== fuzzing $gfn ($gpkg) for $gdur${gmt:+ minimizetime=$gmt (map ${gmbytes}B)} ==="
    offs+=("$(wc -c < "$LOG_DIR/${gfn}.log" 2>/dev/null || echo 0)")
    snapshot_repro_files "$gfn"
    # Freeze instrumentation: fuzzutil's stall monitor appends one line per detected
    # process freeze to this file (see stall_summary). Truncated per slice.
    mkdir -p "$LOG_DIR/stalls"; : >"$LOG_DIR/stalls/${gfn}.stalls"
    ( FUZZ_STALL_LOG="$LOG_DIR/stalls/${gfn}.stalls" run_slice "$gpkg" "$gfn" "$gdur" "$gmt" >>"$LOG_DIR/${gfn}.log" 2>&1 ) &
    pids+=("$!")
  done
  for idx in "${!pids[@]}"; do
    wait "${pids[$idx]}"; rc=$?
    gentry="${group_fns[$idx]}"; gpkg="${gentry%%|*}"; gfn="${gentry##*|}"
    newrepro="$(new_repro_files "$gfn")"
    if is_signal_death "$rc"; then
      log "$gfn ($gpkg): process died by $(classify_exit "$rc" | cut -d: -f3) (exit $rc) — OS-level kill, not a Go panic. Likely a crash reached across a cgo boundary, or an OOM kill."
    fi
    if [ -n "$newrepro" ]; then
      if [ "${REVERIFY_CRASH:-on}" = on ] && ! reproducer_reverifies "$gfn" "$gpkg"; then
        case "$REVERIFY_CLASS" in
          flaky) rdesc="failed 1 of 2 cold single-input replays (flaky: ${REVERIFY_MSG:-no failure line}) but not the whole-function replay" ;;
          none)  rdesc="did NOT re-fail on ${REVERIFY_RUNS:-1}x whole-function replay (no reproducer file to replay cold)" ;;
          *)     rdesc="did NOT re-fail on 2 cold single-input replays or ${REVERIFY_RUNS:-1}x whole-function replay (transient worker death)" ;;
        esac
        [ "$REVERIFY_SUPPRESSED" != 1 ] || rdesc="did NOT re-fail: the whole-function replay timed out (load) but all $REVERIFY_SUPPRESSED_INPUTS saved inputs pass alone"
        log "$gfn: reproducer $rdesc, not alerting (local copy kept in $FINDINGS_DIR/$gfn)"
        usig="$(slice_failure_signature "$gfn" "${offs[$idx]:-0}")"
        quarantine_unverified "$gfn" "$usig"
        report_recurring_unverified "$gfn" "$usig" "$REVERIFY_CLASS" "$REVERIFY_MSG"
      else
        case "$REVERIFY_CLASS" in
          deterministic) log "$gfn: reproducer fails on cold single-input replay 2 of 2 (deterministic): ${REVERIFY_MSG:-no failure line}" ;;
          flaky)         log "$gfn: reproducer fails on cold single-input replay 1 of 2 (flaky): ${REVERIFY_MSG:-no failure line}" ;;
        esac
        handle_crash "$gfn" "$gpkg" "$rc"
      fi
    elif is_signal_death "$rc"; then
      report_signal_death "$gfn" "$gpkg" "$rc"
    elif wkmsg="$(worker_killed_no_crash_message "$gfn" "${offs[$idx]:-0}")"; then
      report_worker_killed_no_crash "$gfn" "$gpkg" "$wkmsg"
    elif [ "$rc" -ne 0 ]; then
      report_nonrepro_exit "$gfn" "$rc" "${offs[$idx]:-0}"
    fi
    record_saturation "$gfn"
    stall_summary "$gfn"
  done
}

# seed_failure_message <fn> <offset> -> prints the first Go failure line and returns 0 when the
# slice output appended to $LOG_DIR/<fn>.log after byte <offset> shows the fuzz target failing on
# its own SEED corpus ("failure while testing seed corpus entry"). That failure is deterministic
# (it replays every rotation), so it means the harness or target is broken, NOT infra/timeout.
# Only this slice's output is examined: the log is append-only across rotations.
seed_failure_message() {
  local fn="$1" off="${2:-0}" out
  out="$(tail -c +"$((off + 1))" "$LOG_DIR/${fn}.log" 2>/dev/null)"
  printf '%s\n' "$out" | grep -q 'failure while testing seed corpus entry' || return 1
  printf '%s\n' "$out" | grep -m1 -E '^[[:space:]]+[A-Za-z0-9_./-]+\.go:[0-9]+:' | sed -E 's/^[[:space:]]+//' | cut -c1-300
  return 0
}

# report_nonrepro_exit <fn> <rc> <offset>: a non-zero exit with no reproducer file. A seed-corpus
# failure is alerted (once per target per day, so a permanently broken target cannot spam);
# anything else keeps the old "infra/timeout, logged not alerted" behaviour.
report_nonrepro_exit() {
  local fn="$1" rc="$2" off="${3:-0}" msg stamp today
  if msg="$(seed_failure_message "$fn" "$off")"; then
    log "$fn: SEED CORPUS FAILURE (exit $rc) — deterministic, harness/target broken, not infra: ${msg:-no failure line captured}"
    today="$(date -u +%Y-%m-%d)"
    stamp="${STATE_DIR:-.}/seedfail-${fn}"
    if [ "$(cat "$stamp" 2>/dev/null)" != "$today" ]; then
      printf '%s\n' "$today" > "$stamp" 2>/dev/null || true
      notify_alert "HARNESS BROKEN: $fn fails on its own seed corpus on $(hostname) — ${msg:-see $LOG_DIR/${fn}.log}" "$fn"
    fi
  else
    log "$fn exited $rc with no reproducer — infra/timeout, logged not alerted"
  fi
}

# report_signal_death <fn> <pkg> <rc>: go test -fuzz was killed outright by a signal and left no
# testdata/fuzz reproducer. Unlike report_nonrepro_exit's seed-corpus-or-silent-infra split, this
# is never downgraded to silent — an OS-level kill (not a Go panic) with nothing saved is the one
# case where the triggering input can be lost entirely if no one looks at this run. Detect-only:
# this does NOT bisect the corpus to find which input caused it (see lib/exit-classify.sh's header
# for why not — that would mean one subprocess per fuzz execution, the opposite of what makes
# go test -fuzz fast).
report_signal_death() {
  local fn="$1" pkg="$2" rc="$3" cls name
  cls="$(classify_exit "$rc")"; name="${cls##*:}"
  log "$fn ($pkg): KILLED BY $name (exit $rc) with NO testdata/fuzz reproducer saved — OS-level death, not a Go panic; likely a cgo-boundary crash or an OOM kill. The triggering input may be gone; see $LOG_DIR/${fn}.log."
  notify_alert "$(fuzz_report_msg "signal-death" "$fn" "$pkg" "" "killed by $name (exit $rc), no reproducer saved")" "$fn"
}

# worker_killed_no_crash_message <fn> <offset> -> prints Go's own explanation line and returns 0
# when the slice output appended to $LOG_DIR/<fn>.log after byte <offset> shows internal/fuzz's
# own "no crash will be recorded" message. go test -fuzz's coordinator deliberately declines to
# save a reproducer when a worker is killed by a signal it doesn't consider crash-indicative --
# SIGKILL, SIGHUP -- because the kernel OOM killer or an external supervisor, not the fuzzed
# input, is the likely cause (internal/fuzz/worker.go's isCrashSignal: SIGILL/SIGTRAP/SIGABRT/
# SIGBUS/SIGFPE/SIGSEGV/SIGPIPE DO get a reproducer saved as an ordinary crash; SIGKILL/SIGHUP/
# anything else does NOT). This is the real version of the gap report_signal_death only partly
# covers: under NORMAL (non-FUZZ_PREBUILT) go test -fuzz, the go command's own test driver
# absorbs a worker's SIGKILL into a clean rc=1 at the shell level -- is_signal_death never sees
# rc>128 for this -- so this is the one place a genuine OOM-killed or externally-killed cgo-
# boundary worker is actually caught instead of falling through to report_nonrepro_exit's silent
# "infra/timeout, logged not alerted" branch. Only this slice's output is examined, same
# convention as seed_failure_message.
worker_killed_no_crash_message() {
  local fn="$1" off="${2:-0}" out
  out="$(tail -c +"$((off + 1))" "$LOG_DIR/${fn}.log" 2>/dev/null)"
  printf '%s\n' "$out" | grep -q 'no crash will be recorded' || return 1
  printf '%s\n' "$out" | grep -m1 'no crash will be recorded' | sed -E 's/^[[:space:]]+//' | cut -c1-300
  return 0
}

# report_worker_killed_no_crash <fn> <pkg> <msg>: see worker_killed_no_crash_message above.
# Never downgraded to silent, for the same reason report_signal_death isn't: the triggering
# input can be gone entirely, and this is specifically the case Go itself chose not to keep it.
report_worker_killed_no_crash() {
  local fn="$1" pkg="$2" msg="$3"
  log "$fn ($pkg): $msg — go's own fuzz coordinator declined to save a reproducer (not treated as crash-indicative, e.g. SIGKILL/SIGHUP); likely an OOM kill or external supervisor. The triggering input may be gone; see $LOG_DIR/${fn}.log."
  notify_alert "$(fuzz_report_msg "signal-death" "$fn" "$pkg" "" "$msg; no reproducer saved")" "$fn"
}

# stall_summary <fn> -> after a slice, summarise the freezes the target's process saw
# ($LOG_DIR/stalls/<fn>.stalls, lines "<ts> pid=N exe=X frozen=<go duration>"): one log line
# and one row in $LOG_DIR/stalls.tsv (ts fn count max_s total_s) so freeze frequency per box
# can be aggregated. Silent when there were none. Never fails the run.
stall_summary() {
  local f="$LOG_DIR/stalls/$1.stalls" row
  [ -s "$f" ] || return 0
  row="$(grep -ao 'frozen=[0-9hmsµ.]*' "$f" | awk -v fn="$1" '
    function secs(d,   h,m,s,ms,t) { t=0
      if (match(d,/[0-9.]+h/))  { t+=substr(d,RSTART,RLENGTH-1)*3600 }
      if (match(d,/[0-9.]+m[^s]/)) { t+=substr(d,RSTART,RLENGTH-2)*60 }
      if (match(d,/[0-9.]+ms/)) { t+=substr(d,RSTART,RLENGTH-2)/1000; return t }
      if (match(d,/[0-9.]+s/))  { t+=substr(d,RSTART,RLENGTH-1) }
      return t }
    { sub(/^frozen=/,""); v=secs($0); n++; tot+=v; if (v>mx) mx=v }
    END { if (n) printf "%s\t%d\t%.1f\t%.1f", fn, n, mx, tot }')" || return 0
  [ -n "$row" ] || return 0
  log "stalls: ${row//$'\t'/ } (fn count max_s total_s)"
  printf '%s\t%s\n' "$(date -u +%FT%TZ)" "$row" >>"$LOG_DIR/stalls.tsv" 2>/dev/null || true
}

# run_slice <pkg> <fn> <dur> -> exactly today's `go test ... -fuzz=...`
# invocation unless FUZZ_PREBUILT=1 has a usable generation covering <pkg>, in
# which case it execs that generation's prebuilt binary directly with the
# identical -test.* flags (see the header comment above discover()'s
# FUZZ_PREBUILT section) — same corpus cache dir, same crasher path.
# target_env <fn>: fills the global TARGET_ENV array from ENV_<fn> in fuzz.conf, a space-separated
# list of KEY=VALUE pairs exported for that one target only (go test / the prebuilt binary and the
# reverify replay). Use it for a reviewed, per-target knob such as KX_HOSTILE_ALLOW=O7 on a harness
# whose generic oracle is documented as echo-class: a global export would also switch the check
# off for every other target. Malformed tokens are logged and skipped, never run.
TARGET_ENV=()
target_env() {
  local var="ENV_${1}" tok
  TARGET_ENV=()
  for tok in ${!var:-}; do
    if [[ "$tok" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; then
      TARGET_ENV+=("$tok")
    else
      log "$var: ignoring malformed token '$tok' (want KEY=VALUE)"
    fi
  done
}

run_slice() {
  local pkg="$1" fn="$2" dur="$3" info slug dir gocache mt tags bin
  local -a extra=() tagargs=()
  # Optional 4th arg: the minimize cap already resolved by the caller (main
  # resolves it once so it can log the decision); empty = Go's default.
  mt="${4:-}"
  target_env "$fn"
  tags="$(target_tags "$fn")"
  tag_flags "$tags"; [ "${#TAG_FLAGS[@]}" -eq 0 ] || tagargs=("${TAG_FLAGS[@]}")
  if [ "${FUZZ_PREBUILT:-0}" = 1 ] && [ -n "$PREBUILT_ACTIVE_SHA" ]; then
    info="$(prebuilt_pkg_info "$pkg")"
    if [ -n "$info" ]; then
      slug="${info%%$'\t'*}"; dir="${info#*$'\t'}"
      gocache="$(go env GOCACHE)"
      bin="$(prebuilt_dir)/$PREBUILT_ACTIVE_SHA/$slug.test"
      if [ -n "$tags" ] && [ -x "$(prebuilt_dir)/$PREBUILT_ACTIVE_SHA/$slug.tag_$(tag_slug "$tags").test" ]; then
        bin="$(prebuilt_dir)/$PREBUILT_ACTIVE_SHA/$slug.tag_$(tag_slug "$tags").test"
      fi
      [ -n "$mt" ] && extra=(-test.fuzzminimizetime="$mt")
      ( cd "$dir" && { [ "${#TARGET_ENV[@]}" -eq 0 ] || export "${TARGET_ENV[@]}"; } && exec "$bin" \
          -test.paniconexit0 \
          -test.fuzzcachedir="$gocache/fuzz/$pkg" \
          -test.timeout=10m0s \
          -test.run='^$' \
          -test.fuzz="^${fn}\$" \
          -test.parallel="$PARALLEL" \
          -test.fuzztime="$dur" \
          ${extra[@]+"${extra[@]}"} )
      return $?
    fi
  fi
  [ -n "$mt" ] && extra=(-fuzzminimizetime="$mt")
  # Subshell + export (not the external `env`): the target's variables reach go test and
  # nothing else, and `go` stays a shell-function seam for the tests.
  (
    [ "${#TARGET_ENV[@]}" -eq 0 ] || export "${TARGET_ENV[@]}"
    go test ${tagargs[@]+"${tagargs[@]}"} "$pkg" -run='^$' -fuzz="^${fn}\$" -parallel="$PARALLEL" -fuzztime="$dur" ${extra[@]+"${extra[@]}"}
  )
}

# filter_targets: drop any "pkg|Func" whose Func is listed in $EXCLUDE
# (space-separated Fuzz func names) — e.g. a saturated target on a pinned lib.
filter_targets() {
  local line fn
  while IFS= read -r line; do
    fn="${line##*|}"
    case " ${EXCLUDE:-} " in *" $fn "*) continue ;; esac
    printf '%s\n' "$line"
  done
}

# Everything the rigs back up lives on CORPUS_REPO's main branch — corpus under
# corpus/<project>/, crashers under crashers/<project>/ — so it's all visible in
# one place with no branches or PRs. A persistent working clone is kept in
# STATE_DIR; each write resets to origin/main, re-stages this rig's own subtree,
# commits and pushes with fetch/reset retry so concurrent rigs (disjoint
# subtrees) never clobber each other. All non-fatal.
STAGE_FN=""   # name of the staging callback push_to_main runs inside its retry loop
push_to_main() { # $1=commit message ; runs "$STAGE_FN" after each reset to (re)stage
  local msg="$1" wd a; wd="$STATE_DIR/corpus-main"
  [ -n "${CORPUS_REPO:-}" ] || { log "corpus: CORPUS_REPO unset — skipping ($msg)"; return 0; }
  if [ ! -d "$wd/.git" ]; then
    git clone -q "$CORPUS_REPO" "$wd" 2>/dev/null || { log "corpus: clone of $CORPUS_REPO failed (non-fatal)"; return 0; }
  fi
  ( cd "$wd" || exit 0
    for a in 1 2 3 4 5; do
      if ! { git fetch origin main -q 2>/dev/null && git reset --hard origin/main -q 2>/dev/null; }; then
        log "corpus: fetch/reset failed ($a/5)"; sleep 2; continue
      fi
      "$STAGE_FN" || { log "corpus: staging failed for '$msg'"; exit 0; }
      git add -A
      git diff --cached --quiet && exit 0   # nothing changed — no-op
      git -c user.name="$GIT_AUTHOR" -c user.email="$GIT_EMAIL" commit -q -s -m "$msg" 2>/dev/null || exit 0
      git push -q origin main 2>/dev/null && { log "corpus: pushed to main — $msg"; exit 0; }
      log "corpus: main push race ($a/5) — retrying"; sleep 1
    done
    log "corpus: main push retries exhausted (non-fatal) — $msg"
  )
}

# sync_corpus: back up the growing (interesting) corpus to corpus/<project>/ on
# main, once per rotation cycle. rsync --delete mirrors $GOCACHE/fuzz so the tree
# tracks the live corpus (git dedups unchanged content-addressed files).
_stage_corpus() {
  local proj="corpus/$CORPUS_PROJECT"
  mkdir -p "$proj"; rsync -a --delete "$CORPUS_GC"/ "$proj"/ 2>/dev/null
}
sync_corpus() {
  [ "${CORPUS_SYNC:-off}" = "on" ] || return 0
  CORPUS_GC="$(go env GOCACHE 2>/dev/null)/fuzz"
  [ -d "$CORPUS_GC" ] || { log "corpus sync: no $CORPUS_GC yet — nothing to back up"; return 0; }
  STAGE_FN=_stage_corpus
  push_to_main "corpus($CORPUS_PROJECT): snapshot $(date -u +%FT%TZ)"
}

# push_crasher_private: append a reproducer to crashers/<project>/<pkg>/<fn>/<ts>/
# on main. Non-fatal — the caller always keeps a local FINDINGS_DIR copy too.
_stage_crasher() {
  local dest="crashers/$CORPUS_PROJECT/${CRASH_PKG//\//_}/$CRASH_FN/$CRASH_TS" err
  mkdir -p "$dest" || { log "crasher stage: mkdir failed for $dest"; return 1; }
  # CRASH_SRC MUST be absolute: push_to_main cd's into the corpus checkout before
  # running this, so a path relative to the module dir would not resolve here.
  if ! err="$(cp -a "$CRASH_SRC"/. "$dest"/ 2>&1)"; then
    log "crasher stage: cp from '$CRASH_SRC' failed: $err"; return 1
  fi
}
push_crasher_private() {
  CRASH_FN="$1" CRASH_PKG="$2" CRASH_TS="$3" CRASH_SRC="$4"
  [ -n "$CRASH_SRC" ] || { log "CRASH $CRASH_FN: no reproducer dir — kept local only"; return 0; }
  STAGE_FN=_stage_crasher
  push_to_main "crash($CORPUS_PROJECT/$CRASH_FN): reproducer $CRASH_TS"
}

# --- saturation report (advisory only; never excludes anything) --------------
# sat_verdict <count> <sum> -> classification string for a target's recent runs.
sat_verdict() {
  local n="$1" s="$2"
  if [ "$n" -lt 3 ]; then echo "warming ($n runs)"
  elif [ "$s" -eq 0 ]; then echo "SATURATED (+0 over $n runs)"
  else echo "active (+$s over $n runs)"
  fi
}

# record_saturation <fn> -> append this run's final "new interesting" count to a
# per-target history file, trimmed to the last SATURATION_WINDOW runs.
record_saturation() {
  # Recorded when the advisory report is on OR the exec-rate reweight is on — the
  # reweight (resolve_duration/is_saturated) reads this same history, so it must
  # not depend on NOTIFY_URL / the report being enabled.
  { [ "${SATURATION_REPORT:-off}" = on ] || [ "${REWEIGHT_CONFIRM:-off}" = on ]; } || return 0
  local fn="$1" k f
  f="$STATE_DIR/sat/$fn"; mkdir -p "$STATE_DIR/sat"
  k="$(grep -aoE 'new interesting: [0-9]+' "$LOG_DIR/$fn.log" 2>/dev/null | tail -1 | grep -oE '[0-9]+$')"
  [ -n "$k" ] || return 0
  echo "$k" >> "$f"
  tail -n "${SATURATION_WINDOW:-10}" "$f" > "$STATE_DIR/sat.$fn.tmp" 2>/dev/null && mv "$STATE_DIR/sat.$fn.tmp" "$f"
}

# saturation_report -> once per SATURATION_REPORT_INTERVAL, push a per-target
# growth digest to NOTIFY_URL so a human can decide whether to EXCLUDE anything.
# Reports only — it never changes rotation.
saturation_report() {
  { [ "${SATURATION_REPORT:-off}" = on ] && [ -n "${NOTIFY_URL:-}" ]; } || return 0
  [ -d "$STATE_DIR/sat" ] || return 0
  local now last stamp="$STATE_DIR/last-sat-report" msg f fn n s
  now="$(date +%s)"; last="$(cat "$stamp" 2>/dev/null || echo 0)"
  [ "$(( now - last ))" -ge "${SATURATION_REPORT_INTERVAL:-21600}" ] || return 0
  msg="saturation ($CORPUS_PROJECT):"
  for f in "$STATE_DIR"/sat/*; do
    [ -e "$f" ] || continue
    fn="$(basename "$f")"
    n="$(awk 'END{print NR+0}' "$f")"; s="$(awk '{t+=$1} END{print t+0}' "$f")"
    msg="$msg
  $fn: $(sat_verdict "$n" "$s")"
  done
  notify "$msg" 2 "bar_chart" "saturation report $(hostname)"; echo "$now" > "$stamp"; log "saturation report sent"
}

# _find_repro_dir <fn> -> ABSOLUTE path of the go-fuzz reproducer dir for <fn>, or
# empty. Must be absolute: push_to_main cd's into the corpus checkout before
# staging, so a module-relative path (find ".") would break _stage_crasher.
_find_repro_dir() {
  find "$PWD" -type d -path "*/testdata/fuzz/$1" 2>/dev/null | head -1
}

# A target's testdata/fuzz/<fn> directory holds its CHECKED-IN seed corpus as well as
# any crasher `go test -fuzz` writes, so "the directory is not empty" says nothing about
# whether a run produced a reproducer (2026-11-20: fuzz-corpus#171 — a run that ended
# 'fuzzing process terminated without fuzzing: EOF' after the fuzz database hung was
# alerted as a crash, and the 13 seed files were archived as its 'reproducer').
# snapshot_repro_files records the files present BEFORE a slice; new_repro_files lists
# only those that appeared during it. The snapshot is mandatory for the gate: with no
# snapshot every file counts as new, i.e. the old behaviour, never a suppressed crash.
snapshot_repro_files() {
  local fn="$1" dir
  mkdir -p "$LOG_DIR/prefuzz" 2>/dev/null || return 0
  dir="$(_find_repro_dir "$fn")"
  if [ -n "$dir" ]; then
    find "$dir" -maxdepth 1 -type f 2>/dev/null | sort >"$LOG_DIR/prefuzz/$fn.list"
  else
    : >"$LOG_DIR/prefuzz/$fn.list"
  fi
}

# new_repro_files <fn> -> absolute paths of the files in <fn>'s testdata/fuzz dir that were
# not in the pre-slice snapshot (one per line; nothing when the slice wrote none).
new_repro_files() {
  local fn="$1" dir snap
  dir="$(_find_repro_dir "$fn")"; [ -n "$dir" ] || return 0
  snap="$LOG_DIR/prefuzz/$fn.list"
  if [ -f "$snap" ]; then
    find "$dir" -maxdepth 1 -type f 2>/dev/null | sort | comm -23 - "$snap"
  else
    find "$dir" -maxdepth 1 -type f 2>/dev/null | sort
  fi
}

# _new_repro_dir <fn> -> ABSOLUTE path of a staging dir holding copies of only the files
# new_repro_files lists (empty output when there are none). Reused per target, so it
# never accumulates; callers copy out of it and treat it as read-only.
_new_repro_dir() {
  local fn="$1" stage f n=0
  stage="$LOG_DIR/prefuzz/stage-$fn"
  rm -rf "$stage"; mkdir -p "$stage" 2>/dev/null || return 0
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    cp -a "$f" "$stage"/ 2>/dev/null && n=$((n+1))
  done < <(new_repro_files "$fn")
  [ "$n" -gt 0 ] && printf '%s\n' "$stage"
  return 0
}

# reproducer_reverifies <fn> <pkg> -> 0 (REAL: the saved input re-fails on replay) or
# 1 (TRANSIENT: it replays clean REVERIFY_RUNS times). A `go test -fuzz` non-zero exit
# that leaves a reproducer is treated as a crash by the caller — but Go also writes a
# "failing input" and exits non-zero when a fuzz WORKER dies for an EXTERNAL/resource
# reason (watchdog kill under CPU/IO load, e.g. during a corpus git-push), blaming
# whatever input was in flight. That input then replays clean. This replays the target's
# seed corpus (which now includes the just-written input) as a normal test, up to
# REVERIFY_RUNS times; ANY failure means the crash reproduces. Only an all-clean replay is
# downgraded to a non-alert — so a genuinely reproducible crash is never suppressed.
# (2026-09-14: closes the dashdiag "~92% of CRASH alerts are harness noise" class.)
#
# ONE failure is not taken at face value: a whole-function replay that dies with
# "panic: test timed out" is a real crash UNLESS every saved input in the target's
# reproducer dir (seeds and crashers alike) passes when replayed alone and cold, each with
# its own REVERIFY_INPUT_TIMEOUT (default 2m), under the same tags and ENV_<fn> as the
# whole replay. Then the time limit was spent replaying many seeds on a loaded rig, not on a
# reproducer, and the replay counts as clean (2026-11-20: two faultops targets opened false
# crash issues that way; decision Andrei 2026-12-10, "accept with a counter"). Everything
# else stays real: any plain failure, an input that fails or hangs alone, a single-input
# replay that did not run exactly one test, no reproducer dir, or an empty one. The old
# rule ("a hang is itself a real finding") held only for a hang that survives isolation.
# Every suppression is appended to $STATE_DIR/reverify-suppressed.log and surfaced by
# reverify_suppressed_summary (rotation notice and `fuzz-runner.sh --suppressed`), so a
# target that keeps timing out is seen by a human within a week.
#
# FIRST, each new reproducer is replayed ALONE and COLD (classify_cold_replay): a fresh test
# process running only `-run '^Fn$/^name$' -count=1`, which is what a fuzz worker and a human
# reproducing the finding both get. The whole-function replay below is blind to a failure that
# needs a resource-sampling oracle to look at that input: such an oracle measures one input in
# N by its position in the function's corpus, so a late-indexed reproducer is never measured
# there (2026-12-10: four pgx alloc_bytes budget failures replayed clean as "transient" and
# were then alerted as "timing/load-dependent" although each failed 2 of 2 cold). Failing
# 2 of 2 cold (deterministic) is a real finding or a budget defect, never transient, and
# returns at once. Otherwise the whole-function replay runs as before, so every other target
# keeps its behaviour. REVERIFY_CLASS / REVERIFY_MSG carry the classification of the
# strongest evidence seen (deterministic | flaky = 1 of 2 failed | transient = both passed |
# none = no reproducer file to replay cold) and the first failing line.
REVERIFY_CLASS=none REVERIFY_MSG=""

# _run_re_escape <name> -> <name> with regexp metacharacters escaped, for a -run element.
_run_re_escape() { printf '%s' "$1" | sed -E 's#[][\\.*^$+?(){}|/]#\\&#g'; }

# _single_replay_passed_once <fn> <go-test -v output file> -> 0 only if the single-input
# replay really ran one test and it passed: exactly one "--- PASS: <fn>/..." line and no
# FAIL. `go test -run` that matches nothing (a corpus file name with a space, say) exits 0
# with no PASS line, so the exit status alone cannot tell "passed" from "ran nothing".
_single_replay_passed_once() {
  [ "$(grep -cE "^[[:space:]]*--- PASS: ${1}/" "$2")" -eq 1 ] && ! grep -qE '^[[:space:]]*--- FAIL' "$2"
}

# classify_cold_replay <fn> <pkg> <name> -> sets REVERIFY_CLASS and REVERIFY_MSG. Two cold
# single-input replays: 2 of 2 fail = deterministic, 1 of 2 = flaky, 0 of 2 = transient.
# A replay that exits 0 but did not run exactly one passing test counts as a failure.
# Returns 0 when any replay failed, 1 when both passed.
classify_cold_replay() {
  local fn="$1" pkg="$2" name="$3" i fails=0 tags re log
  local -a tagargs=()
  tags="$(target_tags "$fn")"
  tag_flags "$tags"; [ "${#TAG_FLAGS[@]}" -eq 0 ] || tagargs=("${TAG_FLAGS[@]}")
  re="$(_run_re_escape "$name")"
  REVERIFY_CLASS=transient REVERIFY_MSG=""
  for i in 1 2; do
    target_env "$fn"
    log="$LOG_DIR/${fn}.reverify.log"
    if ! {
      (
        [ "${#TARGET_ENV[@]}" -eq 0 ] || export "${TARGET_ENV[@]}"
        go test ${tagargs[@]+"${tagargs[@]}"} "$pkg" -run="^${fn}\$/^${re}\$" -count=1 -v -timeout="${REVERIFY_TIMEOUT:-2m}"
      ) >"$log.cold$i" 2>&1 && _single_replay_passed_once "$fn" "$log.cold$i"
    }; then
      fails=$((fails + 1))
      [ -n "$REVERIFY_MSG" ] || REVERIFY_MSG="$(grep -m1 -E '^[[:space:]]+[A-Za-z0-9_./-]+\.go:[0-9]+:' "$log.cold$i" 2>/dev/null | sed -E 's/^[[:space:]]+//' | cut -c1-200)"
    fi
    cat "$log.cold$i" >>"$log" 2>/dev/null; rm -f "$log.cold$i"
  done
  case "$fails" in
    2) REVERIFY_CLASS=deterministic ;;
    1) REVERIFY_CLASS=flaky ;;
  esac
  [ "$fails" -gt 0 ]
}

REVERIFY_SUPPRESSED=0 REVERIFY_SUPPRESSED_INPUTS=0

# _saved_inputs_replay_clean <fn> <pkg> -> 0 only if the target's reproducer dir holds at
# least one input and EVERY one passes when replayed alone and cold, with the target's tags
# and ENV_<fn> (the same as the whole replay, or it would test something else). Sets
# REVERIFY_SUPPRESSED_INPUTS to the number replayed. "Passes" means exactly one test ran
# and passed: `go test -run` that matches nothing exits 0, so the -v output must show
# exactly one "--- PASS: <fn>/..." line and no FAIL, or the input counts as NOT clean.
_saved_inputs_replay_clean() {
  local fn="$1" pkg="$2" dir f n=0 tags re out
  local -a tagargs=()
  REVERIFY_SUPPRESSED_INPUTS=0
  dir="$(_find_repro_dir "$fn")"; [ -n "$dir" ] || return 1
  tags="$(target_tags "$fn")"
  tag_flags "$tags"; [ "${#TAG_FLAGS[@]}" -eq 0 ] || tagargs=("${TAG_FLAGS[@]}")
  out="$LOG_DIR/${fn}.reverify.input.$$"
  for f in "$dir"/*; do
    [ -f "$f" ] || continue
    re="$(_run_re_escape "$(basename "$f")")"
    target_env "$fn"
    if ! (
        [ "${#TARGET_ENV[@]}" -eq 0 ] || export "${TARGET_ENV[@]}"
        go test ${tagargs[@]+"${tagargs[@]}"} "$pkg" -run="^${fn}\$/^${re}\$" -count=1 -v -timeout="${REVERIFY_INPUT_TIMEOUT:-2m}"
      ) >"$out" 2>&1; then
      cat "$out" >>"$LOG_DIR/${fn}.reverify.log" 2>/dev/null; rm -f "$out"; return 1
    fi
    cat "$out" >>"$LOG_DIR/${fn}.reverify.log" 2>/dev/null
    if ! _single_replay_passed_once "$fn" "$out"; then
      rm -f "$out"; return 1
    fi
    n=$((n+1))
  done
  rm -f "$out"
  REVERIFY_SUPPRESSED_INPUTS="$n"
  [ "$n" -gt 0 ]
}

# record_reverify_suppressed <fn> <inputs> <secs> -> one tab-separated line in
# $STATE_DIR/reverify-suppressed.log: UTC time, target, inputs replayed clean, seconds the
# single-input replays took, epoch (so summaries need no date arithmetic). Never fails the run.
record_reverify_suppressed() {
  mkdir -p "${STATE_DIR:-.}" 2>/dev/null || true
  printf '%s\t%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$1" "$2" "$3" "$(date -u +%s)" \
    >>"${STATE_DIR:-.}/reverify-suppressed.log" 2>/dev/null || true
}

# reverify_suppressed_summary [days] -> one line on stdout, nothing when none:
# "N reverify timeouts suppressed in D days: top target X (K)".
reverify_suppressed_summary() {
  local days="${1:-7}" f="${STATE_DIR:-.}/reverify-suppressed.log" since
  [ -s "$f" ] || return 0
  since=$(( $(date -u +%s) - days * 86400 ))
  awk -F'\t' -v since="$since" -v days="$days" '
    $5 + 0 >= since { n++; c[$2]++ }
    END { if (n) { for (t in c) if (c[t] > mx || (c[t] == mx && t < top)) { mx = c[t]; top = t }
          printf "%d reverify timeouts suppressed in %d days: top target %s (%d)\n", n, days, top, mx } }' "$f"
}

# reverify_suppressed_notice -> once per 24h, when the last 7 days hold any suppression:
# log the summary and send it as a plain low-priority note. Independent of
# SATURATION_REPORT, so a runner without any digest still shows it. Never fails the run.
reverify_suppressed_notice() {
  local line stamp="${STATE_DIR:-.}/last-reverify-suppressed-notice" now last
  line="$(reverify_suppressed_summary 7)"; [ -n "$line" ] || return 0
  now="$(date -u +%s)"; last="$(cat "$stamp" 2>/dev/null || echo 0)"
  case "$last" in ''|*[!0-9]*) last=0 ;; esac
  [ $((now - last)) -ge 86400 ] || return 0
  log "$line (see $STATE_DIR/reverify-suppressed.log)"
  notify "$line on $(hostname). A target that keeps timing out on replay is slow or hanging: look at its seeds. Detail: $STATE_DIR/reverify-suppressed.log" "${NOTIFY_INFO_PRIORITY:-2}" "hourglass" "reverify timeouts $(hostname)"
  echo "$now" >"$stamp" 2>/dev/null || true
}

reproducer_reverifies() {
  local fn="$1" pkg="$2" i tags f cls="none" msg="" out t0 supp=0 supp_n=0 supp_s=0
  local -a tagargs=()
  REVERIFY_CLASS=none REVERIFY_MSG="" REVERIFY_SUPPRESSED=0
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    classify_cold_replay "$fn" "$pkg" "$(basename "$f")" || true
    case "$REVERIFY_CLASS" in
      deterministic) return 0 ;;                                    # 2 of 2 cold failures: a real crash, never transient
      flaky)         cls=flaky; msg="$REVERIFY_MSG" ;;              # 1 of 2: keep it; the whole-function replay may still fail
      transient)     [ "$cls" = flaky ] || cls=transient ;;
    esac
  done < <(new_repro_files "$fn")
  REVERIFY_CLASS="$cls" REVERIFY_MSG="$msg"
  tags="$(target_tags "$fn")"
  tag_flags "$tags"; [ "${#TAG_FLAGS[@]}" -eq 0 ] || tagargs=("${TAG_FLAGS[@]}")
  out="$LOG_DIR/${fn}.reverify.out.$$"
  for ((i=1; i<=${REVERIFY_RUNS:-1}; i++)); do
    target_env "$fn"
    if ! (
        [ "${#TARGET_ENV[@]}" -eq 0 ] || export "${TARGET_ENV[@]}"
        go test ${tagargs[@]+"${tagargs[@]}"} "$pkg" -run="^${fn}\$" -timeout="${REVERIFY_TIMEOUT:-2m}"
      ) >"$out" 2>&1; then
      cat "$out" >>"$LOG_DIR/${fn}.reverify.log" 2>/dev/null
      if grep -q 'panic: test timed out' "$out"; then
        t0="$(date -u +%s)"
        if _saved_inputs_replay_clean "$fn" "$pkg"; then
          supp=1; supp_n="$REVERIFY_SUPPRESSED_INPUTS"; supp_s=$(( $(date -u +%s) - t0 ))
          log "$fn: whole-function replay timed out after ${REVERIFY_TIMEOUT:-2m} but all $supp_n saved inputs pass alone: load, not a crash (counted in reverify-suppressed.log)"
          continue
        fi
        log "$fn: whole-function replay timed out and the saved inputs do NOT all pass alone: real crash"
      fi
      rm -f "$out"
      return 0   # re-failed → real crash
    fi
  done
  rm -f "$out"
  if [ "$supp" = 1 ]; then
    REVERIFY_SUPPRESSED=1
    record_reverify_suppressed "$fn" "$supp_n" "$supp_s"
  fi
  return 1        # every replay passed (or only timed out with every input clean alone) → transient
}

# quarantine_unverified <fn> -> keep a LOCAL copy of a reproducer that did not re-verify,
# under FINDINGS_DIR/<fn>/unverified-<ts>/, so a rare flaky-but-real crash is never lost —
# it is just not paged or pushed to the shared crasher repo on a single clean replay.
# report_crash_issue REPO TITLE BODY TS RC DEST - file a crash in the issue channel.
# An OPEN issue with the same title gets a "Seen again" comment. A CLOSED one
# does not: a crash that comes back after the issue was closed is a regression
# (or a variant the fix missed), and a comment on a closed issue never shows up
# as open work (fuzz-corpus#179 / #188, 2026-11-26). So a closed match gets a
# NEW issue that points back at it. Newest issue first (the API default), so the
# first title match decides.
report_crash_issue() {
  local repo="$1" title="$2" body="$3" ts="$4" rc="$5" dest="$6" hit num state
  hit="$(gh api "repos/$repo/issues?state=all&labels=vcd-auto&per_page=100" \
    --jq ".[] | select(.title == \"$title\") | \"\(.number) \(.state)\"" 2>/dev/null | head -1)"
  num="${hit%% *}"; state="${hit##* }"
  if [ -n "$num" ] && [ "$state" = "open" ]; then
    gh api -X POST "repos/$repo/issues/$num/comments" -f body="Seen again ($ts, rc=$rc).

$body" >/dev/null 2>&1 \
      || log "issue comment failed (non-fatal) on #$num - reproducer kept local -> $dest"
    return 0
  fi
  if [ -n "$num" ]; then
    body="Regression of #$num (closed): the same target crashed again ($ts, rc=$rc).

$body"
  fi
  gh api -X POST "repos/$repo/issues" -f title="$title" -f body="$body" -f "labels[]=vcd-auto" \
    >/dev/null 2>&1 \
    || log "issue create failed (non-fatal) on $repo - reproducer kept local -> $dest"
}

quarantine_unverified() {
  local fn="$1" sig="${2:-}" ts src dest
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  src="$(_new_repro_dir "$fn")"; [ -n "$src" ] || return 0
  dest="$FINDINGS_DIR/$fn/unverified-$ts"; mkdir -p "$dest"
  cp -a "$src"/. "$dest"/ 2>/dev/null || true
  # The failure class travels with the reproducer so report_recurring_unverified can tell
  # "same failure again" from "unrelated worker death". Empty when the slice log had none.
  [ -z "$sig" ] || printf '%s\n' "$sig" >"$dest/signature.txt" 2>/dev/null || true
}

# slice_failure_signature <fn> <offset> -> a short, number-free failure class for this slice, taken
# from the first Go failure line ("file.go:N: message") in the output appended to
# $LOG_DIR/<fn>.log after byte <offset>: "<file.go> <first two message words>", e.g.
# "budget.go RESGUARD mongo_reply:". Counts, sizes and timings vary run to run, so they never
# take part. Prints nothing when the slice shows no such line (a bare worker death), which keeps
# that case out of the recurrence check: no class, no claim.
slice_failure_signature() {
  local fn="$1" off="${2:-0}" line
  line="$(tail -c +"$((off + 1))" "$LOG_DIR/${fn}.log" 2>/dev/null \
    | grep -m1 -E '^[[:space:]]+[A-Za-z0-9_./-]+\.go:[0-9]+:')" || return 0
  [ -n "$line" ] || return 0
  printf '%s\n' "$line" \
    | sed -E 's#^[[:space:]]+([A-Za-z0-9_./-]*/)?([A-Za-z0-9_.-]+\.go):[0-9]+:[[:space:]]*#\2 #' \
    | awk '{print $1, $2, $3}' | cut -c1-100
}

# unverified_recurrence <fn> <sig> -> how many quarantined unverified findings of <fn> carry
# exactly this signature (the one just written included). 0 for an empty signature.
unverified_recurrence() {
  local fn="$1" sig="${2:-}" f n=0
  [ -n "$sig" ] || { echo 0; return 0; }
  for f in "$FINDINGS_DIR/$fn"/unverified-*/signature.txt; do
    [ -f "$f" ] || continue
    [ "$(cat "$f" 2>/dev/null)" = "$sig" ] && n=$((n + 1))
  done
  echo "$n"
}

# known_fixed_lookup <fn> <sig> -> the row of ops/known-fixed-signatures.tsv (function, signature, fix, record, fixed_after,
# note) when this exact failure signature is a known one; nothing when it is not or the file is absent (optional, fails open).
known_fixed_lookup() {
  local f="${KNOWN_FIXED_FILE:-${SCRIPT_DIR:-.}/ops/known-fixed-signatures.tsv}"
  [ -r "$f" ] || return 0
  awk -F'\t' -v fn="$1" -v sig="$2" '/^#/ || NF < 5 {next} $1 == fn && $2 == sig {print; exit}' "$f"
}

# report_recurring_unverified <fn> <sig>: a reproducer that replays clean is downgraded to
# "transient" (reproducer_reverifies), but the SAME failure signature showing up again and again
# under live fuzzing is not noise: it is a failure that depends on timing or load (e.g. a
# connection-churn budget, a heartbeat loop) and a single replay misses it. From the
# UNVERIFIED_RECUR_ALERT-th occurrence (default 2) it is reported, at most once per target and
# kind per 24h. Detect-and-tell only: it neither pushes the reproducer nor changes the quarantine.
# (2026-11-30: FuzzMongoReply was dismissed as transient 3 times in 9 days; all three were the
# same moreToCome heartbeat-flood class.)
#
# What the message says and whether it asks for action ("fya:" first, priority 4) or is a plain
# line (priority 2, nothing to do):
#   - signature listed in ops/known-fixed-signatures.tsv, before its fixed_after (or not fixed yet): plain, says which fix/record;
#   - listed, at or after fixed_after: "fya:" the failure is BACK (rig older than the fix, or the fix is incomplete);
#   - not listed, cold single-input replay deterministic or flaky (1 of 2): "fya:" a real failure, triage it;
#   - not listed, both cold replays passed (transient) or not replayed: plain, "timing/load dependent, not a finding yet":
#     the daily fz-unverified run replays it under load and sends an action line itself when it reproduces.
# <class> and <msg> are the cold-replay classification (reproducer_reverifies). At most ONE
# message per target, kind and RECUR_ALERT_INTERVAL (default 24h), whatever the signature: the
# stamp holds the epoch of the last one.
report_recurring_unverified() {
  local fn="$1" sig="${2:-}" class="${3:-transient}" msg="${4:-}" n now now_ts stamp last what kind body known fref frec fafter fnote
  [ -n "$sig" ] || return 0
  n="$(unverified_recurrence "$fn" "$sig")"
  [ "$n" -ge "${UNVERIFIED_RECUR_ALERT:-2}" ] 2>/dev/null || return 0
  case "$class" in
    deterministic) what="deterministic on cold replay${msg:+ ($msg)}"; kind=action ;;
    flaky)         what="intermittent on cold single-input replay (1 of 2 failed${msg:+: $msg})"; kind=action ;;
    transient)     what="both cold single-input replays passed, so it depends on timing or load"; kind=info ;;
    *)             what="not replayed cold, class unknown"; kind=info ;;
  esac
  now="$(date -u +%s)"; now_ts="$(date -u +%Y%m%dT%H%M%SZ)"
  known="$(known_fixed_lookup "$fn" "$sig")"
  if [ -n "$known" ]; then
    IFS=$'\t' read -r _ _ fref frec fafter fnote <<<"$known"
    if [ -n "$fafter" ] && [[ ! "$now_ts" < "$fafter" ]]; then
      kind=action
      body="fya: $fn: a failure that was fixed is BACK: $n quarantined reproducers share the signature '$sig' on $(hostname) ($what). Fix $fref${frec:+, record $frec}, reached main $fafter. Either this rig still runs code older than the fix (update its checkout), or the fix is incomplete (triage). Reproducers: $FINDINGS_DIR/$fn/unverified-*"
    else
      kind=info
      body="$fn: known failure, nothing to do: $n quarantined reproducers share the signature '$sig' on $(hostname). Fix $fref${frec:+, record $frec}${fafter:+, reached main $fafter}${fnote:+. $fnote}"
    fi
  elif [ "$kind" = action ]; then
    body="fya: $fn: a failure that is not known and is not noise: $n quarantined reproducers share the signature '$sig' on $(hostname); $what. Next: triage it as a real finding. Reproducers: $FINDINGS_DIR/$fn/unverified-*"
  else
    body="$fn: $n quarantined reproducers share the signature '$sig' on $(hostname); $what. Not a finding yet. The daily fz-unverified run replays it under load and sends an action line itself if it reproduces. Reproducers: $FINDINGS_DIR/$fn/unverified-*"
  fi
  log "$fn: RECURRING unverified failure ($kind) — $n quarantined reproducers share the signature '$sig'; $what (see $FINDINGS_DIR/$fn/unverified-*)"
  stamp="${STATE_DIR:-.}/recurring-${fn}"; [ "$kind" = info ] && stamp="${STATE_DIR:-.}/recurring-info-${fn}"
  last="$(cat "$stamp" 2>/dev/null || true)"; last="${last%% *}"
  case "$last" in ''|*[!0-9]*) last=0 ;; esac
  if [ $((now - last)) -ge "${RECUR_ALERT_INTERVAL:-86400}" ]; then
    printf '%s %s\n' "$now" "$sig" >"$stamp" 2>/dev/null || true
    if [ "$kind" = action ]; then notify_alert "$body" "$fn"
    else notify "$body" "${NOTIFY_INFO_PRIORITY:-2}" "information_source" "RECURRING $fn on $(hostname)"; fi
  fi
}

handle_crash() { # $1=fn $2=pkg $3=rc ; called only when a real reproducer exists
  local fn="$1" pkg="$2" rc="$3" ts src dest mode body
  ts="$(date -u +%Y%m%dT%H%M%SZ)"; mode="$(effective_report_mode)"
  src="$(_new_repro_dir "$fn")"   # absolute; ONLY the files this slice wrote, not the seed corpus
  # Always keep a local copy first, so no reproducer is ever lost to a push failure.
  dest="$FINDINGS_DIR/$fn/$ts"; mkdir -p "$dest"
  [ -n "$src" ] && cp -a "$src"/. "$dest"/ 2>/dev/null
  # Also mirror into the trusted Mac-side puller's expected layout
  # ($HOME/lane/crashers/<target>/<hash>/ — see deploy/mac/crasher-pull.sh
  # and its README). The puller never trusts this directory's NAME as a
  # hash — it independently manifests the content on both ends and
  # compares those — so it only needs to look like one (fuzz-lane.sh's own
  # convention: sha256 of the concatenated reproducer bytes, cut to 12
  # hex chars). Best-effort and non-fatal: a mirror failure must never
  # affect $dest above, which is the one copy everything else here
  # depends on.
  if [ -n "$src" ]; then
    local lane_hash lane_dest
    lane_hash="$(cat "$src"/* 2>/dev/null | sha256sum | cut -c1-12)"; [ -n "$lane_hash" ] || lane_hash="$ts"
    lane_dest="${LANE_CRASHERS_DIR:-$HOME/lane/crashers}/$fn/$lane_hash"
    # shellcheck disable=SC2015  # intended: log on failure of EITHER step, not if-then-else
    mkdir -p "$lane_dest" 2>/dev/null && cp -a "$src"/. "$lane_dest"/ 2>/dev/null \
      || log "lane/crashers mirror failed for $fn (non-fatal; $dest is unaffected)"
  fi
  case "$mode" in
    pr)
      log "CRASH $fn ($pkg) rc=$rc — opening PUBLIC PR on $CORPUS_BRANCH"
      git fetch "$GIT_REMOTE" "$GIT_BRANCH" -q 2>/dev/null || true
      git checkout "$GIT_BRANCH" -q 2>/dev/null || true
      git reset --hard "$GIT_REMOTE/$GIT_BRANCH" -q 2>/dev/null || true   # tracked-only; untracked reproducer survives
      git checkout -B "$CORPUS_BRANCH" -q
      git add -- '*/testdata/fuzz/*'
      git commit -q --signoff -m "test(fuzz): crash reproducer for $fn ($(date -u +%F))" || true
      git push -f -u "$GIT_REMOTE" "$CORPUS_BRANCH" -q 2>/dev/null || log "push failed for $CORPUS_BRANCH (non-fatal)"
      command -v gh >/dev/null && gh pr create --base "$GIT_BRANCH" --head "$CORPUS_BRANCH" \
        --title "fuzz(crash): $fn" --body "Crash reproducer for \`$fn\` in \`$pkg\`. Reproduce: \`go test -run='^$fn\$' $pkg\`." >/dev/null 2>&1 || true
      notify_crash "$(fuzz_report_msg "public PR" "$fn" "$pkg" "$dest")" "$fn"
      ;;
    private)
      log "CRASH $fn ($pkg) rc=$rc — pushing to private $CORPUS_REPO (local copy -> $dest)"
      push_crasher_private "$fn" "$pkg" "$ts" "$src"
      notify_crash "$(fuzz_report_msg "private" "$fn" "$pkg" "$dest" "pushed to $CORPUS_PROJECT")" "$fn"
      ;;
    issue)
      # PUBLIC GitHub issue as a repro POINTER — never the raw crashing input
      # (that stays local, and in the private CORPUS_REPO if configured), so
      # opening an issue on a public repo does not itself disclose the 0-day.
      #
      # Uses the REST API (`gh api`), never `gh issue create`/`gh issue list`:
      # those go through gh's GraphQL path, which queries fields (e.g.
      # repository.defaultBranchRef) outside what a fine-grained PAT scoped
      # to just Issues: write grants — confirmed 2026-11-18, `gh issue create`
      # failed outright with "Resource not accessible by personal access
      # token" against the least-privilege token this mode is meant to run
      # with. REST has no such requirement.
      #
      # De-duped by title + the "vcd-auto" label: a target that keeps
      # crashing across rotations (same bug, new random input each time)
      # gets ONE issue with a "seen again" comment per repeat, not a fresh
      # issue every time — REVERIFY_CRASH only filters a single slice's
      # flakiness, not repeats across later rotations.
      log "CRASH $fn ($pkg) rc=$rc — opening a GitHub issue (repro pointer; raw input kept local -> $dest)"
      if command -v gh >/dev/null; then
        # shellcheck disable=SC2016  # single-quoted printf FORMAT: %s are printf specifiers, backticks are literal markdown
        body="$(printf 'A fuzz run for `%s` in `%s` exited non-zero and produced a reproducer (rc=%s, %s).\n\nReproduce on a checkout at this commit:\n\n```\ngo test -run='\''^%s$'\'' %s\n```\n\nThe crashing input is intentionally NOT included here (disclosure safety): it is on the rig under FINDINGS_DIR%s. Set ISSUE_INCLUDE_LOG=1 on the rig to attach a scrubbed log tail.' \
          "$fn" "$pkg" "$rc" "$ts" "$fn" "$pkg" "$([ -n "${CORPUS_REPO:-}" ] && printf ', and in the private corpus repo')")"
        if [ "${ISSUE_INCLUDE_LOG:-0}" = "1" ]; then
          body="${body}"$'\n\nLog tail:\n\n```\n'"$(tail -n 20 "$LOG_DIR/${fn}.log" 2>/dev/null | tr -d '`')"$'\n```'
        fi
        # ISSUE_REPO targets a specific repo (REQUIRED for REST — unlike
        # `gh issue create`, the REST endpoint can't infer it from the
        # module checkout's remote). Falls back to parsing $GIT_REMOTE's
        # URL (a local git command, not a GitHub API call, so it works
        # regardless of token scope) only when ISSUE_REPO is unset.
        issue_repo="${ISSUE_REPO:-$(git remote get-url "${GIT_REMOTE:-origin}" 2>/dev/null \
          | sed -E 's#.*[:/]([^/]+/[^/.]+)(\.git)?$#\1#')}"
        if [ -z "$issue_repo" ]; then
          log "issue mode: could not determine ISSUE_REPO (set it explicitly) — reproducer kept local -> $dest"
        else
          report_crash_issue "$issue_repo" "fuzz(crash): $fn" "$body" "$ts" "$rc" "$dest"
        fi
      else
        log "gh not available — cannot open issue; reproducer kept local -> $dest"
      fi
      notify_crash "$(fuzz_report_msg "issue" "$fn" "$pkg")" "$fn"   # no path arg — disclosure safety
      ;;
    *)
      log "CRASH $fn ($pkg) rc=$rc — reproducer(s) -> $dest (mode=local, NOT published)"
      notify_crash "$(fuzz_report_msg "local" "$fn" "$pkg" "$dest")" "$fn"
      ;;
  esac
}

main() {
  [ -r "$CONF" ] || { echo "fuzz-runner: config not found: $CONF" >&2; exit 1; }
  # shellcheck source=/dev/null
  . "$CONF"
  : "${MODULE_DIR:?set MODULE_DIR in fuzz.conf}"
  : "${SOURCE_MODE:=standalone}"; : "${GIT_REMOTE:=origin}"; : "${GIT_BRANCH:=main}"
  # REPORT_MODE is the crash-reproducer report sink (local|private|pr|issue).
  # CRASH_MODE is the deprecated former name, still honored when REPORT_MODE is unset.
  : "${DEFAULT_FUZZTIME:=15m}"; : "${PARALLEL:=4}"; : "${REPORT_MODE:=${CRASH_MODE:-local}}"
  : "${STATE_DIR:=$MODULE_DIR-state}"; : "${LOG_DIR:=$MODULE_DIR-logs}"; : "${FINDINGS_DIR:=$MODULE_DIR-findings}"
  : "${CORPUS_BRANCH:=fuzz/corpus-updates}"; : "${NOTIFY_URL:=}"; : "${FETCH_RETRIES:=5}"; : "${FETCH_BACKOFF:=10}"
  : "${CORPUS_SYNC:=off}"; : "${CORPUS_REPO:=}"; : "${CORPUS_PROJECT:=$(basename "$MODULE_DIR")}"; : "${EXCLUDE:=}"
  : "${GIT_AUTHOR:=Andrei Beshkov}"; : "${GIT_EMAIL:=andrey.beshkov@gmail.com}"
  : "${SATURATION_REPORT:=off}"; : "${SATURATION_REPORT_INTERVAL:=21600}"; : "${SATURATION_WINDOW:=10}"
  # Exec-rate-scaled confirmation slices (off = unchanged behavior). When on, a
  # SATURATED target's slice is sized from its own throughput (see resolve_duration).
  : "${REWEIGHT_CONFIRM:=off}"; : "${CONFIRM_EXEC_BUDGET:=5000000}"; : "${CONFIRM_MIN_SLICE:=60}"
  : "${CONFIRM_WARMUP_MULT:=10}"; : "${CONFIRM_MIN_RUNS:=3}"
  # Re-verify a reproducer before alerting/pushing (on = suppress transient worker
  # deaths that don't actually reproduce; see reproducer_reverifies).
  : "${REVERIFY_CRASH:=on}"; : "${REVERIFY_RUNS:=1}"; : "${REVERIFY_TIMEOUT:=2m}"; : "${REVERIFY_INPUT_TIMEOUT:=2m}"
  # --suppressed: read-only report of the reverify timeouts the runner treated as load (the
  # last 7 days, or `--suppressed N` days), then exit. Safe to run next to a live rotation.
  if [ "${1:-}" = --suppressed ]; then
    local sdays="${2:-7}" sline
    [[ "$sdays" =~ ^[0-9]+$ ]] || { echo "fuzz-runner: --suppressed takes a number of days, got '$sdays'" >&2; exit 2; }
    sline="$(reverify_suppressed_summary "$sdays")"
    if [ -z "$sline" ]; then echo "0 reverify timeouts suppressed in $sdays days ($STATE_DIR/reverify-suppressed.log)"
    else echo "$sline"; tail -n 20 "$STATE_DIR/reverify-suppressed.log" | awk -F'\t' '{printf "  %s  %s  inputs=%s  secs=%s\n", $1, $2, $3, $4}'; fi
    exit 0
  fi
  # Prebuilt-test-binary mode (off by default — see the FUZZ_PREBUILT section
  # above discover()). PREBUILT_DIR defaults to a sibling of MODULE_DIR, same
  # convention as STATE_DIR/LOG_DIR/FINDINGS_DIR, and MUST stay outside GOCACHE.
  : "${FUZZ_PREBUILT:=0}"; : "${PREBUILT_DIR:=$MODULE_DIR-prebuilt}"
  # Minimize-time cap for heavy coverage maps (off = unchanged behavior; see the
  # section above minimize_cap_for).
  : "${MINIMIZE_CAP:=off}"; : "${MINIMIZE_CAP_VALUE:=100x}"; : "${MINIMIZE_CAP_THRESHOLD:=100000}"
  : "${MINIMIZE_SLOW_RATE:=100}"; : "${MINIMIZE_SLOW_VALUE:=10x}"
  # Concurrent-target mode (off = unchanged behavior; see the section above
  # is_slow_target). CONCURRENT_MAX_TARGETS floors at 2 inside pick_group_size.
  : "${EXTRA_MODULES:=}"
  : "${CONCURRENT_TARGETS:=off}"; : "${CONCURRENT_SLOW_THRESHOLD:=20}"; : "${CONCURRENT_MAX_TARGETS:=3}"
  [ -n "${CRASH_MODE:-}" ] && echo "fuzz-runner: CRASH_MODE is deprecated — rename it to REPORT_MODE in fuzz.conf (honored for now)" >&2
  local eff; eff="$(effective_report_mode)"
  [ "$eff" = "${REPORT_MODE}" ] || echo "fuzz-runner: report mode $REPORT_MODE -> $eff for standalone module (disclosure safety)" >&2
  REPORT_MODE="$eff"
  mkdir -p "$STATE_DIR" "$LOG_DIR" "$FINDINGS_DIR"
  CONF_HASH="$(sha256sum "$CONF" | cut -d' ' -f1)"
  cd "$MODULE_DIR" || { echo "fuzz-runner: MODULE_DIR not found: $MODULE_DIR" >&2; exit 1; }
  setup_extra_modules
  ensure_taint_overlay
  [ -n "$EXTRA_MODULES" ] && [ "${FUZZ_PREBUILT:-0}" = 1 ] && log "EXTRA_MODULES is ignored with FUZZ_PREBUILT=1 (prebuilt discovery lists the root module only)"

  # Shared-module pin drift, warning-only: a target module fuzzing a version of a
  # library keyorix no longer ships (or ships a different version of) is silent
  # otherwise — this is what missed digitorus/pkcs7 drifting ~3 years stale.
  # check-shared-pins.sh only ships to rigs that deploy/deploy.sh has copied it to
  # (deploy.sh scps scripts/check-shared-pins.sh + scripts/pin-drift-allowlist.tsv
  # alongside the runner) — a rig without it just logs that once and moves on;
  # this is advisory, never a reason to refuse to fuzz.
  if [ -x "$SCRIPT_DIR/scripts/check-shared-pins.sh" ]; then
    # Check only the modules this rig actually fuzzes: with EXTRA_MODULES that is
    # those dirs (the root module is the baseline they are compared against);
    # without it, the whole MODULE_DIR as before.
    local dg_roots=() dg_m dg_root
    if [ -n "$EXTRA_MODULES" ]; then
      for dg_m in $EXTRA_MODULES; do dg_roots+=("$MODULE_DIR/$dg_m"); done
    else
      dg_roots=("$MODULE_DIR")
    fi
    for dg_root in "${dg_roots[@]}"; do
      "$SCRIPT_DIR/scripts/check-shared-pins.sh" --warn-only "$dg_root" 2>&1 |
        while IFS= read -r drift_line; do log "drift-guard: $drift_line"; done
    done
  else
    log "drift-guard: scripts/check-shared-pins.sh not deployed here — skipping (advisory only)"
  fi

  [ "$SOURCE_MODE" = "git" ] && sync_main
  mapfile -t TARGETS < <(discover_targets | sort | filter_targets)
  [ "${#TARGETS[@]}" -gt 0 ] || { log "no fuzz targets discovered under $MODULE_DIR"; exit 1; }
  log "discovered ${#TARGETS[@]} target(s); mode=$SOURCE_MODE/$REPORT_MODE default=$DEFAULT_FUZZTIME corpus_sync=$CORPUS_SYNC"

  local POS_FILE="$STATE_DIR/rotation-pos" i=0 s
  if [ -r "$POS_FILE" ]; then s="$(cat "$POS_FILE" 2>/dev/null || echo 0)"; [[ "$s" =~ ^[0-9]+$ ]] && i=$(( s % ${#TARGETS[@]} )); fi

  local gsize
  while true; do
    if [ "$(sha256sum "$CONF" | cut -d' ' -f1)" != "$CONF_HASH" ]; then
      log "fuzz.conf changed — reloading (resumes from rotation-pos)"; exec "$0" "$@"
    fi
    if [ "$i" -eq 0 ]; then
      [ "$SOURCE_MODE" = "git" ] && sync_main
      sync_corpus
      saturation_report
      reverify_suppressed_notice
      mapfile -t NEW < <(discover_targets | sort | filter_targets)
      if [ "${#NEW[@]}" -gt 0 ] && [ "${NEW[*]}" != "${TARGETS[*]}" ]; then
        log "target set changed (${#TARGETS[@]} -> ${#NEW[@]}) — reloading"; exec "$0" "$@"
      fi
    elif [ "$SOURCE_MODE" = "git" ]; then
      sync_main
    fi
    gsize="$(pick_group_size "$i")"
    echo "$(( (i+gsize) % ${#TARGETS[@]} ))" > "$POS_FILE"
    run_target_group "$i" "$gsize"
    i=$(( (i+gsize) % ${#TARGETS[@]} ))
  done
}

CONF="${FUZZ_CONF:-$SCRIPT_DIR/fuzz.conf}"
[ -n "${FUZZ_RUNNER_LIB:-}" ] && return 0 2>/dev/null   # test hook: source for functions only
main "$@"
