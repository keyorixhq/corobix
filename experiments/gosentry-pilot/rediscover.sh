#!/usr/bin/env bash
# rediscover.sh <candidate> <engine: native|gosentry> <seed> <budget-seconds>
#
# Copies the pinned vulnerable tree (with its overlay and starting corpus) into a
# fresh run directory, runs ONE engine on ONE fuzz target for at most <budget>
# seconds of fuzzing, and writes one JSON result. Offline: no network access.
#
# Environment (all optional unless noted):
#   PILOT_HOME         workspace root (default ~/gosentry-pilot)
#   OUT_DIR            where the result JSON goes (default $PILOT_HOME/results/adhoc)
#   PARALLEL           go test -parallel, same for both engines (default 4)
#   CPU_PIN            taskset CPU list for both engines (default: no pinning)
#   GOSENTRY_GO        REQUIRED for engine=gosentry: path to the gosentry `go` binary
#   GOSENTRY_SEED_ARGS extra gosentry flags carrying the seed, '{seed}' is replaced
#                      (empty = the seed is only recorded; JSON says seed_applied=false)
#   GOSENTRY_START_RE / GOSENTRY_CRASH_RE  override the log patterns for gosentry
#   GOSENTRY_RUNNER    the Rust runner (golibafl) used to replay saved gosentry objectives after the run
#                      (default: <GOSENTRY_REAL_GO dir>/../golibafl/target/release/golibafl when GOSENTRY_REAL_GO is set)
#   NATIVE_GO          native `go` binary (default: go on PATH, must be the pinned version)
set -euo pipefail
LOG_TAG=rediscover
# shellcheck source=lib/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

[ "$#" -eq 4 ] || die "usage: rediscover.sh <candidate> <native|gosentry> <seed> <budget-seconds>"
cand="$1" engine="$2" seed="$3" budget="$4"
case "$engine" in native | gosentry) ;; *) die "engine must be native or gosentry, got '$engine'" ;; esac
case "$seed" in '' | *[!0-9]*) die "seed must be a non-negative integer, got '$seed'" ;; esac
case "$budget" in '' | *[!0-9]* | 0) die "budget must be a positive integer (seconds), got '$budget'" ;; esac
load_candidate "$cand"
go_env

src="$(tree_dir "$cand" vulnerable)"
[ -d "$src" ] || die "$src missing: run setup-worktrees.sh $cand first"
[ "$(tree_commit "$src")" = "$VULN_COMMIT" ] || die "$src is not at pinned $VULN_COMMIT"

# --- engine binary, flags, log patterns --------------------------------------
native_start='^fuzz: elapsed: '
native_crash='^(fuzz: minimizing|--- FAIL: |\s+Failing input written to|.*failure while testing seed corpus)'
seed_applied=true
if [ "$engine" = native ]; then
	gobin="${NATIVE_GO:-go}"
	have="$("$gobin" env GOVERSION)"
	[ "$have" = "$PINNED_GO_VERSION" ] || [ "${ALLOW_GO_MISMATCH:-0}" = 1 ] ||
		die "native go is $have, pinned is $PINNED_GO_VERSION"
	engine_flags=(-fuzzminimizetime 0s)
	start_re="$native_start"
	crash_re="$native_crash"
	export GODEBUG="${GODEBUG:+$GODEBUG,}fuzzseed=$seed"
	engine_version="$("$gobin" version)"
	gosentry_commit=""
else
	[ -n "${GOSENTRY_GO:-}" ] || die "engine=gosentry needs GOSENTRY_GO=<path to the gosentry go binary>"
	[ -x "$GOSENTRY_GO" ] || die "GOSENTRY_GO=$GOSENTRY_GO is not executable"
	gobin="$GOSENTRY_GO"
	# Flags verified on the server build (pinned commit, `go help testflag`). All three
	# -focus/-catch flags are required or gosentry refuses; detectors are a separate experiment.
	engine_flags=(-use-libafl=true -focus-on-new-code=false -catch-races=false -catch-leaks=false)
	seed_applied=false
	if [ -n "${GOSENTRY_SEED_ARGS:-}" ]; then
		# shellcheck disable=SC2206  # word splitting of the operator-supplied flag string is intended
		extra=(${GOSENTRY_SEED_ARGS//\{seed\}/$seed})
		engine_flags+=("${extra[@]}")
		seed_applied=true
	fi
	start_re="${GOSENTRY_START_RE:-^fuzz: }"
	crash_re="${GOSENTRY_CRASH_RE:-$native_crash|^panic: |objectives: [1-9]}"
	engine_version="$("$gobin" version)"
	gosentry_commit="$GOSENTRY_PINNED_COMMIT"
fi
fuzz_cmd=("$gobin" test -run '^$' -fuzz "^${FUZZ_TARGET}\$" -parallel "$PARALLEL" "${engine_flags[@]}")

pin=()
if [ -n "$CPU_PIN" ]; then
	if command -v taskset >/dev/null 2>&1; then
		pin=(taskset -c "$CPU_PIN")
	else
		log "CPU_PIN=$CPU_PIN ignored: taskset not available on this host"
	fi
fi

# --- clean run directory with a fresh copy of the tree -------------------------
run_id="${cand}-${engine}-s${seed}-$(date -u +%Y%m%dT%H%M%SZ)"
run_dir="$PILOT_HOME/runs/$run_id"
mkdir -p "$run_dir"
cp -R "$src" "$run_dir/tree"
tree="$run_dir/tree"
corpus_dir="$tree/${FUZZ_PKG#./}/testdata/fuzz/$FUZZ_TARGET"
log "run $run_id: tree copied to $tree"

# --- starting corpus: record it and prove the reproducer is not in it ----------
corpus_files=0
manifest=""
if [ -d "$corpus_dir" ]; then
	for f in "$corpus_dir"/*; do
		[ -f "$f" ] || continue
		corpus_files=$((corpus_files + 1))
		h="$(sha256_of "$f")"
		manifest="$manifest$h
"
		if [ -n "$REPRO_SHA256" ] && [ "$h" = "$REPRO_SHA256" ]; then
			die "starting corpus contains the reproducer ($f): refusing to run"
		fi
	done
fi
corpus_manifest_sha="$(printf '%s' "$manifest" | sort | { sha256sum 2>/dev/null || shasum -a 256; } | cut -d' ' -f1)"
log "starting corpus: $corpus_files file(s) under testdata/fuzz plus the f.Add seeds of the target; reproducer sha256 absent"

# --- fresh fuzz cache; warm the build outside the budget ----------------------
export GOCACHE="${PILOT_GOCACHE:-$PILOT_HOME/gocache/$engine}"
mkdir -p "$GOCACHE"
importpath="$(cd "$tree" && "$gobin" list -f '{{.ImportPath}}' "$FUZZ_PKG")"
fuzz_cache="$GOCACHE/fuzz/$importpath/$FUZZ_TARGET"
quarantine_fuzz_cache() {
	if [ -d "$fuzz_cache" ]; then
		mkdir -p "$PILOT_HOME/quarantine"
		mv "$fuzz_cache" "$PILOT_HOME/quarantine/$run_id-$1-fuzzcache"
		log "fuzz cache moved to quarantine ($1)"
	fi
}
quarantine_fuzz_cache before
if [ "$engine" = gosentry ]; then
	# -fuzztime 1x is not supported with -use-libafl (calibration 2026-12-20), and the Rust runner is rebuilt inside
	# every gosentry run anyway; that build is covered by GRACE_SECONDS (see PROTOCOL.md, calibration results).
	log "warm step skipped for gosentry (no -fuzztime 1x with -use-libafl); the runner build counts against GRACE_SECONDS"
	: >"$run_dir/warm.log"
else
	log "warming the instrumented build (1 execution, outside the budget)"
	(cd "$tree" && ${pin[@]+"${pin[@]}"} "${fuzz_cmd[@]}" -fuzztime 1x "$FUZZ_PKG") >"$run_dir/warm.log" 2>&1 || log "warm run exited non-zero (see $run_dir/warm.log); continuing"
fi
quarantine_fuzz_cache warm
if [ -d "$corpus_dir" ]; then
	# a warm-up crash would leave a new file: move any file not in the pinned starting set
	for f in "$corpus_dir"/*; do
		[ -f "$f" ] || continue
		h="$(sha256_of "$f")"
		case "$manifest" in *"$h"*) ;; *)
			mv "$f" "$run_dir/warm-extra-$(basename "$f")"
			log "warm run wrote an extra corpus file; moved aside"
			;;
		esac
	done
fi

# --- the measured run -------------------------------------------------------
out_dir="${OUT_DIR:-$PILOT_HOME/results/adhoc}"
mkdir -p "$out_dir"
result="$out_dir/${cand}__${engine}__s${seed}.json"
{ [ -f /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor ] && governor="$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"; } || governor="unknown"
{ [ -f /sys/devices/system/cpu/intel_pstate/no_turbo ] && turbo="no_turbo=$(cat /sys/devices/system/cpu/intel_pstate/no_turbo)"; } ||
	{ [ -f /sys/devices/system/cpu/cpufreq/boost ] && turbo="boost=$(cat /sys/devices/system/cpu/cpufreq/boost)"; } || turbo="unknown"
if [ -r /proc/loadavg ]; then
	loadavg="$(cut -d' ' -f1 /proc/loadavg)"
else
	loadavg="$(uptime | sed 's/.*load averages*: *//; s/[, ].*//')"
fi
pilot_commit="$(git -C "$PILOT_DIR" rev-parse HEAD 2>/dev/null || echo unknown)"

touch "$run_dir/.started"
log "running $engine on $cand/$FUZZ_TARGET: budget ${budget}s, parallel $PARALLEL, seed $seed (applied=$seed_applied)"
python3 -I "$PILOT_DIR/lib/runengine.py" \
	--cwd "$tree" --log "$run_dir/engine.log" --json "$result" \
	--wall-limit "$((budget + GRACE_SECONDS))" \
	--start-re "$start_re" --crash-re "$crash_re" --expect-re "$EXPECT_RE" \
	--corpus-dir "$corpus_dir" \
	--kv "candidate=$cand" --kv "engine=$engine" --kv "seed=$seed" --kv "seed_applied=$seed_applied" \
	--kv "budget_seconds=$budget" --kv "parallel=$PARALLEL" --kv "cpu_pin=${CPU_PIN:-none}" \
	--kv "fuzz_target=$FUZZ_TARGET" --kv "fuzz_pkg=$FUZZ_PKG" \
	--kv "engine_version=$engine_version" --kv "gosentry_pinned_commit=$gosentry_commit" \
	--kv "pinned_go_version=$PINNED_GO_VERSION" \
	--kv "keyorix_vulnerable_commit=$VULN_COMMIT" --kv "keyorix_fixed_commit=$FIXED_COMMIT" \
	--kv "pilot_commit=$pilot_commit" \
	--kv "starting_corpus_files=$corpus_files" --kv "starting_corpus_manifest_sha256=$corpus_manifest_sha" \
	--kv "host=$(uname -sr) $(uname -m)" --kv "cpu_governor=$governor" --kv "turbo=$turbo" \
	--kv "loadavg_1m_at_start=$loadavg" \
	--kv "run_dir=$run_dir" \
	-- ${pin[@]+"${pin[@]}"} "${fuzz_cmd[@]}" -fuzztime "${budget}s" "$FUZZ_PKG"
if [ "$engine" = gosentry ] && [ -f "$result" ]; then
	# The gosentry engine log has no failure text, so the class of a saved objective is judged by replaying it with
	# the runner that was just built for this target. Result JSON gets sha256/path/exit code/site only (no bytes).
	runner="${GOSENTRY_RUNNER:-}"
	if [ -z "$runner" ] && [ -n "${GOSENTRY_REAL_GO:-}" ]; then
		runner="$(dirname "$GOSENTRY_REAL_GO")/../golibafl/target/release/golibafl"
	fi
	python3 -I "$PILOT_DIR/lib/replay_gosentry.py" \
		--json "$result" --cache "$GOCACHE/fuzz/$importpath" --target "$FUZZ_TARGET" \
		--since-file "$run_dir/.started" --runner "$runner" --expect-re "$EXPECT_RE" --out-dir "$run_dir" ||
		log "objective replay failed (result JSON left without replay fields)"
fi
quarantine_fuzz_cache after
log "result: $result"
