#!/usr/bin/env bash
# Shared helpers for the gosentry rediscovery pilot. Sourced, never executed.
#
# Layout under PILOT_HOME (default: ~/gosentry-pilot):
#   keyorix-cache/            (KEYORIX_CACHE) one full clone of keyorix (setup only, the only network use)
#   trees/<cand>/<variant>/   pinned exports (git archive + .pilot-commit), variant = vulnerable | fixed, overlay applied
#   runs/<run-id>/            one directory per rediscover.sh invocation (tree copy, log, JSON)
#   results/<matrix-id>/      JSON results written by run-matrix.sh
#   quarantine/               fuzz-cache directories moved out of the way (never deleted)

PILOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PILOT_HOME="${PILOT_HOME:-$HOME/gosentry-pilot}"
KEYORIX_CACHE="${KEYORIX_CACHE:-$PILOT_HOME/keyorix-cache}"
KEYORIX_URL="${KEYORIX_URL:-https://github.com/keyorixhq/keyorix.git}"

# Pinned stock toolchain for the native engine. The keyorix go.mod files ask for
# 1.26.6 .. 1.27.x; GOTOOLCHAIN=local keeps the toolchain fixed to what is installed.
PINNED_GO_VERSION="${PINNED_GO_VERSION:-go1.27.5}"
# Pinned gosentry commit (the server build the flags were verified against).
export GOSENTRY_PINNED_COMMIT="d29725910f180cb42f77334122c6158f38777bcf"

# Fixed measurement parameters, identical for both engines.
PARALLEL="${PARALLEL:-4}"          # go test -parallel (native workers / gosentry clients)
CPU_PIN="${CPU_PIN:-}"             # taskset -c list, e.g. "2-5"; empty = no pinning
GRACE_SECONDS="${GRACE_SECONDS:-120}"  # extra wall time after -fuzztime before the helper kills the engine

log() { printf '%s [%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${LOG_TAG:-pilot}" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

candidate_file() { printf '%s/candidates/%s.env' "$PILOT_DIR" "$1"; }

# load_candidate <id>: sources the .env into the caller's shell.
load_candidate() {
	local f
	f="$(candidate_file "$1")"
	[ -f "$f" ] || die "unknown candidate '$1' (no $f)"
	# shellcheck disable=SC1090
	. "$f"
	[ "$CAND_ID" = "$1" ] || die "candidate file $f declares CAND_ID=$CAND_ID"
}

list_candidates() {
	local f
	for f in "$PILOT_DIR"/candidates/*.env; do
		basename "$f" .env
	done
}

# go_env: exports the offline, pinned environment used for every go invocation
# after setup. GOWORK=off because keyorix ships a go.work that needs go.work.sum.
go_env() {
	export GOTOOLCHAIN=local GOWORK=off GOFLAGS='' GOPROXY=off GOSUMDB=off CGO_ENABLED="${CGO_ENABLED:-1}"
}

tree_dir() { printf '%s/trees/%s/%s' "$PILOT_HOME" "$1" "$2"; }

# tree_commit <tree>: the pinned commit an export was made from (see setup-worktrees.sh).
tree_commit() { cat "$1/.pilot-commit" 2>/dev/null || echo unknown; }

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	else
		shasum -a 256 "$1" | cut -d' ' -f1
	fi
}

# overlay_apply <cand> <tree>: copies the candidate's overlay files into the tree.
overlay_apply() {
	local cand="$1" tree="$2" src
	[ -n "${OVERLAY_DIR:-}" ] || return 0
	src="$PILOT_DIR/$OVERLAY_DIR"
	[ -d "$src" ] || die "overlay dir $src missing"
	# overlays are stored as *.go.tmpl so repo-wide Go tooling does not treat them as module code
	local f
	for f in "$src"/*.go.tmpl; do
		cp "$f" "$tree/$OVERLAY_DEST/$(basename "${f%.tmpl}")"
	done
	log "overlay for $cand applied from $OVERLAY_DIR into $OVERLAY_DEST"
}

# telemetry_init: decide once whether runs are recorded with `crbx-fz record` (host CPU, load, pressure, memory, disk,
# temperature every REC_INTERVAL, default 5s) and at what EUR/h. Off with MATRIX_RECORD=0. A missing crbx-fz is logged and the
# matrix runs without host telemetry. Price: MD_PRICE_PER_HOUR, else scripts/measurement-day/price-lookup.sh (host name, or
# MD_HOST_ID); no price means 0, which the recorder reads as "unrecorded", never as free.
telemetry_init() {
	TEL_FZ=""
	TEL_PRICE=0
	[ "${MATRIX_RECORD:-1}" = 0 ] && return 0
	local fz="${CRBX_FZ:-$(command -v crbx-fz 2>/dev/null || true)}" pl
	if [ -z "$fz" ] || [ ! -x "$fz" ]; then
		log "record: crbx-fz not found (set CRBX_FZ), runs without host telemetry"
		return 0
	fi
	TEL_FZ="$fz"
	pl="$PILOT_DIR/../../scripts/measurement-day/price-lookup.sh"
	if [ -n "${MD_PRICE_PER_HOUR:-}" ]; then
		TEL_PRICE="$MD_PRICE_PER_HOUR"
	elif [ -x "$pl" ] && TEL_PRICE="$("$pl" 2>/dev/null)"; then
		:
	else
		TEL_PRICE=0
		log "record: no price for this host (set MD_HOST_ID or MD_PRICE_PER_HOUR), cost stays unrecorded"
	fi
	log "record: host telemetry on, price $TEL_PRICE EUR/h"
}

# telemetry_prefix OUT_DIR: fills TEL_CMD with the recorder prefix for one run (empty when telemetry is off).
# Use as: ${TEL_CMD[@]+"${TEL_CMD[@]}"} command args
telemetry_prefix() {
	# shellcheck disable=SC2034  # read by run-matrix.sh
	TEL_CMD=()
	[ -n "${TEL_FZ:-}" ] || return 0
	# shellcheck disable=SC2034
	TEL_CMD=("$TEL_FZ" record -out "$1" -interval "${REC_INTERVAL:-5s}" -price-per-hour "$TEL_PRICE" --)
}
