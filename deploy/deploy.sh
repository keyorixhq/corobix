#!/usr/bin/env bash
# deploy.sh — one-command, git-stamped, verified operations on a fuzz rig.
#
# Three things this does, each human-gated and auditable:
#   <rig>... | --all         push THIS checkout's fuzz-runner.sh (+ lib/, scripts/,
#                            standalone target sources) to a running rig; no root,
#                            trips the runner's config-hash self-reload
#   --unit <rig>...          install/reconcile the rig's canonical systemd unit
#                            from deploy/systemd/<service>.service (sudo on the rig)
#   --bootstrap <rig>        cold-start ONE fresh rig: toolchain check, dirs, module,
#                            seed conf, runner, unit, enable --now (sudo on the rig)
#
# Preview any of it without touching a rig:  --dry-run  prints the exact plan.
#
# Rig facts (ssh host, runner path, conf, service, module) are NOT in this file:
# they are host-specific and live in a private registry, one line per rig.
# Start from deploy/rigs.conf.example, keep your copy in the private ops tree
# (default ops/deploy/rigs.conf) or point DEPLOY_RIGS_FILE at it.
#
# WHY push-from-here and not git-pull-on-the-rig: corobix is private, and
# the rigs only hold a deploy key scoped to the corpus repo — giving each rig a
# corobix read credential is more attack surface for no real gain. This runs
# from a checkout that already has repo access (your dev box), pushes the runner
# over ssh, and stamps the exact commit on the rig (DEPLOYED_FROM.txt) so what is
# running is always auditable. Human-gated: you run it, deliberately, per change.
#
# The plain runner push does NOT touch systemd (the rigs need a sudo password for
# that). The runner reloads itself on a config-hash change (exec "$0"), so after
# the new binary is in place we bump a marker line in the rig-local fuzz.conf to
# trigger that reload — no root required. --unit and --bootstrap DO touch systemd.
#
# Usage:
#   deploy/deploy.sh <rig>...                  runner push (see --list for rigs)
#   deploy/deploy.sh --all
#   deploy/deploy.sh --unit <rig>...           reconcile the systemd unit(s)
#   deploy/deploy.sh --bootstrap <rig>         cold-start a fresh rig
#   deploy/deploy.sh --dry-run <any of the above>
#   deploy/deploy.sh --list
#   DEPLOY_RIGS_FILE=<file>                    rig registry (default ops/deploy/rigs.conf)
#   DEPLOY_UNIT_DIR=<dir>                      canonical units (default deploy/systemd)
#   DEPLOY_SKIP_GATE=1 deploy/deploy.sh ...    skip the shellcheck+bats gate (not advised)
set -euo pipefail

die() { echo "deploy: $*" >&2; exit 1; }

# ── rig registry ─────────────────────────────────────────────────────────────
# One line per rig, '|' separated, '#' comments and blank lines ignored:
#   rig | ssh_host | runner_path | conf_path | service | module_repo | module_dir
# runner_path is the unit's ExecStart (where the SERVICE runs the runner from; a
# rig may share a runner copy with another). conf_path is the fuzz.conf that
# service's runner reads. module_repo is the git URL to clone for a git-mode rig,
# or '-' for a standalone rig (its sources come from targets/<rig>/).
# module_dir must equal MODULE_DIR in that rig's fuzz.conf.
DEPLOY_RIGS_FILE="${DEPLOY_RIGS_FILE:-ops/deploy/rigs.conf}"

registry_check() {
  [ -f "$DEPLOY_RIGS_FILE" ] || die "rig registry '$DEPLOY_RIGS_FILE' not found — copy deploy/rigs.conf.example there and fill in your rigs (or set DEPLOY_RIGS_FILE)"
}

rig_keys() { awk -F'|' '/^[[:space:]]*(#|$)/ {next} {gsub(/[[:space:]]/, "", $1); print $1}' "$DEPLOY_RIGS_FILE"; }

# rig_load <rig>: sets R_HOST R_RUNNER R_CONF R_SERVICE R_MREPO R_MDIR. Returns 1
# for an unknown rig; dies on a malformed record. Every value is later spliced
# into ssh command strings, so only plain tokens are accepted: no spaces, quotes,
# or shell metacharacters, and nothing that ssh could read as an option.
rig_load() {
  local line f
  line="$(awk -F'|' -v r="$1" '/^[[:space:]]*(#|$)/ {next} {k=$1; gsub(/[[:space:]]/, "", k)} k==r {print; exit}' "$DEPLOY_RIGS_FILE")"
  [ -n "$line" ] || return 1
  IFS='|' read -r _ R_HOST R_RUNNER R_CONF R_SERVICE R_MREPO R_MDIR <<<"$line"
  for f in R_HOST R_RUNNER R_CONF R_SERVICE R_MREPO R_MDIR; do
    printf -v "$f" '%s' "$(echo "${!f}" | tr -d '[:space:]')"
  done
  local re_host='^[A-Za-z0-9][A-Za-z0-9._@-]*$' re_path='^/[A-Za-z0-9._/-]+$'
  local re_svc='^[A-Za-z0-9][A-Za-z0-9._-]*$' re_repo='^https://[A-Za-z0-9._/-]+$'
  [[ $R_HOST =~ $re_host ]] || die "registry: rig '$1': bad ssh_host '$R_HOST'"
  [[ $R_RUNNER =~ $re_path ]] || die "registry: rig '$1': runner_path must be an absolute plain path, got '$R_RUNNER'"
  [[ $R_CONF =~ $re_path ]] || die "registry: rig '$1': conf_path must be an absolute plain path, got '$R_CONF'"
  [[ $R_SERVICE =~ $re_svc ]] || die "registry: rig '$1': bad service '$R_SERVICE'"
  [[ $R_MDIR =~ $re_path ]] || die "registry: rig '$1': module_dir must be an absolute plain path, got '$R_MDIR'"
  [ "$R_MREPO" = - ] || [[ $R_MREPO =~ $re_repo ]] || die "registry: rig '$1': module_repo must be '-' or an https URL, got '$R_MREPO'"
  [[ $1 =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "registry: bad rig name '$1'"
}

# Runs as root on the rig: args = service, action (restart|enable), base64 of the
# unit. The unit travels in the argument, not as a file in a shared /tmp that
# could be swapped between copy and install. Backs up the old unit, installs,
# daemon-reload, restarts (or enable --now for a fresh rig) and verifies. It does
# NOT remove unknown drop-ins: it lists them so you decide (the one-time removal
# is in deploy/systemd/README.md). No single quotes inside: it is sent as one
# quoted ssh argument.
# shellcheck disable=SC2016  # the $-expressions are meant for the rig's shell
UNIT_SCRIPT='set -euo pipefail
svc="$1"; action="$2"; b64="$3"; ts="$(date +%s)"
tmp="$(mktemp)"; trap "rm -f \"$tmp\"" EXIT
printf %s "$b64" | base64 -d > "$tmp"
[ -s "$tmp" ] || { echo "unit payload empty" >&2; exit 1; }
if [ -e "/etc/systemd/system/$svc.service" ]; then
  cp -a "/etc/systemd/system/$svc.service" "/root/$svc.service.bak.$ts"
  echo "backup: /root/$svc.service.bak.$ts"
fi
install -m0644 "$tmp" "/etc/systemd/system/$svc.service"
if [ -d "/etc/systemd/system/$svc.service.d" ]; then
  echo "NOTE: drop-ins still present under $svc.service.d (left in place):"
  ls -1 "/etc/systemd/system/$svc.service.d" || true
  echo "  Remove them by hand if they were meant to be folded into the unit (see deploy/systemd/README.md)."
fi
systemctl daemon-reload
if [ "$action" = enable ]; then systemctl enable --now "$svc"; else systemctl restart "$svc"; fi
sleep 5
systemctl is-active "$svc"
systemctl show "$svc" -p ExecStart -p MemoryMax -p MemorySwapMax --value'

# ── the sourcing guard: bats sources this file to test the helpers above without
# running main(). Mirrors the runner's FUZZ_RUNNER_LIB pattern.
[ -n "${DEPLOY_LIB:-}" ] && return 0 2>/dev/null

cd "$(dirname "$0")/.."   # repo root (after the lib guard so sourcing has no side effects)

DRY_RUN="${DRY_RUN:-0}"
DEPLOY_UNIT_DIR="${DEPLOY_UNIT_DIR:-deploy/systemd}"

gate() {
  [ "$DRY_RUN" = 1 ] && { echo "deploy: gate skipped (dry-run makes no changes)"; return 0; }
  [ "${DEPLOY_SKIP_GATE:-0}" = 1 ] && { echo "deploy: gate SKIPPED (DEPLOY_SKIP_GATE=1)"; return 0; }
  echo "deploy: gate — shellcheck + bats"
  command -v shellcheck >/dev/null || die "shellcheck not found (install it, or DEPLOY_SKIP_GATE=1)"
  # -x: follow the sourced lib/*.sh helpers (#39 added them; without -x SC1091 fails the gate)
  shellcheck -x fuzz-runner.sh deploy/deploy.sh || die "shellcheck failed — refusing to deploy"
  if command -v bats >/dev/null && [ -f tests/runner.bats ]; then
    bats tests/runner.bats >/dev/null || die "bats runner tests failed — refusing to deploy"
  else
    echo "deploy: (bats or tests/runner.bats missing — skipping test leg of gate)"
  fi
  echo "deploy: gate OK"
}

# Identity of what we are shipping (computed once).
GIT_SHA="$(git rev-parse HEAD)"
GIT_DESC="$(git describe --tags --always --dirty 2>/dev/null || git rev-parse --short HEAD)"
RUNNER_SHA="$(shasum -a 256 fuzz-runner.sh | cut -d' ' -f1)"
DEPLOYER="$(whoami)@$(hostname -s)"
DEPLOYED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

say() { printf '    %s\n' "$*"; }

# rrun <cmd...>: run the command, or under --dry-run print it instead. This is how
# the plan stays exact: every ssh/scp goes through here, so the plan IS the code.
rrun() {
  if [ "$DRY_RUN" = 1 ]; then say "$*"; return 0; fi
  "$@"
}

# seed_conf <rig>: seed fuzz.conf on the rig from examples/<rig>.conf, ONLY if absent.
seed_conf() {
  local rig="$1"
  if [ "$DRY_RUN" = 1 ]; then
    say "only if $R_HOST:$R_CONF is absent: scp examples/$rig.conf -> $R_HOST:$R_CONF"
    return 0
  fi
  # shellcheck disable=SC2029  # intentional: $R_CONF is a registry value validated by rig_load,
  # not something the remote shell should resolve independently.
  if ! ssh "$R_HOST" "[ -f '$R_CONF' ]"; then
    [ -f "examples/$rig.conf" ] || die "[$rig] rig has no fuzz.conf and there is no examples/$rig.conf to seed it from"
    scp -q "examples/$rig.conf" "$R_HOST:$R_CONF" || die "[$rig] scp fuzz.conf template failed"
    echo "    seeded $R_CONF from examples/$rig.conf (rig had none)"
  fi
}

# ── runner push (no root) ────────────────────────────────────────────────────
deploy_one() {
  local rig="$1" dir confdir
  rig_load "$rig" || die "unknown rig '$rig' (see --list)"
  dir="$(dirname "$R_RUNNER")"; confdir="$(dirname "$R_CONF")"
  echo "==> $rig ($R_HOST:$dir)"

  if [ "$confdir" = "$dir" ]; then
    rrun ssh "$R_HOST" mkdir -p "$dir" || die "[$rig] mkdir $dir failed"
  else
    rrun ssh "$R_HOST" mkdir -p "$dir" "$confdir" || die "[$rig] mkdir $dir $confdir failed"
  fi

  # Seed fuzz.conf from the checked-in template when the rig has none yet. Never
  # overwrites an existing one -- fuzz.conf is box-local/gitignored by design
  # (targets/README.md), so nothing else ever creates it, and a config fix (e.g.
  # lifting an EXCLUDE) only reaches a rig this way on first deploy or a rebuild.
  seed_conf "$rig"

  # The runner sources lib/*.sh at startup. Ship them BEFORE the runner is swapped in,
  # otherwise a rig gets a runner whose helper functions do not exist (every crash
  # notification then has an empty body, which ntfy shows as "triggered").
  rrun ssh "$R_HOST" mkdir -p "$dir/lib" || die "[$rig] mkdir lib failed"
  rrun scp -q lib/*.sh "$R_HOST:$dir/lib/" || die "[$rig] scp lib failed"

  rrun scp -q fuzz-runner.sh "$R_HOST:$dir/.fuzz-runner.sh.new" || die "[$rig] scp failed"

  # Advisory-only helper the runner shells out to at startup if present (see
  # fuzz-runner.sh's drift-guard call) — not sha-verified like the runner itself,
  # since a stale/missing copy only means one warning line is skipped, never a
  # wrong fuzz result.
  rrun ssh "$R_HOST" mkdir -p "$dir/scripts" || die "[$rig] mkdir scripts failed"
  rrun scp -q scripts/check-shared-pins.sh scripts/pin-drift-allowlist.tsv "$R_HOST:$dir/scripts/" || die "[$rig] scp drift-guard failed"

  # Standalone target modules (libs-extra, libs) ARE the rig's module dir, so ship
  # their sources (go.mod, go.sum, *_test.go, testdata) too -- otherwise the rig keeps
  # whatever was copied by hand months ago (libs-extra ran Sept sources and pins).
  # The module dir can differ from the runner dir (a rig may run a shared runner copy).
  if [ "$R_MREPO" = - ]; then
    [ -f "targets/$rig/go.mod" ] || die "[$rig] targets/$rig/go.mod missing"
    if [ "$DRY_RUN" = 1 ]; then
      say "ssh $R_HOST mkdir -p $R_MDIR"
      say "tar -C targets/$rig -cf - . | ssh $R_HOST tar -xf - -C $R_MDIR   (targets/$rig sources)"
    else
      ssh "$R_HOST" mkdir -p "$R_MDIR" || die "[$rig] mkdir $R_MDIR failed"
      # shellcheck disable=SC2029  # registry value validated by rig_load; client-side expansion intended
      COPYFILE_DISABLE=1 tar -C "targets/$rig" -cf - --exclude='._*' --exclude='*.syncbak' . |
        ssh "$R_HOST" "tar -xf - -C '$R_MDIR'" || die "[$rig] ship targets/$rig failed"
      echo "    shipped targets/$rig sources"
    fi
  fi

  if [ "$DRY_RUN" = 1 ]; then
    say "ssh $R_HOST bash -s -- $dir $RUNNER_SHA $R_CONF $GIT_SHA $GIT_DESC $DEPLOYER $DEPLOYED_AT"
    say "  on the rig: verify sha256 of .fuzz-runner.sh.new == $RUNNER_SHA, chmod +x, mv over fuzz-runner.sh,"
    say "  write $dir/DEPLOYED_FROM.txt ($GIT_DESC), bump the reload marker in $R_CONF"
    return 0
  fi
  # Quoted heredoc: NO local expansion. All values are passed as positional args
  # (each a single space-free token: paths, hex shas, a tag, user@host, an ISO ts),
  # so ssh's arg-joining is safe and the remote does all the work.
  ssh "$R_HOST" bash -s -- \
      "$dir" "$RUNNER_SHA" "$R_CONF" "$GIT_SHA" "$GIT_DESC" "$DEPLOYER" "$DEPLOYED_AT" <<'EOF' || die "[$rig] remote install failed"
set -euo pipefail
dir="$1"; want_sha="$2"; conf="$3"; git_sha="$4"; git_desc="$5"; deployer="$6"; at="$7"
got="$(sha256sum "$dir/.fuzz-runner.sh.new" | cut -d' ' -f1)"
[ "$got" = "$want_sha" ] || { echo "sha mismatch: want $want_sha got $got" >&2; rm -f "$dir/.fuzz-runner.sh.new"; exit 1; }
chmod +x "$dir/.fuzz-runner.sh.new"
mv -f "$dir/.fuzz-runner.sh.new" "$dir/fuzz-runner.sh"
printf 'runner=fuzz-runner.sh\ngit_sha=%s\ngit_describe=%s\nsha256=%s\ndeployed_at=%s\ndeployed_by=%s\n' \
  "$git_sha" "$git_desc" "$want_sha" "$at" "$deployer" > "$dir/DEPLOYED_FROM.txt"
# Bump a marker line in fuzz.conf to change its hash and trip the runner's
# config-hash reload (exec "$0"), which picks up the new binary. No root needed.
if [ -w "$conf" ]; then
  grep -v '^# _deployed_runner:' "$conf" > "$conf.tmp" 2>/dev/null || true
  printf '# _deployed_runner: %s %s\n' "$git_desc" "$at" >> "$conf.tmp"
  mv -f "$conf.tmp" "$conf"
  echo "reload triggered via $conf"
else
  echo "WARN: $conf not writable — runner will reload on its next config change" >&2
fi
echo "installed sha256=$(sha256sum "$dir/fuzz-runner.sh" | cut -d' ' -f1)"
EOF
  echo "    stamped $GIT_DESC ($RUNNER_SHA)"
}

# ── systemd unit install / reconcile (needs sudo on the rig) ─────────────────

# install_unit <rig> [restart|enable]
install_unit() {
  local rig="$1" action="${2:-restart}" unit b64
  rig_load "$rig" || die "unknown rig '$rig' (see --list)"
  unit="$DEPLOY_UNIT_DIR/$R_SERVICE.service"
  [ -f "$unit" ] || die "[$rig] canonical unit $unit not found"
  echo "==> unit $rig ($R_HOST: $R_SERVICE.service, $action)"
  if [ "$DRY_RUN" = 1 ]; then
    say "ssh -t $R_HOST sudo bash -c <script> _ $R_SERVICE $action <base64 of $unit>"
    say "  on the rig: back up /etc/systemd/system/$R_SERVICE.service, install -m0644 the unit there,"
    say "  list (never remove) drop-ins under $R_SERVICE.service.d, daemon-reload,"
    if [ "$action" = enable ]; then say "  enable --now $R_SERVICE; verify is-active"; else say "  restart $R_SERVICE; verify is-active"; fi
    return 0
  fi
  b64="$(base64 < "$unit" | tr -d '\n')"
  # shellcheck disable=SC2029  # intentional: the script and values are sent as one quoted argument
  ssh -t "$R_HOST" sudo bash -c "'$UNIT_SCRIPT'" _ "$R_SERVICE" "$action" "$b64" || die "[$rig] unit install failed"
  echo "    installed $R_SERVICE.service (backup, if any, on the rig at /root/$R_SERVICE.service.bak.*)"
}

# ── cold-start bootstrap of a fresh rig (needs sudo on the rig) ──────────────
bootstrap_one() {
  local rig="$1" dir
  rig_load "$rig" || die "unknown rig '$rig' (see --list)"
  dir="$(dirname "$R_RUNNER")"
  echo "==> bootstrap $rig ($R_HOST)  runner=$dir  module=$R_MDIR"

  rrun ssh "$R_HOST" 'command -v go >/dev/null && command -v git >/dev/null' \
    || die "[$rig] rig is missing go and/or git on PATH — install the toolchain first"

  if [ "$R_MREPO" = - ]; then
    say "module: standalone — targets/$rig sources are shipped by the runner push below"
  elif [ "$DRY_RUN" = 1 ]; then
    say "only if $R_HOST:$R_MDIR/.git is absent: ssh $R_HOST git clone $R_MREPO $R_MDIR"
  else
    # shellcheck disable=SC2029  # registry values validated by rig_load; client-side expansion intended
    ssh "$R_HOST" "test -d '$R_MDIR/.git' || git clone '$R_MREPO' '$R_MDIR'" \
      || die "[$rig] module clone failed (create $R_MDIR with the right owner, or clone by hand, then re-run)"
  fi

  # dirs, seed conf (only if absent), lib/, scripts/, runner, target sources, stamp
  deploy_one "$rig"
  install_unit "$rig" enable
  echo "    bootstrapped $rig — verify: ssh $R_HOST systemctl is-active $R_SERVICE; tail its rotation log"
}

usage() { sed -n '2,41p' "$0" | sed 's/^# \{0,1\}//'; }

main() {
  local args=() a mode=deploy
  for a in "$@"; do if [ "$a" = --dry-run ]; then DRY_RUN=1; else args+=("$a"); fi; done
  set -- ${args[@]+"${args[@]}"}
  [ "$#" -ge 1 ] || { usage; exit 1; }
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --unit) mode=unit; shift ;;
    --bootstrap) mode=bootstrap; shift ;;
  esac
  registry_check
  if [ "${1:-}" = "--list" ]; then rig_keys; exit 0; fi
  [ "$#" -ge 1 ] || die "no rig(s) given (see --list)"

  # Build + validate the target list in main's own shell (NOT a subshell) so a
  # bad rig's die() aborts the command instead of just a subshell.
  local targets=() r
  if [ "$1" = "--all" ]; then
    while IFS= read -r r; do targets+=("$r"); done < <(rig_keys)
  else
    targets=("$@")
  fi
  [ "${#targets[@]}" -ge 1 ] || die "no rigs in $DEPLOY_RIGS_FILE"
  for r in "${targets[@]}"; do
    rig_load "$r" || die "unknown rig '$r' (valid: $(rig_keys | tr '\n' ' '))"
  done

  local dry_label=""; [ "$DRY_RUN" = 1 ] && dry_label=" (dry-run)"
  case "$mode" in
    deploy)
      gate
      echo "deploy: shipping $GIT_DESC ($RUNNER_SHA) to: ${targets[*]}$dry_label"
      for r in "${targets[@]}"; do deploy_one "$r"; done
      echo "deploy: done — ${#targets[@]} rig(s). Audit: ssh <host> cat <dir>/DEPLOYED_FROM.txt" ;;
    unit)
      echo "deploy: installing canonical unit(s) to: ${targets[*]}$dry_label"
      for r in "${targets[@]}"; do install_unit "$r"; done
      echo "deploy: unit(s) done — ${#targets[@]} rig(s)." ;;
    bootstrap)
      [ "${#targets[@]}" -eq 1 ] || die "--bootstrap takes exactly one rig at a time"
      gate
      echo "deploy: bootstrapping ${targets[0]}$dry_label"
      bootstrap_one "${targets[0]}"
      if [ "$DRY_RUN" = 1 ]; then echo "deploy: [dry-run] no changes made. Re-run without --dry-run on a prepared rig."; fi ;;
  esac
}

main "$@"
