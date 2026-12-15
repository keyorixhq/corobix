#!/usr/bin/env bats
# Tests for deploy/deploy.sh: the rig registry, arg handling, --dry-run plans and
# the unit/bootstrap/push command sequences. Everything is offline: deploy.sh
# returns before main() when DEPLOY_LIB is set (registry helpers are sourced), and
# the script-level tests put recording ssh/scp stubs first on PATH, so no test can
# reach a rig. The registry is deploy/rigs.conf.example (placeholder hosts only).

ROOT="${BATS_TEST_DIRNAME}/.."
DEPLOY="$ROOT/deploy/deploy.sh"

setup() {
  export DEPLOY_RIGS_FILE="$ROOT/deploy/rigs.conf.example"
  export DEPLOY_SKIP_GATE=1
  CALLS="$BATS_TEST_TMPDIR/calls"; : > "$CALLS"
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  for tool in ssh scp; do
    cat > "$BATS_TEST_TMPDIR/bin/$tool" <<EOF
#!/bin/sh
# recording stub: log the first line of the call, remember the last two args, succeed
echo "$tool \$*" | head -n 1 >> "$CALLS"
for a in "\$@"; do p2="\$p1"; p1="\$a"; done
printf '%s' "\$p1" > "$BATS_TEST_TMPDIR/$tool.last1"
printf '%s' "\$p2" > "$BATS_TEST_TMPDIR/$tool.last2"
[ -t 0 ] || cat >/dev/null
exit 0
EOF
    chmod +x "$BATS_TEST_TMPDIR/bin/$tool"
  done
}

with_stubs() { PATH="$BATS_TEST_TMPDIR/bin:$PATH" "$@"; }

# --- registry (sourced, no main) --------------------------------------------

@test "rig_keys lists the registry rigs in file order" {
  DEPLOY_LIB=1 source "$DEPLOY"
  run rig_keys
  [ "$status" -eq 0 ]
  [ "${lines[0]}" = keyorix ]
  [ "${lines[1]}" = dashdiag ]
  [ "${lines[2]}" = libs-extra ]
  [ "${lines[3]}" = libs ]
}

@test "rig_load: every listed rig resolves; unknown does not" {
  DEPLOY_LIB=1 source "$DEPLOY"
  for r in keyorix dashdiag libs-extra libs; do rig_load "$r"; done
  run rig_load bogus
  [ "$status" -eq 1 ]
}

@test "rig_load: git rigs carry a module repo, standalone rigs carry '-'" {
  DEPLOY_LIB=1 source "$DEPLOY"
  rig_load keyorix;    [[ "$R_MREPO" == https://* ]]
  rig_load dashdiag;   [[ "$R_MREPO" == https://* ]]
  rig_load libs-extra; [ "$R_MREPO" = - ]
  rig_load libs;       [ "$R_MREPO" = - ]
}

@test "rig_load: a rig sharing a runner copy resolves to the SAME runner path, own conf" {
  DEPLOY_LIB=1 source "$DEPLOY"
  rig_load dashdiag;   shared="$R_RUNNER"; dd_conf="$R_CONF"
  rig_load libs-extra
  [ "$R_RUNNER" = "$shared" ]
  [ "$R_CONF" != "$dd_conf" ]
}

@test "every rig's service has a tracked canonical unit file" {
  DEPLOY_LIB=1 source "$DEPLOY"
  for r in keyorix dashdiag libs-extra libs; do
    rig_load "$r"
    [ -f "$ROOT/deploy/systemd/$R_SERVICE.service" ]
  done
}

# --- registry hardening: values are spliced into ssh command strings ---------

write_registry() { printf '%s\n' "$1" > "$BATS_TEST_TMPDIR/rigs.conf"; export DEPLOY_RIGS_FILE="$BATS_TEST_TMPDIR/rigs.conf"; }

@test "rig_load rejects an ssh_host that ssh would read as an option" {
  write_registry 'x|-oProxyCommand=evil|/srv/r/fuzz-runner.sh|/srv/r/fuzz.conf|svc|-|/srv/m'
  run bash -c "DEPLOY_LIB=1 source '$DEPLOY'; rig_load x"
  [ "$status" -ne 0 ]
  [[ "$output" == *"bad ssh_host"* ]]
}

@test "rig_load rejects shell metacharacters in a path" {
  write_registry 'x|host|/srv/r/fuzz-runner.sh|/srv/r/fuzz.conf;touch /x|svc|-|/srv/m'
  run bash -c "DEPLOY_LIB=1 source '$DEPLOY'; rig_load x"
  [ "$status" -ne 0 ]
  [[ "$output" == *"conf_path"* ]]
}

@test "rig_load rejects a non-https module repo" {
  write_registry 'x|host|/srv/r/fuzz-runner.sh|/srv/r/fuzz.conf|svc|git@example.invalid:o/r.git|/srv/m'
  run bash -c "DEPLOY_LIB=1 source '$DEPLOY'; rig_load x"
  [ "$status" -ne 0 ]
  [[ "$output" == *"module_repo"* ]]
}

@test "a missing registry names the example to copy" {
  run env DEPLOY_RIGS_FILE="$BATS_TEST_TMPDIR/nope" bash "$DEPLOY" --list
  [ "$status" -ne 0 ]
  [[ "$output" == *"rigs.conf.example"* ]]
}

# --- arg handling ------------------------------------------------------------

@test "--list prints exactly the registry rigs" {
  run bash "$DEPLOY" --list
  [ "$status" -eq 0 ]
  [ "${#lines[@]}" -eq 4 ]
  [ "${lines[0]}" = keyorix ]
  [ "${lines[3]}" = libs ]
}

@test "unknown rig aborts with non-zero (deploy mode)" {
  run bash "$DEPLOY" --dry-run bogus
  [ "$status" -ne 0 ]
  [[ "$output" == *"unknown rig 'bogus'"* ]]
}

@test "unknown rig aborts with non-zero (unit mode) before any rig is touched" {
  run bash "$DEPLOY" --dry-run --unit bogus
  [ "$status" -ne 0 ]
  [[ "$output" == *"unknown rig 'bogus'"* ]]
  [[ "$output" != *"unit(s) done"* ]]
}

@test "a valid rig followed by an unknown one touches nothing" {
  run with_stubs bash "$DEPLOY" keyorix bogus
  [ "$status" -ne 0 ]
  [ ! -s "$CALLS" ]
}

@test "--dry-run is accepted after the action too" {
  run bash "$DEPLOY" --unit --dry-run keyorix
  [ "$status" -eq 0 ]
  [[ "$output" == *"(dry-run)"* ]]
}

@test "--bootstrap takes exactly one rig" {
  run bash "$DEPLOY" --dry-run --bootstrap keyorix dashdiag
  [ "$status" -ne 0 ]
  [[ "$output" == *"exactly one rig"* ]]
}

@test "no arguments prints usage and fails" {
  run bash "$DEPLOY"
  [ "$status" -ne 0 ]
  [[ "$output" == *"--bootstrap"* ]]
}

# --- dry-run plans -----------------------------------------------------------

@test "dry-run never calls ssh or scp (any mode)" {
  run with_stubs bash "$DEPLOY" --dry-run --all
  [ "$status" -eq 0 ]
  run with_stubs bash "$DEPLOY" --dry-run --unit --all
  [ "$status" -eq 0 ]
  run with_stubs bash "$DEPLOY" --dry-run --bootstrap libs
  [ "$status" -eq 0 ]
  [ ! -s "$CALLS" ]
}

@test "dry-run push plan: shared runner path, own conf, every shipped piece" {
  run bash "$DEPLOY" --dry-run libs-extra
  [ "$status" -eq 0 ]
  [[ "$output" == *"scp -q fuzz-runner.sh rig-shared:/srv/corobix/.fuzz-runner.sh.new"* ]]
  [[ "$output" == *"scp -q lib/"* ]]
  [[ "$output" == *"scripts/check-shared-pins.sh"* ]]
  [[ "$output" == *"targets/libs-extra"*"/srv/libs-extra-fuzz"* ]]
  [[ "$output" == *"examples/libs-extra.conf"* ]]
  [[ "$output" == *"bump the reload marker in /srv/libs-extra-fuzz/fuzz.conf"* ]]
}

@test "dry-run push plan: a git rig does not ship target sources" {
  run bash "$DEPLOY" --dry-run keyorix
  [ "$status" -eq 0 ]
  [[ "$output" != *"tar -C targets"* ]]
}

@test "dry-run unit plan names the canonical unit and the install target" {
  run bash "$DEPLOY" --dry-run --unit keyorix
  [ "$status" -eq 0 ]
  [[ "$output" == *"base64 of deploy/systemd/keyorix-fuzz.service"* ]]
  [[ "$output" == *"/etc/systemd/system/keyorix-fuzz.service"* ]]
  [[ "$output" == *"restart keyorix-fuzz"* ]]
}

@test "--unit fails when the canonical unit file is missing" {
  run env DEPLOY_UNIT_DIR="$BATS_TEST_TMPDIR/none" bash "$DEPLOY" --dry-run --unit keyorix
  [ "$status" -ne 0 ]
  [[ "$output" == *"not found"* ]]
}

@test "dry-run bootstrap (git rig): clone, seed, push, unit, enable" {
  run bash "$DEPLOY" --dry-run --bootstrap dashdiag
  [ "$status" -eq 0 ]
  [[ "$output" == *"git clone https://example.invalid/org/dashdiag.git /srv/dashdiag"* ]]
  [[ "$output" == *"examples/dashdiag.conf"* ]]
  [[ "$output" == *"enable --now dashdiag-fuzz"* ]]
  [[ "$output" == *"no changes made"* ]]
}

@test "dry-run bootstrap (standalone rig): no clone, sources come from targets/" {
  run bash "$DEPLOY" --dry-run --bootstrap libs
  [ "$status" -eq 0 ]
  [[ "$output" == *"standalone"* ]]
  [[ "$output" != *"git clone"* ]]
  [[ "$output" == *"tar -C targets/libs"* ]]
}

# --- real (stubbed) command sequences -----------------------------------------

@test "push: the runner lands in the SERVICE's runner dir, target sources in the module dir" {
  run with_stubs bash "$DEPLOY" libs-extra
  [ "$status" -eq 0 ]
  grep -q 'scp -q fuzz-runner.sh rig-shared:/srv/corobix/.fuzz-runner.sh.new' "$CALLS"
  grep -q 'ssh rig-shared tar -xf - -C' "$CALLS"
  grep -q "/srv/libs-extra-fuzz" "$CALLS"
  # the sha-verified install runs against the shared runner dir and the rig's own conf
  grep -q 'ssh rig-shared bash -s -- /srv/corobix .* /srv/libs-extra-fuzz/fuzz.conf' "$CALLS"
}

@test "unit: ships the exact unit bytes (base64) to sudo, restart action" {
  run with_stubs bash "$DEPLOY" --unit keyorix
  [ "$status" -eq 0 ]
  grep -q 'ssh -t rig-keyorix sudo bash -c' "$CALLS"
  [ "$(cat "$BATS_TEST_TMPDIR/ssh.last2")" = restart ]
  decoded="$(base64 -d < "$BATS_TEST_TMPDIR/ssh.last1" 2>/dev/null || base64 -D < "$BATS_TEST_TMPDIR/ssh.last1")"
  [ "$decoded" = "$(cat "$ROOT/deploy/systemd/keyorix-fuzz.service")" ]
}

@test "unit script is one safely quotable ssh argument and parses as bash" {
  DEPLOY_LIB=1 source "$DEPLOY"
  [[ "$UNIT_SCRIPT" != *"'"* ]]
  run bash -n -c "$UNIT_SCRIPT"
  [ "$status" -eq 0 ]
  # what the rig's shell receives after ssh joins the words must still be one -c argument
  run sh -c "set -- bash -c '$UNIT_SCRIPT' _ svc restart AAAA; echo \$#"
  [ "$output" = 7 ]
}

@test "bootstrap: enable action, and the toolchain check runs before anything is written" {
  run with_stubs bash "$DEPLOY" --bootstrap libs
  [ "$status" -eq 0 ]
  first="$(head -n 1 "$CALLS")"
  [[ "$first" == *"command -v go"* ]]
  [ "$(cat "$BATS_TEST_TMPDIR/ssh.last2")" = enable ]
}

@test "bootstrap stops at the first failing step (toolchain check) and writes nothing" {
  cat > "$BATS_TEST_TMPDIR/bin/ssh" <<EOF
#!/bin/sh
echo "ssh \$*" >> "$CALLS"
exit 1
EOF
  run with_stubs bash "$DEPLOY" --bootstrap libs
  [ "$status" -ne 0 ]
  [[ "$output" == *"missing go and/or git"* ]]
  [ "$(wc -l < "$CALLS" | tr -d ' ')" -eq 1 ]
}

# --- the repo ships no host-specific values in what this feature adds ----------

@test "deploy.sh, the registry example and the starter template carry no lab host values" {
  for f in deploy/deploy.sh deploy/rigs.conf.example templates/fuzz-rig.service.tmpl; do
    run grep -nE 'vcd-[a-z]+|\bpve[0-9]+\b|192\.168\.[0-9]+\.[0-9]+|/home/andrei' "$ROOT/$f"
    [ "$status" -eq 1 ] || { echo "$f: $output"; return 1; }
  done
  # the only /root path allowed is the unit script's remote backup dir in deploy.sh
  run grep -n '/root/' "$ROOT/deploy/rigs.conf.example" "$ROOT/templates/fuzz-rig.service.tmpl"
  [ "$status" -eq 1 ]
}

# --- starter template keeps the fleet baseline ------------------------------

@test "starter template carries the shared fleet-baseline lines" {
  tmpl="$ROOT/templates/fuzz-rig.service.tmpl"
  [ -f "$tmpl" ]
  grep -q '^Type=simple' "$tmpl"
  grep -q '^After=network-online.target' "$tmpl"
  grep -q '^MemorySwapMax=0' "$tmpl"
  grep -q '^WantedBy=multi-user.target' "$tmpl"
  # It is a STARTER, not a renderer for the live rigs; it must say so.
  grep -qi 'starting point' "$tmpl"
}
