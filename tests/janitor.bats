#!/usr/bin/env bats
# Tests for janitor.sh. It returns before main() when JANITOR_LIB is set.
# shellcheck disable=SC2034 # settings are read by the sourced script

setup() {
  JANITOR_LIB=1 source "${BATS_TEST_DIRNAME}/../janitor.sh"
  TMP_ROOT="$BATS_TEST_TMPDIR/tmp"; mkdir -p "$TMP_ROOT"
  PROC_ROOT="$BATS_TEST_TMPDIR/proc"; mkdir -p "$PROC_ROOT/4242"   # pid 4242 is "alive"
  PSQL="$BATS_TEST_TMPDIR/psql"
  CALLS="$BATS_TEST_TMPDIR/psql.calls"; : > "$CALLS"
  cat > "$PSQL" <<EOF
#!/bin/sh
# fake psql: the list query prints the fixture names, anything else is recorded
for a in "\$@"; do last="\$a"; done
case "\$last" in
  select*) cat "$BATS_TEST_TMPDIR/dbs" ;;
  *) echo "\$last" >> "$CALLS" ;;
esac
EOF
  chmod +x "$PSQL"
  PG_LIB_DIR=""
  TMP_MAX_AGE_DAYS=1
  TMP_PREFIXES="authzdiff-leg panic-canary"
  JANITOR_DRY=0
}

# old <path>: make the mtime 3 days old (GNU touch -d, or the BSD/macOS form).
old() {
  touch -h -d '3 days ago' "$1" 2>/dev/null || touch -h -t "$(date -v-3d +%Y%m%d%H%M)" "$1"
}

@test "clean_tmp removes a stale prefixed directory and keeps a fresh one" {
  mkdir "$TMP_ROOT/authzdiff-leg-111" "$TMP_ROOT/authzdiff-leg-222"
  old "$TMP_ROOT/authzdiff-leg-111"
  run clean_tmp
  [ ! -d "$TMP_ROOT/authzdiff-leg-111" ]
  [ -d "$TMP_ROOT/authzdiff-leg-222" ]
  [[ "$output" == *"removed=1"* ]]
}

@test "clean_tmp never touches other names, files or symlinks" {
  mkdir "$TMP_ROOT/keep-me" "$TMP_ROOT/real"; touch "$TMP_ROOT/authzdiff-leg-file"
  ln -s "$TMP_ROOT/real" "$TMP_ROOT/panic-canary-link"
  old "$TMP_ROOT/keep-me"; old "$TMP_ROOT/authzdiff-leg-file"
  old "$TMP_ROOT/panic-canary-link"
  run clean_tmp
  [ -d "$TMP_ROOT/keep-me" ]
  [ -f "$TMP_ROOT/authzdiff-leg-file" ]
  [ -L "$TMP_ROOT/panic-canary-link" ]
  [ -d "$TMP_ROOT/real" ]
}

@test "clean_tmp does not look into subdirectories" {
  mkdir -p "$TMP_ROOT/outer/authzdiff-leg-9"; old "$TMP_ROOT/outer/authzdiff-leg-9"
  run clean_tmp
  [ -d "$TMP_ROOT/outer/authzdiff-leg-9" ]
}

@test "clean_tmp skips an unsafe prefix" {
  TMP_PREFIXES='../x authzdiff-leg'
  run clean_tmp
  [[ "$output" == *"unsafe prefix"* ]]
}

@test "dry run removes nothing" {
  mkdir "$TMP_ROOT/panic-canary-1"; old "$TMP_ROOT/panic-canary-1"
  JANITOR_DRY=1 run clean_tmp
  [ -d "$TMP_ROOT/panic-canary-1" ]
  [[ "$output" == *"would remove"* ]]
}

@test "clean_pg_dbs drops only dead-pid throwaway databases" {
  printf '%s\n' w7_core_111_1 w7_grpc_4242_1 w6_ug_999_41 > "$BATS_TEST_TMPDIR/dbs"
  run clean_pg_dbs
  grep -qF 'DROP DATABASE IF EXISTS "w7_core_111_1" WITH (FORCE)' "$CALLS"
  grep -qF 'DROP DATABASE IF EXISTS "w6_ug_999_41" WITH (FORCE)' "$CALLS"
  if grep -qF 'w7_grpc_4242_1' "$CALLS"; then false; fi
  [[ "$output" == *"dropped=2"* ]]
  [[ "$output" == *"kept_live=1"* ]]
}

@test "clean_pg_dbs ignores names without a pid (templates, anchors, generated)" {
  printf '%s\n' w7_canary_base_tpl_7f962f47373f w6_gen_v0_93_0 w4_iface_anchor fuzz fuzzb 'w7_core_5_1; drop' > "$BATS_TEST_TMPDIR/dbs"
  run clean_pg_dbs
  [ ! -s "$CALLS" ]
}

@test "clean_pg_dbs dry run drops nothing" {
  printf '%s\n' w7_core_111_1 > "$BATS_TEST_TMPDIR/dbs"
  JANITOR_DRY=1 run clean_pg_dbs
  [ ! -s "$CALLS" ]
  [[ "$output" == *"would drop w7_core_111_1"* ]]
}

@test "clean_pg_dbs skips quietly when psql is missing or the server is down" {
  PSQL="$BATS_TEST_TMPDIR/nope"
  run clean_pg_dbs
  [ "$status" -eq 0 ]
  [[ "$output" == *"skipping"* ]]
  printf '#!/bin/sh\nexit 2\n' > "$BATS_TEST_TMPDIR/psql"
  PSQL="$BATS_TEST_TMPDIR/psql"
  run clean_pg_dbs
  [ "$status" -eq 0 ]
  [[ "$output" == *"not reachable"* ]]
}

# ---- Go build cache trim, /tmp report, disk alert (EJAN1) ----

# mkcache <dir>: a fake go build cache: README, hex dirs, a fuzz corpus cache.
mkcache() {
  local d="$1"
  mkdir -p "$d/ab" "$d/cd" "$d/fuzz/pkg/FuzzX"
  echo "This directory holds cached build artifacts from the Go build system." > "$d/README"
  echo old > "$d/ab/old-a"; echo new > "$d/ab/new-a"; echo old > "$d/cd/old-d"
  echo old > "$d/fuzz/pkg/FuzzX/oldseed"; echo old > "$d/trim.txt"
  old "$d/ab/old-a"; old "$d/cd/old-d"; old "$d/fuzz/pkg/FuzzX/oldseed"; old "$d/README"; old "$d/trim.txt"
}

@test "trim_gocache removes old non-fuzz files only; fuzz/, README and fresh files stay" {
  mkcache "$BATS_TEST_TMPDIR/gc"
  GOCACHE_DIR="$BATS_TEST_TMPDIR/gc" GOCACHE_MAX_AGE_DAYS=2 run trim_gocache
  [ "$status" -eq 0 ]
  [[ "$output" == *"removed files=2"* ]]
  [ ! -e "$BATS_TEST_TMPDIR/gc/ab/old-a" ]
  [ ! -e "$BATS_TEST_TMPDIR/gc/cd/old-d" ]
  [ -f "$BATS_TEST_TMPDIR/gc/ab/new-a" ]
  [ -f "$BATS_TEST_TMPDIR/gc/fuzz/pkg/FuzzX/oldseed" ]
  [ -f "$BATS_TEST_TMPDIR/gc/README" ]
  [ -f "$BATS_TEST_TMPDIR/gc/trim.txt" ]
}

@test "trim_gocache dry run deletes nothing and reports the count" {
  mkcache "$BATS_TEST_TMPDIR/gc"
  JANITOR_DRY=1 GOCACHE_DIR="$BATS_TEST_TMPDIR/gc" GOCACHE_MAX_AGE_DAYS=2 run trim_gocache
  [[ "$output" == *"would remove files=2"* ]]
  [ -f "$BATS_TEST_TMPDIR/gc/ab/old-a" ]
  [ -f "$BATS_TEST_TMPDIR/gc/cd/old-d" ]
}

@test "trim_gocache with GOCACHE_MAX_AGE_DAYS=0 does nothing" {
  mkcache "$BATS_TEST_TMPDIR/gc"
  GOCACHE_DIR="$BATS_TEST_TMPDIR/gc" GOCACHE_MAX_AGE_DAYS=0 run trim_gocache
  [ -f "$BATS_TEST_TMPDIR/gc/ab/old-a" ]
  [[ "$output" == *"disabled"* ]]
}

@test "trim_gocache refuses a directory that does not look like a go build cache" {
  mkdir -p "$BATS_TEST_TMPDIR/notgc/ab" "$BATS_TEST_TMPDIR/nohex/zz"
  echo x > "$BATS_TEST_TMPDIR/notgc/ab/f"; old "$BATS_TEST_TMPDIR/notgc/ab/f"      # hex dir, no README
  echo r > "$BATS_TEST_TMPDIR/nohex/README"; echo x > "$BATS_TEST_TMPDIR/nohex/zz/f"; old "$BATS_TEST_TMPDIR/nohex/zz/f"  # README, no hex dir
  GOCACHE_DIR="$BATS_TEST_TMPDIR/notgc" GOCACHE_MAX_AGE_DAYS=1 run trim_gocache
  [[ "$output" == *"does not look like a go build cache"* ]]
  [ -f "$BATS_TEST_TMPDIR/notgc/ab/f" ]
  GOCACHE_DIR="$BATS_TEST_TMPDIR/nohex" GOCACHE_MAX_AGE_DAYS=1 run trim_gocache
  [[ "$output" == *"does not look like a go build cache"* ]]
  [ -f "$BATS_TEST_TMPDIR/nohex/zz/f" ]
}

@test "trim_gocache refuses a symlink and a missing directory" {
  mkcache "$BATS_TEST_TMPDIR/gc"; ln -s "$BATS_TEST_TMPDIR/gc" "$BATS_TEST_TMPDIR/link"
  GOCACHE_DIR="$BATS_TEST_TMPDIR/link" GOCACHE_MAX_AGE_DAYS=1 run trim_gocache
  [[ "$output" == *"symlink"* ]]
  [ -f "$BATS_TEST_TMPDIR/gc/ab/old-a" ]
  GOCACHE_DIR="$BATS_TEST_TMPDIR/absent" GOCACHE_MAX_AGE_DAYS=1 run trim_gocache
  [[ "$output" == *"refusing"* ]]
}

@test "trim_gocache refuses a directory owned by someone else" {
  mkcache "$BATS_TEST_TMPDIR/gc"
  id() { echo 99999; }          # the running user is "not the owner"
  GOCACHE_DIR="$BATS_TEST_TMPDIR/gc" GOCACHE_MAX_AGE_DAYS=1 run trim_gocache
  unset -f id
  [[ "$output" == *"not owned"* ]]
  [ -f "$BATS_TEST_TMPDIR/gc/ab/old-a" ]
}

@test "report_tmp lists old unmanaged entries, skips prefixed ones, deletes nothing" {
  mkdir "$TMP_ROOT/analysis-big" "$TMP_ROOT/analysis-small" "$TMP_ROOT/panic-canary-1" "$TMP_ROOT/fresh"
  head -c 300000 /dev/zero > "$TMP_ROOT/analysis-big/blob"
  touch "$TMP_ROOT/analysis-small/x"
  for e in analysis-big analysis-small panic-canary-1; do touch -d '10 days ago' "$TMP_ROOT/$e/"* 2>/dev/null; touch -h -d '10 days ago' "$TMP_ROOT/$e"; done
  TMP_REPORT_AGE_DAYS=7 run report_tmp
  [ "$status" -eq 0 ]
  [[ "$output" == *"count=2"* ]]
  [[ "$output" == *"analysis-big="* ]]
  [[ "$output" != *"panic-canary-1"* ]]
  [[ "$output" != *"fresh"* ]]
  [ -d "$TMP_ROOT/analysis-big" ]
  [ -f "$TMP_ROOT/analysis-big/blob" ]
  [ -d "$TMP_ROOT/analysis-small" ]
  [ -d "$TMP_ROOT/panic-canary-1" ]
}

# alert fixtures: a stub curl that records every call, a fake $HOME with one big directory.
alert_setup() {
  export HOME="$BATS_TEST_TMPDIR/home"; mkdir -p "$HOME/bigdir"
  head -c 2000000 /dev/zero > "$HOME/bigdir/f"
  CURLS="$BATS_TEST_TMPDIR/curl.calls"; : > "$CURLS"
  JANITOR_CURL="$BATS_TEST_TMPDIR/curl"
  printf '#!/bin/sh\necho "$*" >> "%s"\n' "$CURLS" > "$JANITOR_CURL"; chmod +x "$JANITOR_CURL"
  NOTIFY_URL="https://ntfy.example.test/topic"
  JANITOR_ALERT_STATE="$BATS_TEST_TMPDIR/alert.state"
  JANITOR_NOW=1000000
}

@test "disk_alert: below the threshold sends nothing" {
  alert_setup
  DISK_WARN_PCT=101 DISK_CRIT_PCT=102 run disk_alert /
  [ "$status" -eq 0 ]
  [ ! -s "$CURLS" ]
  [ ! -e "$JANITOR_ALERT_STATE" ]
}

@test "disk_alert: warn goes out once per 24 h at default priority, with host, percent, free GiB, top consumers" {
  alert_setup
  DISK_WARN_PCT=0 DISK_CRIT_PCT=101 run disk_alert /
  [ "$(wc -l < "$CURLS")" -eq 1 ]
  grep -q 'Priority: default' "$CURLS"
  grep -q "$(hostname)" "$CURLS"
  grep -qE '[0-9]+% full, [0-9.]+ GiB free' "$CURLS"
  grep -q 'bigdir' "$CURLS"
  DISK_WARN_PCT=0 DISK_CRIT_PCT=101 JANITOR_NOW=$((1000000 + 3600)) run disk_alert /
  [ "$(wc -l < "$CURLS")" -eq 1 ]
  DISK_WARN_PCT=0 DISK_CRIT_PCT=101 JANITOR_NOW=$((1000000 + 86400 + 1)) run disk_alert /
  [ "$(wc -l < "$CURLS")" -eq 2 ]
}

@test "disk_alert: crit is high priority and deduped separately from warn" {
  alert_setup
  DISK_WARN_PCT=0 DISK_CRIT_PCT=101 run disk_alert /
  DISK_WARN_PCT=0 DISK_CRIT_PCT=0 JANITOR_NOW=1000060 run disk_alert /
  [ "$(wc -l < "$CURLS")" -eq 2 ]
  tail -n1 "$CURLS" | grep -q 'Priority: high'
  DISK_WARN_PCT=0 DISK_CRIT_PCT=0 JANITOR_NOW=1000120 run disk_alert /
  [ "$(wc -l < "$CURLS")" -eq 2 ]
}

@test "disk_alert: no ntfy configuration logs and exits 0; failed send is retried" {
  alert_setup
  NOTIFY_URL="" JANITOR_NTFY_FILE="$BATS_TEST_TMPDIR/none" DISK_WARN_PCT=0 run disk_alert /
  [ "$status" -eq 0 ]
  [[ "$output" == *"no ntfy configuration"* ]]
  [ ! -s "$CURLS" ]
  [ ! -e "$JANITOR_ALERT_STATE" ]
  printf '#!/bin/sh\nexit 22\n' > "$JANITOR_CURL"
  DISK_WARN_PCT=0 run disk_alert /
  [ "$status" -eq 0 ]
  [ ! -e "$JANITOR_ALERT_STATE" ]
  printf '#!/bin/sh\necho "$*" >> "%s"\n' "$CURLS" > "$JANITOR_CURL"
  DISK_WARN_PCT=0 run disk_alert /
  [ "$(wc -l < "$CURLS")" -eq 1 ]
}

@test "disk_alert: dry run sends nothing and records nothing" {
  alert_setup
  JANITOR_DRY=1 DISK_WARN_PCT=0 run disk_alert /
  [ ! -s "$CURLS" ]
  [ ! -e "$JANITOR_ALERT_STATE" ]
  [[ "$output" == *"would send"* ]]
}
