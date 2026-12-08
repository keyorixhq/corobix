#!/usr/bin/env bats
# Tests for janitor.sh. It returns before main() when JANITOR_LIB is set.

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
  ! grep -qF 'w7_grpc_4242_1' "$CALLS"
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
