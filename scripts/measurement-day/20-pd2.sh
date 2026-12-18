#!/usr/bin/env bash
# Step 6: PD2 resume. LANES independent lanes (default 3), each on 2 real cores, own Go cache copy, own Postgres database,
# one long chunk per lane (see CHUNK below), until HOURS of wall time have passed. Run as mdrun.
# Worker-hours = lanes x workers(2) x wall hours. Needs: SRC (keyorix checkout at the pd2 commit), PKG (package dir with the target),
# FUZZ_CACHE_SEED (directory with the cached fuzz corpus copied from pve01 CT 270; copied once per lane).
# Divergence = the test prints BACKEND DIVERGENCE or fails; the first one stops that lane and is kept (no crash bytes in notes).
source "$(dirname "$0")/env.sh"
md_record_self "$@"
: "${SRC:?keyorix checkout}" "${PKG:?package dir}" "${FUZZ_CACHE_SEED:?corpus cache dir}"
lanes="${LANES:-6}"; hours="${HOURS:-1.5}"
# Every `go test -fuzz` run first replays the whole cached corpus (the "baseline phase", about 6.5 min for 4773 entries on the
# 2026-12-18 server) and only then fuzzes. Short chunks therefore spend most of their time on the baseline: with 7-minute chunks
# about 35 s of 420 s were fuzzing. Default: one chunk that fills the whole run (minus 2 min); set CHUNK only to stop earlier.
chunk="${CHUNK:-$(python3 -c "print(max(10, int($hours*60)-2))")m}"
name="FuzzStorageBackendDifferentialV2"
out="$MD_RES/pd2"; mkdir -p "$out"
end=$(( $(date +%s) + $(python3 -c "print(int($hours*3600))") ))
lane() {
  local i="$1" cpus; cpus="$(physical_cpus 2 $(( (i-1)*2 )))"
  local cache="$MD_ROOT/cache/lane$i"; rm -rf "$cache"; mkdir -p "$cache"
  mkdir -p "$cache/fuzz" && cp -a "$FUZZ_CACHE_SEED"/. "$cache/fuzz/"
  local n=0
  while [ "$(date +%s)" -lt "$end" ]; do
    n=$((n+1)); local f; f="$out/lane$i-chunk$(printf %03d "$n").log"
    rc=0
    ( cd "$SRC/$PKG" && \
      GOCACHE="$cache" KEYORIX_TEST_PG_DSN="postgres://mdrun:mdrun-local-only@127.0.0.1/md_lane$i?sslmode=disable" \
      GOMAXPROCS=2 taskset -c "$cpus" nice -n 5 \
      go test -run '^$' -fuzz "^${name}\$" -fuzztime "$chunk" -parallel 2 ) > "$f" 2>&1 || rc=$?
    if [ $rc -ne 0 ] || grep -q 'BACKEND DIVERGENCE' "$f"; then
      echo "lane$i chunk$n rc=$rc NOT CLEAN" | tee -a "$out/lanes.status"; return 1
    fi
  done
  echo "lane$i clean chunks=$n" | tee -a "$out/lanes.status"
}
log "pd2: $lanes lanes, $hours h wall, chunk $chunk (each chunk starts with a baseline replay of the corpus; short chunks mostly measure the baseline)"
for i in $(seq 1 "$lanes"); do lane "$i" & done
wait
python3 - "$out" "$lanes" <<'EOF'
import glob, sys
out, lanes = sys.argv[1], int(sys.argv[2])
chunks = len(glob.glob(out + "/lane*-chunk*.log"))
print(f"chunks={chunks}  worker-hours ~ {chunks*420*2/3600:.2f} (chunks x 420 s x 2 workers; check lanes.status for NOT CLEAN)")
EOF
log "pd2: done"
