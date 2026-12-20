#!/usr/bin/env bash
# Source this on the bench server before run-matrix.sh. Values found by the calibration of 2026-12-20
# (Scaleway EM-B212X-SSD, 2 x Xeon E5-2640 v3, gosentry d29725910f); see PROTOCOL.md "Calibration results".
#   source calibrated-env.sh && bash run-matrix.sh 600
# CPU_PIN is the list of physical cores of ONE socket (one hardware thread per core, no SMT siblings).
# Check it first:  lscpu -p=CPU,CORE,SOCKET | grep -v '^#' | awk -F, '!seen[$2","$3]++ && $3==0 {print $1}' | paste -sd,
: "${CPU_PIN:?set CPU_PIN to the physical cores of one socket, e.g. 0,2,4,6,8,10,12,14}"
: "${PILOT_HOME:?set PILOT_HOME}"
: "${GOSENTRY_REAL_GO:?set GOSENTRY_REAL_GO to the gosentry bin/go}"
n=$(awk -F, '{print NF}' <<<"$CPU_PIN")
export PARALLEL="${PARALLEL:-$n}"
# the Rust runner (golibafl) is rebuilt inside every gosentry run, ~2m40s (first build ~3m50s)
export GRACE_SECONDS="${GRACE_SECONDS:-1200}"
# -parallel does not set the LibAFL client count (log said "clients: 1"); -libafl-config "cores" does
mkdir -p "$PILOT_HOME/cal"
printf '{\n  // same CPUs as CPU_PIN and as native -parallel %s\n  "cores": "%s"\n}\n' "$n" "$CPU_PIN" > "$PILOT_HOME/cal/gosentry-cores.jsonc"
cat > "$PILOT_HOME/cal/gosentry-go" <<EOF
#!/usr/bin/env bash
# gosentry go with the LibAFL core list injected into "go test" (the pilot scripts have no flag for it)
if [ "\$1" = test ]; then shift; exec "$GOSENTRY_REAL_GO" test -libafl-config "$PILOT_HOME/cal/gosentry-cores.jsonc" "\$@"; fi
exec "$GOSENTRY_REAL_GO" "\$@"
EOF
chmod +x "$PILOT_HOME/cal/gosentry-go"
export GOSENTRY_GO="$PILOT_HOME/cal/gosentry-go"
# runner used to replay saved objectives after each gosentry run (the class of a find is judged by that replay)
export GOSENTRY_RUNNER="${GOSENTRY_RUNNER:-$(dirname "$GOSENTRY_REAL_GO")/../golibafl/target/release/golibafl}"
# the default start regex "^fuzz: " does not match LibAFL's status lines
export GOSENTRY_START_RE='^\[(UserStats|Testcase) #[0-9]+\] run time: '
# no seed flag exists: GOSENTRY_SEED_ARGS stays unset, the JSON says seed_applied=false
unset GOSENTRY_SEED_ARGS
