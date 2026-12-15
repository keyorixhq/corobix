#!/usr/bin/env bats
# fz-progress-orch.sh: every ntfy goes through the alert dedupe (registry/fz_alerts.py, at most one identical alert per
# class+target per 24 h; exit 3 = suppress). Everything is local: fake git (clone makes an empty corpus), fake ssh (the
# runner steps run in this shell, the probe run exits FAKE_RC), fake curl that records the ntfy line.
# ORCH_BASE=<older copy of the script> runs the same cases against that copy (red proof).

setup() {
  T="$BATS_TEST_TMPDIR"
  ORCH="${ORCH_BASE:-$BATS_TEST_DIRNAME/../ops/fz-progress-orch.sh}"
  # the script finds overlay-tools.sh next to itself: a copy used for the red proof sits next to the real tools
  if [ -n "${ORCH_BASE:-}" ]; then cp "$ORCH" "$BATS_TEST_DIRNAME/../ops/.progress-base.$$.sh"; ORCH="$BATS_TEST_DIRNAME/../ops/.progress-base.$$.sh"; fi
  mkdir -p "$T/bin" "$T/home" "$T/work" "$T/runnerhome" "$T/empty"
  echo http://ntfy.invalid/t > "$T/ntfy-url"
  cat > "$T/bin/git" <<'EOF2'
#!/bin/bash
case "$*" in
  clone*) dest=${@: -1}; mkdir -p "$dest/registry/findings" "$dest/harnesses"; touch "$dest/registry/fz.py" ;;
  *rev-parse*) echo abc1234 ;;
esac
exit 0
EOF2
  cat > "$T/bin/ssh" <<'EOF2'
#!/bin/bash
while [ "$1" = -o ]; do shift 2; done
shift   # host
cmd=$*
case $cmd in
  *fz-progress-weekly.sh*) exit "${FAKE_RC:-0}" ;;
  *"tar -C"*findings*) tar -C "$T_EMPTY" -czf - findings; exit 0 ;;
  *summary-*) echo "${FAKE_SUMMARY:-fz-progress: 10 probed, nothing new}"; exit 0 ;;
  *"rm -rf"*) cat >/dev/null; exit "${FAKE_SNAP_FAIL:-0}" ;;
esac
exit 0
EOF2
  printf '#!/bin/bash\necho "$*" >> "$FAKE_NTFY_LOG"\n' > "$T/bin/curl"
  chmod +x "$T/bin/"*
  mkdir -p "$T/empty/findings"
  export T_EMPTY="$T/empty" FAKE_NTFY_LOG="$T/ntfy.log"
  : > "$FAKE_NTFY_LOG"
}

teardown() { rm -f "$BATS_TEST_DIRNAME/../ops/.progress-base.$$.sh"; }

orch() {
  PATH="$T/bin:$PATH" HOME="$T/home" FP_WORK="$T/work" FP_GIT="$T/bin/git" FP_SSH="$T/bin/ssh" FP_RUNNER=fakerunner \
    FP_NTFY_FILE="$T/ntfy-url" FP_TOOLS="$BATS_TEST_DIRNAME/.." FP_PUSH=0 bash "$ORCH" >"$T/out.log" 2>&1
}

@test "the same summary twice in 24 h: one ntfy, not two" {
  orch; orch
  [ "$(wc -l < "$FAKE_NTFY_LOG")" -eq 1 ]
}

@test "a changed summary is a new alert and is sent" {
  orch
  FAKE_SUMMARY="fz-progress: 10 probed, 2 records updated" orch
  [ "$(wc -l < "$FAKE_NTFY_LOG")" -eq 2 ]
}

@test "a failure repeated unchanged is sent once; the failure text still carries the reason" {
  FAKE_SNAP_FAIL=1 orch || true
  FAKE_SNAP_FAIL=1 orch || true
  [ "$(wc -l < "$FAKE_NTFY_LOG")" -eq 1 ]
  grep -q "FAILED: snapshot did not reach the runner" "$FAKE_NTFY_LOG"
}

@test "a failure and the plain summary are different classes: neither suppresses the other" {
  FAKE_SNAP_FAIL=1 orch || true
  orch
  [ "$(wc -l < "$FAKE_NTFY_LOG")" -eq 2 ]
}

@test "every sent or suppressed alert is in the decision log read by alert-volume.py" {
  orch; orch
  [ "$(cut -f4 "$T/work/alerts.log.tsv" | paste -sd, -)" = "sent,suppressed" ]
  grep -q "fz-progress" "$T/work/alerts.log.tsv"
}
