#!/bin/bash
# Checks verdict_prio from triage-intake.sh (extracted, the script itself runs the bot).
here=$(cd "$(dirname "$0")" && pwd)
eval "$(sed -n '/^verdict_prio(){/,/esac; }/p' "$here/triage-intake.sh")"
fail=0
chk(){ got=$(verdict_prio "$1"); [ "$got" = "$2" ] || { echo "FAIL: '$1' -> '$got', want '$2'"; fail=1; }; }
chk "live-bug: panic in x" "5 rotating_light"
chk "needs-human: unclear" "3 warning"
chk "false-positive-oracle: x" "2 white_check_mark"
chk "false-positive-generator: x" "2 white_check_mark"
chk "duplicate of KFZ-2026-001" "2 white_check_mark"
chk "flaky: x" "2 white_check_mark"
chk "fixed-on-main: x" "2 white_check_mark"
chk "does-not-reproduce: x" "2 white_check_mark"
[ $fail = 0 ] && echo "verdict_prio OK"; exit $fail
