#!/bin/zsh
# Dry-run test for fz-intake-dispatch.sh with a fake gh and a fake harness dir. No network, nothing started.
set -u
here=${0:A:h}; T=$(mktemp -d); trap 'rm -rf $T' EXIT
mkdir -p $T/h/watchdog $T/h/sessions $T/h/bin $T/bin
echo '## Hard rules for anything you push' > $T/h/sessions/TEMPLATE-MERGE-FIX.md; echo 'rule' >> $T/h/sessions/TEMPLATE-MERGE-FIX.md
echo 'brief_new() { cat; }' > $T/h/bin/lib-dispatch.sh
cat > $T/bin/gh <<'G'
#!/bin/zsh
# fake gh: pr list -> PR numbers named by $FAKE_PRS; pr view N -> body + a triage-bot comment with $FAKE_VERDICT_<N>
case "$1 $2" in
 "pr list") for n in ${=FAKE_PRS}; do echo $n; done ;;
 "pr view") n=$3; v=$(eval echo \$FAKE_VERDICT_$n)
   printf '{"body":"%s","comments":[{"body":"<!-- triage-bot:v1 -->\\nVERDICT: %s\\nevidence"}]}' "${FAKE_BODY:-module (github.com/keyorixhq/keyorix/internal/x)}" "$v" ;;
esac
G
chmod +x $T/bin/gh
run() { FZ_TEST_PATH=$T/bin HARNESS=$T/h DRY=1 MAXRUN=9 BRIEF_OUT=$T/brief FAKE_PRS="$1" FAKE_VERDICT_1="$2" FAKE_VERDICT_2="${3:-}" zsh $here/fz-intake-dispatch.sh; }
fail=0; ok() { [ "$1" = 0 ] || { echo "FAIL: $2"; fail=1; }; }
out=$(run "1" "needs-human: oracle or product?"); echo "$out" | grep -q "DRY would start FZI-1" ; ok $? "needs-human is dispatched"
grep -q "COULD NOT DECIDE" $T/brief; ok $? "needs-human brief carries the note"
rm -rf $T/h/watchdog/fz-intake-dispatch.state
out=$(run "1" "false-positive-oracle: x"); echo "$out" | grep -q "DRY would start FZI-1"; ok $? "oracle verdict is dispatched"
grep -q "COULD NOT DECIDE" $T/brief; [ $? = 1 ]; ok $? "plain verdict has no needs-human note"
rm -rf $T/h/watchdog/fz-intake-dispatch.state
out=$(run "1" "flaky: x"); echo "$out" | grep -q "needs a human, not dispatched"; ok $? "flaky stays undispatched"
# third-party library: dispatched for live-bug / needs-human as FZT-n with the disclosure-package brief, never for other verdicts
TP='intake: toml quadratic (github.com/BurntSushi/toml v1.6.0, also master)'
rm -rf $T/h/watchdog/fz-intake-dispatch.state
out=$(FAKE_BODY=$TP run "1" "needs-human (leans live-bug in the third-party module)"); echo "$out" | grep -q "DRY would start FZT-1"; ok $? "third-party needs-human is dispatched as FZT"
grep -q "NOTHING goes to upstream" $T/brief; ok $? "third-party brief says nothing goes to upstream"
grep -q "fz.py reported" $T/brief; ok $? "third-party brief names the reported command"
grep -q "a fix PR in keyorixhq" $T/brief; [ $? = 1 ]; ok $? "third-party brief has no first-party fix step"
rm -rf $T/h/watchdog/fz-intake-dispatch.state
out=$(FAKE_BODY=$TP run "1" "duplicate: of KFZ-1"); echo "$out" | grep -q "third-party verdict"; ok $? "third-party duplicate is left to a human"
rm -rf $T/h/watchdog/fz-intake-dispatch.state
out=$(FAKE_BODY='no module named here' run "1" "live-bug: x"); echo "$out" | grep -q "cannot tell which module"; ok $? "unknown module is left to a human"
rm -rf $T/h/watchdog/fz-intake-dispatch.state
out=$(FAKE_BODY='see github.com/keyorixhq/fuzz-corpus' run "1" "live-bug: x"); echo "$out" | grep -q "cannot tell which module"; ok $? "our own org is never third-party"
# the fuzz target is in our repo but the verdict says the defect is in a library: FZT with a mitigation note; own-module defects stay FZI
rm -rf $T/h/watchdog/fz-intake-dispatch.state
out=$(run "1" "live-bug (third-party module, github.com/spf13/viper v1.21.0, viper.go:558)"); echo "$out" | grep -q "DRY would start FZT-1"; ok $? "first-party target with a third-party-module verdict is FZT"
grep -q "separate mitigation PR in keyorixhq/keyorix" $T/brief; ok $? "that brief asks for our own mitigation PR"
rm -rf $T/h/watchdog/fz-intake-dispatch.state
out=$(run "1" "live-bug (third-party module, github.com/keyorixhq/other)"); echo "$out" | grep -q "DRY would start FZI-1"; ok $? "a verdict naming our own org stays FZI"
rm -rf $T/h/watchdog/fz-intake-dispatch.state
out=$(run "1" "false-positive-oracle (third-party module, github.com/spf13/viper)"); echo "$out" | grep -q "DRY would start FZI-1"; ok $? "only live-bug and needs-human switch to FZT"
[ $fail = 0 ] && echo "dispatch tests OK" || exit 1
