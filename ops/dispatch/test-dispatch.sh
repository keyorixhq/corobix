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
   printf '{"body":"module (github.com/keyorixhq/keyorix/internal/x)","comments":[{"body":"<!-- triage-bot:v1 -->\\nVERDICT: %s\\nevidence"}]}' "$v" ;;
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
[ $fail = 0 ] && echo "dispatch tests OK" || exit 1
