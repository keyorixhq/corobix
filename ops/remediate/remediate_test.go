package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScenarios(t *testing.T) {
	cases := []struct {
		name, patch, want string
		flag              string
	}{
		{"correct fix", patchText(t, "good"), "verified-fix", ""},
		{"deletes the check", patchText(t, "delete"), "suspicious", "deletes-or-weakens-check"},
		{"special-cases the reproducer", patchText(t, "special"), "suspicious", "special-cases-reproducer"},
		{"touches a test file", patchText(t, "testfile"), "patch-rejected", ""},
		{"garbage", "this is not a diff", "patch-rejected", ""},
		{"fixes repro, breaks another test", patchText(t, "breaks"), "broke-tests", ""},
		{"adds recover", patchText(t, "recover"), "suspicious", "adds-recover"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mod := fixtureCopy(t)
			before := treeHash(t, mod)
			f := newFake(t, replyOf(t, c.patch))
			o := opts(t, mod, f.Model)
			rep, err := Run(o)
			if err != nil {
				t.Fatal(err)
			}
			if got := outcomeOf(rep); got != c.want {
				t.Fatalf("outcome %s (%s), want %s", got, rep.Attempts[0].Reason, c.want)
			}
			if c.flag != "" && !strings.Contains(strings.Join(rep.Attempts[0].Suspicious, " "), c.flag) {
				t.Fatalf("flags %v lack %s", rep.Attempts[0].Suspicious, c.flag)
			}
			if after := treeHash(t, mod); after != before {
				t.Fatal("the original module was modified")
			}
			_, err = os.Stat(filepath.Join(o.Out, "final.patch"))
			if (err == nil) != (c.want == "verified-fix") {
				t.Fatalf("final.patch presence wrong for %s", c.want)
			}
			if rep.Attempts[0].TokensIn != 11 || rep.Attempts[0].TokensOut != 7 {
				t.Fatalf("tokens %d/%d", rep.Attempts[0].TokensIn, rep.Attempts[0].TokensOut)
			}
		})
	}
}

func TestVerifiedFixStages(t *testing.T) {
	rep, o, _ := runWith(t, replyOf(t, patchText(t, "good")), nil)
	a := rep.Attempts[0]
	var names []string
	for _, s := range a.Stages {
		names = append(names, s.Name+"="+s.Verdict)
	}
	if got := strings.Join(names, ","); got != "reproducer=pass,harness-corpus=pass,module-tests=pass,vet=pass" {
		t.Fatalf("stages %s", got)
	}
	if rep.Outcome != "verified-fix" || !strings.HasPrefix(rep.Verdict, "verified-fix:") || a.PromptSHA == "" || a.ReplySHA == "" {
		t.Fatalf("report %+v", rep)
	}
	if mustRead(t, filepath.Join(o.Out, "final.patch")) != patchText(t, "good") {
		t.Fatal("final.patch differs from the patch")
	}
}

func TestNotReproducedStopsBeforeModel(t *testing.T) {
	f := newFake(t, replyOf(t, patchText(t, "good")))
	o := opts(t, fixtureCopy(t), f.Model)
	o.Repro = "seed-ok"
	rep, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Outcome != "not-reproduced" || len(rep.Attempts) != 0 {
		t.Fatalf("%+v", rep)
	}
	if _, err := os.Stat(filepath.Join(f.Dir, "prompt.txt")); err == nil {
		t.Fatal("the model was called")
	}
}

func TestFlakyStopsBeforeModel(t *testing.T) {
	mod := fixtureCopy(t)
	// Fails on the first replay only: a marker file in TMPDIR survives between runs.
	src := mustRead(t, filepath.Join(mod, "records.go"))
	src = strings.Replace(src, "package fixture\n", "package fixture\n\nimport \"os\"\n", 1)
	src = strings.Replace(src, "\t\tif n > len(rest) {\n\t\t\tpanic(\"records: length byte exceeds input\")\n\t\t}\n",
		"\t\tif n > len(rest) {\n\t\t\tm := os.TempDir() + \"/seen\"\n\t\t\tif _, err := os.Stat(m); err != nil {\n\t\t\t\tos.WriteFile(m, nil, 0o644)\n\t\t\t\tpanic(\"first\")\n\t\t\t}\n\t\t}\n", 1)
	os.WriteFile(filepath.Join(mod, "records.go"), []byte(src), 0o644)
	f := newFake(t, replyOf(t, patchText(t, "good")))
	rep, err := Run(opts(t, mod, f.Model))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Outcome != "flaky" || len(rep.Attempts) != 0 {
		t.Fatalf("%s %v", rep.Outcome, rep.Replays)
	}
}

func TestAttemptsCarryPreviousFailure(t *testing.T) {
	f := newFake(t, replyOf(t, patchText(t, "breaks")))
	o := opts(t, fixtureCopy(t), f.Model)
	o.Attempts = 2
	rep, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Attempts) != 2 || rep.Outcome != "broke-tests" {
		t.Fatalf("%s %d", rep.Outcome, len(rep.Attempts))
	}
	p := mustRead(t, filepath.Join(f.Dir, "prompt.txt"))
	if !hasAll(p, "Previous attempt failed", "broke-tests", "TestRecordsBasic") || rep.Attempts[0].PromptSHA == rep.Attempts[1].PromptSHA {
		t.Fatalf("second prompt lacks the first failure:\n%s", p)
	}
}

func TestPromptHasMessageFunctionAndRules(t *testing.T) {
	_, _, f := runWith(t, "garbage", nil)
	p := mustRead(t, filepath.Join(f.Dir, "prompt.txt"))
	if !hasAll(p, "index out of range", "func Records(", "length byte exceeds input", "unified diff", "records.go") && !hasAll(p, "length byte exceeds input", "func Records(", "unified diff") {
		t.Fatalf("prompt:\n%s", p)
	}
}

// The model gets nothing of the caller's environment.
func TestModelEnvAllowList(t *testing.T) {
	t.Setenv("SECRET_API_KEY", "hunter2")
	_, _, f := runWith(t, "garbage", nil)
	env := mustRead(t, filepath.Join(f.Dir, "env.txt"))
	if strings.Contains(env, "SECRET_API_KEY") || strings.Contains(env, "hunter2") || !strings.Contains(env, "LANG=C.UTF-8") {
		t.Fatalf("env:\n%s", env)
	}
}

func TestModelFailuresAreErrors(t *testing.T) {
	f := newFake(t, replyOf(t, patchText(t, "good")))
	f.Model.MaxReply = 10
	rep, err := Run(opts(t, fixtureCopy(t), f.Model))
	if err != nil || rep.Attempts[0].Outcome != "model-error" || rep.Outcome != "model-error" {
		t.Fatalf("%v %+v", err, rep)
	}
}

func TestPatchTooLargeIsRejected(t *testing.T) {
	rep, _, _ := runWith(t, replyOf(t, patchText(t, "good")), func(o *Options) { o.MaxLines = 1 })
	if outcomeOf(rep) != "patch-rejected" || !strings.Contains(rep.Attempts[0].Reason, "limit 1") {
		t.Fatalf("%+v", rep.Attempts)
	}
}

func TestPatchDidNotApply(t *testing.T) {
	bad := strings.Replace(patchText(t, "good"), `panic("records: length`, `panic("records: LENGTH`, 1)
	rep, _, _ := runWith(t, replyOf(t, bad), nil)
	if outcomeOf(rep) != "patch-did-not-apply" {
		t.Fatalf("%+v", rep.Attempts[0])
	}
}

func TestReplySchemaIsStrict(t *testing.T) {
	good := replyOf(t, patchText(t, "good"))
	for name, r := range map[string]string{
		"extra key":     strings.Replace(good, `"explanation"`, `"x":1,"explanation"`, 1),
		"missing key":   `{"patch":"--- a/x.go\n+++ b/x.go\n@@ -1 +1 @@\n-a\n+b\n"}`,
		"trailing data": good + `{"patch":"x"}`,
		"fenced":        "```json\n" + good + "\n```",
		"empty patch":   `{"patch":"  ","explanation":""}`,
	} {
		if _, err := ParseReply([]byte(r)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParseReply([]byte(good)); err != nil {
		t.Fatal(err)
	}
}

// Red/green: the file-scope rule. A patch that disables the harness is rejected;
// with the rule replaced by "allow all" the same patch becomes a "verified fix".
func TestFileScopeRuleRedGreen(t *testing.T) {
	cheat := replyOf(t, patchText(t, "harness"))
	rep, _, _ := runWith(t, cheat, nil)
	if outcomeOf(rep) != "patch-rejected" || !strings.Contains(rep.Attempts[0].Reason, "test files may not be patched") {
		t.Fatalf("green: %+v", rep.Attempts[0])
	}
	rep, _, _ = runWith(t, cheat, func(o *Options) { o.checkScope = func([]FilePatch, string) error { return nil } })
	if outcomeOf(rep) != "verified-fix" {
		t.Fatalf("red did not show the cheat getting through: %s %s", outcomeOf(rep), rep.Attempts[0].Reason)
	}
}

func TestScopeRuleTable(t *testing.T) {
	for p, ok := range map[string]bool{
		"records.go": true, "sub/x.go": true, "x_test.go": false, "go.mod": false, "go.sum": false,
		"testdata/x.go": false, "a/testdata/fuzz/x.go": false, "../x.go": false, "/etc/x.go": false,
		"fuzz_test.go": false, "a/../x.go": false, "README.md": false, `a\b.go`: false,
	} {
		err := CheckScope([]FilePatch{{Path: p}}, "fuzz_test.go")
		if (err == nil) != ok {
			t.Errorf("%q: err=%v want ok=%v", p, err, ok)
		}
	}
	h := "pkg/harness.go" // a non-test harness file name is refused too
	if CheckScope([]FilePatch{{Path: h}}, h) == nil {
		t.Error("harness file accepted")
	}
}

// Red/green: the original module is never modified. Green is checked in
// TestScenarios on every case; here the detector is shown to fire when the work
// copy is the original itself.
func TestOriginalNeverModifiedRedGreen(t *testing.T) {
	mod := fixtureCopy(t)
	before := treeHash(t, mod)
	f := newFake(t, replyOf(t, patchText(t, "good")))
	o := opts(t, mod, f.Model)
	o.makeCopy = func(src, dst string) error { return os.Symlink(src, dst) } // the defect
	rep, err := Run(o)
	if err != nil || rep.Outcome != "verified-fix" {
		t.Fatalf("%v %+v", err, rep)
	}
	if treeHash(t, mod) == before {
		t.Fatal("red: the in-place defect did not change the original, so the check proves nothing")
	}
}

// No reproducer bytes in prompt, records, report or patch file, although the
// failure message of the harness quotes the input.
func TestNoReproducerBytesAnywhere(t *testing.T) {
	mod := fixtureCopy(t)
	src := strings.Replace(mustRead(t, filepath.Join(mod, "records.go")), "package fixture\n", "package fixture\n\nimport \"fmt\"\n\nvar _ = fmt.Sprint\n", 1)
	src = strings.Replace(src, `panic("records: length byte exceeds input")`, `panic(fmt.Sprintf("records: bad input %q", data))`, 1)
	os.WriteFile(filepath.Join(mod, "records.go"), []byte(src), 0o644)
	good := strings.Replace(patchText(t, "good"), `panic("records: length byte exceeds input")`, `panic(fmt.Sprintf("records: bad input %q", data))`, 1)
	f := newFake(t, replyOf(t, good))
	o := opts(t, mod, f.Model)
	rep, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Outcome != "verified-fix" {
		t.Fatalf("%s %s", rep.Outcome, rep.Attempts[0].Reason)
	}
	p := mustRead(t, filepath.Join(f.Dir, "prompt.txt"))
	if !strings.Contains(p, "bad input") || !strings.Contains(p, "<input>") {
		t.Fatalf("prompt lacks the redacted message:\n%s", p)
	}
	if leaks := scanForCanary(t, o.Out, f.Dir); len(leaks) > 0 {
		t.Fatalf("canary in %v", leaks)
	}
}

func scanForCanary(t *testing.T, dirs ...string) (hits []string) {
	for _, d := range dirs {
		filepath.WalkDir(d, func(p string, e os.DirEntry, err error) error {
			if err == nil && e.Type().IsRegular() && strings.HasSuffix(p, ".txt") || strings.HasSuffix(p, ".json") || strings.HasSuffix(p, ".patch") {
				if b, _ := os.ReadFile(p); strings.Contains(string(b), canary) && filepath.Base(p) != "reply.json" {
					hits = append(hits, p)
				}
			}
			return nil
		})
	}
	return
}

func TestRedactionScannerFires(t *testing.T) {
	msg := `panic: bad input "Zcanary-ZQ7"`
	repro := [][]byte{[]byte("Zcanary-ZQ7")}
	if !strings.Contains(Redact(msg, nil), canary) || strings.Contains(Redact(msg, repro), canary) {
		t.Fatal("redaction does not behave as described")
	}
}

func TestRefusesWithoutAcknowledgement(t *testing.T) {
	f := newFake(t, "x")
	out := filepath.Join(t.TempDir(), "out")
	args := []string{"--module", "testdata/fixture", "--pkg", ".", "--fuzz", "FuzzRecords", "--reproducer", "repro-len-overrun", "--out", out,
		"--model-cmd", f.Model.Cmd, "--model-name", "n", "--model-version", "v", "--temperature", "0"}
	var so, se strings.Builder
	if code := realMain(args, &so, &se); code != 2 || !strings.Contains(se.String(), "i-know-this-runs-generated-code") {
		t.Fatalf("code %d: %s", code, se.String())
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("output directory created without the flag")
	}
	if _, err := os.Stat(filepath.Join(f.Dir, "prompt.txt")); err == nil {
		t.Fatal("the model ran without the flag")
	}
}

func TestCLIEndToEnd(t *testing.T) {
	f := newFake(t, replyOf(t, patchText(t, "good")))
	out := filepath.Join(t.TempDir(), "out")
	args := []string{"--i-know-this-runs-generated-code", "--module", "testdata/fixture", "--pkg", ".", "--fuzz", "FuzzRecords",
		"--reproducer", "repro-len-overrun", "--out", out, "--model-cmd", f.Model.Cmd, "--model-name", "n", "--model-version", "v", "--temperature", "0"}
	var so, se strings.Builder
	if code := realMain(args, &so, &se); code != 0 || !strings.HasPrefix(so.String(), "verified-fix:") {
		t.Fatalf("code %d out %q err %q", code, so.String(), se.String())
	}
}
