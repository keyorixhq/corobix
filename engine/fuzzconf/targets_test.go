package fuzzconf

import (
	"strings"
	"testing"
)

const sample = `# GENERATED FILE
# Format: <go-package-path>|<FuzzFuncName>|<go-test-fuzztime>

cli/cmd|FuzzApiError|1h
internal/notary|FuzzVerifyReceipt|90m
server/http|FuzzCanarySecretLeakage|10000x
`

func TestParseTargets(t *testing.T) {
	ts, warns, err := ParseTargets(strings.NewReader(sample))
	if err != nil || len(warns) != 0 {
		t.Fatalf("err=%v warns=%v", err, warns)
	}
	if len(ts) != 3 {
		t.Fatalf("got %d targets", len(ts))
	}
	got := ts[1]
	if got.ID != "internal-notary__FuzzVerifyReceipt" || got.Pkg != "internal/notary" ||
		got.FuzzFunc != "FuzzVerifyReceipt" || got.Timeout != "90m" || got.Line != 5 {
		t.Fatalf("second target: %+v", got)
	}
	m := got.Model()
	if !m.Internal || m.FuzzFunc != "FuzzVerifyReceipt" || m.Timeout != "90m" || m.PkgPath != "internal/notary" {
		t.Fatalf("model: %+v", m)
	}
	if ts[0].Model().Internal {
		t.Fatal("cli/cmd is not internal")
	}
}

func TestParseTargetsErrorsCarryLineNumbers(t *testing.T) {
	in := "a/b|FuzzX|1m\nnot a target\nc/d||1m\ne/f|NotFuzz|1m\na/b|FuzzX|2m\n"
	ts, _, err := ParseTargets(strings.NewReader(in))
	if err == nil || ts != nil {
		t.Fatalf("want an error and no targets, got %v %v", ts, err)
	}
	for _, want := range []string{"line 2:", "line 3:", "line 4:", "line 5:"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
}

func TestParseTargetsFuzzTimeWarning(t *testing.T) {
	ts, warns, err := ParseTargets(strings.NewReader("a/b|FuzzX|soon\n"))
	if err != nil || len(ts) != 1 || len(warns) != 1 || warns[0].Line != 1 {
		t.Fatalf("ts=%v warns=%v err=%v", ts, warns, err)
	}
}

func TestEmptyFile(t *testing.T) {
	ts, warns, err := ParseTargets(strings.NewReader("# only comments\n\n"))
	if err != nil || len(ts) != 0 || len(warns) != 0 {
		t.Fatalf("ts=%v warns=%v err=%v", ts, warns, err)
	}
}

func TestApplyBudget(t *testing.T) {
	ts, _, _ := ParseTargets(strings.NewReader(sample))
	budget := "# comment\ninternal-notary__FuzzVerifyReceipt.conf\thigh\nserver-http__FuzzCanarySecretLeakage.conf\tlow\nnope__FuzzY.conf\thigh\ncli-cmd__FuzzApiError.conf\turgent\n"
	warns, err := ApplyBudget(ts, strings.NewReader(budget))
	if err != nil {
		t.Fatal(err)
	}
	if ts[0].Priority != "medium" || ts[1].Priority != "high" || ts[2].Priority != "low" {
		t.Fatalf("priorities: %v %v %v", ts[0].Priority, ts[1].Priority, ts[2].Priority)
	}
	if len(warns) != 2 {
		t.Fatalf("want 2 warnings (unknown target, bad priority), got %v", warns)
	}
}

// A diagnostic names the line, never what the line said.
func TestTargetsDiagnosticsDoNotRepeatContent(t *testing.T) {
	const secret = "postgres://user:hunter2@db.internal/x"
	_, warns, err := ParseTargets(strings.NewReader(secret + "\na/b|FuzzX|" + secret + "\n"))
	if err == nil {
		t.Fatal("want an error")
	}
	all := err.Error()
	for _, w := range warns {
		all += w.String()
	}
	if strings.Contains(all, "hunter2") || strings.Contains(all, "db.internal") {
		t.Fatalf("diagnostics repeat file content: %q", all)
	}
}
