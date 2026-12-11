package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConf(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "targets.conf")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTargetsList(t *testing.T) {
	conf := writeConf(t, "# c\ninternal/parse|FuzzParse|10m\ncli/cmd|FuzzX|soon\n")
	budget := filepath.Join(t.TempDir(), "BUDGET.tsv")
	if err := os.WriteFile(budget, []byte("internal-parse__FuzzParse.conf\thigh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if rc := run([]string{"targets", "--conf", conf, "--budget", budget}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	for _, s := range []string{"2 targets", "internal-parse__FuzzParse", "internal/parse", "FuzzParse", "10m", "high", "medium"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("missing %q in %s", s, out.String())
		}
	}
	if !strings.Contains(errb.String(), "warning:") || !strings.Contains(errb.String(), "line 3:") {
		t.Fatalf("stderr: %s", errb.String())
	}
	out.Reset()
	if rc := run([]string{"targets", "--conf", conf, "--json"}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	var got targetsOut
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Targets) != 2 || got.Targets[0].FuzzFunc != "FuzzParse" || len(got.Warnings) != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestTargetsEmptyAndErrors(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := run([]string{"targets", "--conf", writeConf(t, ""), "--json"}, &out, &errb); rc != 0 {
		t.Fatalf("empty: rc %d %s", rc, errb.String())
	}
	if !strings.Contains(out.String(), `"targets": []`) {
		t.Fatalf("empty: %s", out.String())
	}
	errb.Reset()
	if rc := run([]string{"targets", "--conf", writeConf(t, "\nnot a target\n")}, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "line 2:") {
		t.Fatalf("malformed: rc %d %s", rc, errb.String())
	}
	for _, a := range [][]string{{"targets"}, {"targets", "--conf", filepath.Join(t.TempDir(), "no")}} {
		if rc := run(a, &out, &errb); rc != 2 {
			t.Fatalf("%v: rc %d", a, rc)
		}
	}
}

// Read only: the file keeps its bytes and time, nothing in it is run, and
// nothing is created next to it.
func TestTargetsConfIsOnlyRead(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	body := "$(touch " + marker + ")|FuzzX|`touch " + marker + "`\na/b|FuzzY|1m;touch " + marker + "\n"
	conf := filepath.Join(dir, "targets.conf")
	if err := os.WriteFile(conf, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Unix(1_700_000_000, 0)
	if err := os.Chtimes(conf, old, old); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if rc := run([]string{"targets", "--conf", conf}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	after, err := os.ReadFile(conf)
	if err != nil || string(after) != body {
		t.Fatalf("conf changed: %v", err)
	}
	if st, err := os.Stat(conf); err != nil || !st.ModTime().Equal(old) {
		t.Fatalf("conf was written: %v", err)
	}
	if es, err := os.ReadDir(dir); err != nil || len(es) != 1 {
		t.Fatalf("something was created: %v %v", es, err)
	}
}

func TestTargetsControlCharactersAreQuoted(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := run([]string{"targets", "--conf", writeConf(t, "a/\x1b[2J|FuzzF|1m\n")}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	if strings.ContainsRune(out.String(), 0x1b) {
		t.Fatalf("escape reached the output: %q", out.String())
	}
}
