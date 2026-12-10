package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func tempModule(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/m\n\ngo 1.21\n"), 0o644))
	must(os.MkdirAll(filepath.Join(dir, "lib"), 0o755))
	src := "package lib\n\nfunc Parse(b []byte) (int, error) { return len(b), nil }\n\nfunc Wipe(p string) error { return nil }\n"
	must(os.WriteFile(filepath.Join(dir, "lib", "lib.go"), []byte(src), 0o644))
	return dir
}

func TestDiscoverTextAndJSON(t *testing.T) {
	dir := tempModule(t)

	var out, errb bytes.Buffer
	if rc := run([]string{"discover", dir}, &out, &errb); rc != 0 {
		t.Fatalf("rc=%d stderr=%s", rc, errb.String())
	}
	if !strings.Contains(out.String(), "lib.Parse") {
		t.Errorf("text output lacks lib.Parse:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "oracles: panic, ") {
		t.Errorf("text output lacks the oracles line:\n%s", out.String())
	}

	out.Reset()
	if rc := run([]string{"discover", "--json", dir}, &out, &errb); rc != 0 {
		t.Fatalf("json rc=%d stderr=%s", rc, errb.String())
	}
	var got discoverOut
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out.String())
	}
	if got.Module != "example.com/m" || len(got.Targets) == 0 {
		t.Errorf("unexpected result: %+v", got)
	}
	// the new fields sit next to the old ones in each target, as arrays even when empty
	var raw struct {
		Targets []map[string]json.RawMessage `json:"targets"`
	}
	if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	for _, tg := range raw.Targets {
		if tg["id"] == nil || tg["pkg_path"] == nil || !strings.Contains(string(tg["oracles"]), `"panic"`) || !strings.Contains(string(tg["available"]), `"version-differential"`) {
			t.Errorf("target fields: id=%s oracles=%s available=%s", tg["id"], tg["oracles"], tg["available"])
		}
	}
	// nothing may be written into the module being scanned
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != "go.mod" && e.Name() != "lib" {
			t.Errorf("discover wrote %q into the scanned module", e.Name())
		}
	}
}

func TestUsageAndUnknown(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := run(nil, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "usage") {
		t.Errorf("no args: rc=%d %q", rc, errb.String())
	}
	errb.Reset()
	if rc := run([]string{"nope"}, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "unknown command") {
		t.Errorf("unknown: rc=%d %q", rc, errb.String())
	}
	out.Reset()
	if rc := run([]string{"version"}, &out, &errb); rc != 0 || !strings.Contains(out.String(), "crbx-fz") {
		t.Errorf("version: rc=%d %q", rc, out.String())
	}
}

func TestHarnessValidatesAndWritesOnlyUnderWorkDir(t *testing.T) {
	dir := tempModule(t)
	var out, errb bytes.Buffer
	rc := run([]string{"harness", "--json", dir}, &out, &errb)
	if rc != 0 {
		t.Fatalf("rc=%d stderr=%s out=%s", rc, errb.String(), out.String())
	}
	var ts []struct {
		ID, Status string
	}
	if err := json.Unmarshal(out.Bytes(), &ts); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out.String())
	}
	found := false
	for _, x := range ts {
		if strings.HasSuffix(x.ID, "Parse") {
			found = true
			if x.Status != "validated" {
				t.Errorf("Parse status %q, want validated", x.Status)
			}
		}
	}
	if !found {
		t.Fatalf("Parse not among targets: %s", out.String())
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != "go.mod" && e.Name() != "lib" && e.Name() != ".crbx-fz" {
			t.Errorf("harness wrote %q outside .crbx-fz", e.Name())
		}
	}
}

func TestQuickUsageErrors(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := run([]string{"quick", "--nope"}, &out, &errb); rc != 2 {
		t.Fatalf("unknown flag: rc %d", rc)
	}
	if rc := run([]string{"quick", "a", "b"}, &out, &errb); rc != 2 {
		t.Fatalf("two dirs: rc %d", rc)
	}
	if rc := run([]string{"quick", "--conf", filepath.Join(t.TempDir(), "missing.conf")}, &out, &errb); rc != 2 {
		t.Fatalf("missing conf: rc %d", rc)
	}
}

// A fuzz.conf is read, never executed: a command in a value must not run.
func TestQuickConfIsNotExecuted(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	conf := filepath.Join(dir, "fuzz.conf")
	if err := os.WriteFile(conf, []byte("MODULE_DIR=\"$(touch "+marker+")\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	run([]string{"quick", "--conf", conf, "--target", "none", dir}, &out, &errb)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the config was executed")
	}
	if !strings.Contains(errb.String(), "needs shell expansion") {
		t.Fatalf("ignored value not reported: %s", errb.String())
	}
}

// A change that touches no fuzzable code is a clean result, with a valid SARIF
// file, and nothing is written into the module.
func TestQuickSinceNothingChanged(t *testing.T) {
	dir := tempModule(t)
	for _, a := range [][]string{{"init", "-q", "-b", "main"}, {"add", "-A"}, {"-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base"}} {
		if b, err := exec.Command("git", append([]string{"-C", dir}, a...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", a, err, b)
		}
	}
	sarifPath := filepath.Join(t.TempDir(), "out.sarif")
	var out, errb bytes.Buffer
	if rc := run([]string{"quick", "--since", "HEAD", "--sarif", sarifPath, dir}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	b, err := os.ReadFile(sarifPath)
	if err != nil || !strings.Contains(string(b), `"results": []`) {
		t.Fatalf("sarif: %v %s", err, b)
	}
	if _, err := os.Stat(filepath.Join(dir, ".crbx-fz")); err == nil {
		t.Fatal("nothing should be written into the module")
	}
}

func TestCheckCommand(t *testing.T) {
	dir := t.TempDir()
	src := "package x\n\nimport \"testing\"\n\nfunc FuzzA(f *testing.F) {}\n"
	if err := os.WriteFile(filepath.Join(dir, "a_test.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"check", dir}, &out, &errb); code != 1 {
		t.Fatalf("exit = %d, want 1; out=%s err=%s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "FuzzA has no TestPositiveControl_A") {
		t.Fatalf("output: %s", out.String())
	}
	src += "func TestPositiveControl_A(t *testing.T) {}\n"
	if err := os.WriteFile(filepath.Join(dir, "a_test.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"check", "--json", dir}, &out, &errb); code != 0 {
		t.Fatalf("exit = %d, want 0; out=%s", code, out.String())
	}
	if !strings.Contains(out.String(), `"violations": []`) {
		t.Fatalf("json: %s", out.String())
	}
}
