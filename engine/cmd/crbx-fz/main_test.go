package main

import (
	"bytes"
	"encoding/json"
	"os"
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
