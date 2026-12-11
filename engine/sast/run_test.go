package sast

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeTool writes an executable shell script called name into a new directory
// and puts that directory first on PATH. No real scanner is ever executed.
func fakeTool(t *testing.T, name, body string) {
	t.Helper()
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", d+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestRunWritesScannerOutput(t *testing.T) {
	fakeTool(t, "gosec", `echo "args: $*"; pwd`)
	mod, out := t.TempDir(), filepath.Join(t.TempDir(), "o.sarif")
	if err := Run("gosec", mod, out); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	if !strings.Contains(string(b), "-fmt=sarif") || !strings.Contains(string(b), "-no-fail") {
		t.Errorf("args: %s", b)
	}
	if err := Run("gosec", mod, out); err == nil {
		t.Error("an existing output file was overwritten")
	}
}

func TestRunEnvironmentIsAllowListed(t *testing.T) {
	fakeTool(t, "gosec", `env`)
	t.Setenv("CRBX_TEST_API_TOKEN", "hunter2")
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid")
	out := filepath.Join(t.TempDir(), "o")
	if err := Run("gosec", t.TempDir(), out); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	env := string(b)
	if strings.Contains(env, "hunter2") || strings.Contains(env, "HTTPS_PROXY") || strings.Contains(env, "CRBX_TEST") {
		t.Errorf("caller environment leaked into the scanner:\n%s", env)
	}
	if !strings.Contains(env, "PATH=") || !strings.Contains(env, "GOPROXY=off") {
		t.Errorf("allowed variables missing:\n%s", env)
	}
}

func TestRunTimeoutAndRefusals(t *testing.T) {
	fakeTool(t, "semgrep", `exec sleep 30`)
	out := filepath.Join(t.TempDir(), "o")
	start := time.Now()
	err := RunWith("semgrep", t.TempDir(), out, Options{Timeout: 300 * time.Millisecond, SemgrepConfig: "rules.yml"})
	if err == nil || !strings.Contains(err.Error(), "stopped after") || time.Since(start) > 10*time.Second {
		t.Errorf("timeout: %v after %s", err, time.Since(start))
	}
	if err := Run("rm", t.TempDir(), filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("tool outside the allow list: %v", err)
	}
	if err := Run("semgrep", t.TempDir(), filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "semgrep-config") {
		t.Errorf("semgrep without local rules: %v", err)
	}
	t.Setenv("PATH", t.TempDir())
	if err := Run("gosec", t.TempDir(), filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("missing scanner: %v", err)
	}
}
