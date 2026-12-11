package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/telemetry"
)

// allFiles is the text of every file under dir.
func allFiles(t *testing.T, dir string) string {
	t.Helper()
	var all strings.Builder
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		all.Write(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return all.String()
}

func readManifestFile(t *testing.T, dir string) telemetry.Manifest {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, telemetry.ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	var m telemetry.Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func needSh(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
}

// Output and exit code pass through, events appended by the shell arrive, and
// neither an argument value nor the environment is recorded.
func TestRecordRunsCommand(t *testing.T) {
	needSh(t)
	t.Setenv("CRBX_TEST_ENV", "env-canary-5521")
	dir := filepath.Join(t.TempDir(), "run")
	script := `echo to-stdout; echo to-stderr >&2
echo "CRBX-EVENT build start go n=1" >> "$CRBX_EVENTS"
echo "free text raw-canary-7788" >> "$CRBX_EVENTS"
printf '%05000d\n' 0 >> "$CRBX_EVENTS"
echo "CRBX-EVENT build end go api_token=field-canary-3344" >> "$CRBX_EVENTS"
exit 7`
	var out, errb bytes.Buffer
	rc := run([]string{"record", "--out", dir, "--price-per-hour", "0.25", "--", "sh", "-c", script, "sh", "TOKEN=arg-canary-9137", "--key=TOKEN=arg-canary-9137"}, &out, &errb)
	if rc != 7 || out.String() != "to-stdout\n" || errb.String() != "to-stderr\n" {
		t.Fatalf("rc %d stdout %q stderr %q", rc, out.String(), errb.String())
	}
	if err := telemetry.Validate(dir); err != nil {
		t.Fatal(err)
	}
	m := readManifestFile(t, dir)
	want := []string{"sh", "-c", "<dropped>", "<dropped>", "TOKEN=<dropped>", "--key=<dropped>"}
	if !slices.Equal(m.Command, want) {
		t.Errorf("command %q, want %q", m.Command, want)
	}
	if m.End == "" || m.ExitCode == nil || *m.ExitCode != 7 || m.PricePerHour == nil || m.EventsRejected != 2 || m.Host.Cores < 1 {
		t.Errorf("manifest %+v", m)
	}
	files := allFiles(t, dir)
	for _, canary := range []string{"arg-canary-9137", "env-canary-5521", "raw-canary-7788", "field-canary-3344", "to-stdout"} {
		if strings.Contains(files, canary) {
			t.Errorf("%s was recorded", canary)
		}
	}
	for _, w := range []string{`"phase":"build","event":"start","id":"go","fields":{"n":"1"}`, `"fields":{"api_token":"<dropped>"}`} {
		if !strings.Contains(files, w) {
			t.Errorf("no event %s:\n%s", w, files)
		}
	}
	if m.Sampling.Host != (runtime.GOOS == "linux") {
		t.Errorf("sampling %+v on %s", m.Sampling, runtime.GOOS)
	}
	if _, err := os.Stat(filepath.Join(dir, telemetry.HostFile)); (err == nil) != m.Sampling.Host {
		t.Errorf("host.jsonl: %v", err)
	}
	out.Reset()
	if rc := run([]string{"record", "report", dir}, &out, &errb); rc != 0 || !strings.Contains(out.String(), "| build | 1 |") || !strings.Contains(out.String(), "- cost: ") {
		t.Errorf("report rc %d:\n%s", rc, out.String())
	}
}

func TestRecordExitCodesAndRefusals(t *testing.T) {
	needSh(t)
	var out, errb bytes.Buffer
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")
	if rc := run([]string{"record", "--out", dir, "--", "sh", "-c", ": > " + ran}, &out, &errb); rc != 2 {
		t.Errorf("existing directory: rc %d", rc)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("the command ran although nothing could be recorded")
	}
	for _, args := range [][]string{{"record"}, {"record", "--out", filepath.Join(dir, "a")}, {"record", "--", "true"},
		{"record", "--out", filepath.Join(dir, "b"), "--interval", "1ms", "--", "true"}, {"record", "report"}} {
		if rc := run(args, &out, &errb); rc != 2 {
			t.Errorf("%q: rc %d", args, rc)
		}
	}
	missing := filepath.Join(dir, "missing")
	if rc := run([]string{"record", "--out", missing, "--", filepath.Join(dir, "no-such-command")}, &out, &errb); rc != 127 {
		t.Errorf("no such command: rc %d", rc)
	}
	if m := readManifestFile(t, missing); m.ExitCode == nil || *m.ExitCode != 127 {
		t.Errorf("%+v", m)
	}
	if rc := run([]string{"record", "--out", filepath.Join(dir, "killed"), "--", "sh", "-c", "kill -TERM $$"}, &out, &errb); rc != 128+15 {
		t.Errorf("killed by SIGTERM: rc %d", rc)
	}
}

// An event line is taken only once it is complete.
func TestEventTailWaitsForTheNewline(t *testing.T) {
	w, err := telemetry.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "events")
	tail := &eventTail{path: path, w: w}
	text := "CRBX-EVENT a note one\nCRBX-EVENT a note tw"
	for _, s := range []string{text, text + "o\n"} {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		tail.read()
	}
	got := allFiles(t, w.Dir())
	if strings.Count(got, "\n") != 2 || !strings.Contains(got, `"id":"two"`) || tail.rejected != 0 {
		t.Errorf("rejected %d:\n%s", tail.rejected, got)
	}
}
