package intake

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var types = []string{"[]byte", "int"}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func cand(payload string, n string) string {
	return "go test fuzz v1\n[]byte(" + payload + ")\nint(" + n + ")\n"
}

func setup(t *testing.T) (in, q string) {
	root := t.TempDir()
	in = filepath.Join(root, "cands")
	if err := os.Mkdir(in, 0o755); err != nil {
		t.Fatal(err)
	}
	return in, filepath.Join(root, "quarantine")
}

func TestRun(t *testing.T) {
	in, q := setup(t)
	write(t, in, "a", cand(`"abc"`, "1"))
	write(t, in, "b-dup", cand(`"abc"`, "1"))
	write(t, in, "c-dup-spelled-differently", cand(`"\x61bc"`, "0x1"))
	write(t, in, "d-seed", cand(`"SEEDPAYLOAD"`, "9"))
	write(t, in, "e-bad-type", "go test fuzz v1\nstring(\"abc\")\nint(1)\n")
	write(t, in, "f-prose", "Sure! Here is a seed:\n"+cand(`"x"`, "1"))
	write(t, in, "g-big-arg", cand(`"`+strings.Repeat("z", 40)+`"`, "1"))
	write(t, in, "h-code", cand(`os.Getenv("HOME")`, "1"))
	write(t, in, "i-huge", strings.Repeat("A", 5000))
	if err := os.Mkdir(filepath.Join(in, "j-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(in, "k-link")); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	m, err := Run(Options{
		Harness: "FuzzX", Types: types, InDir: in, Quarantine: q,
		ExistingSeed: []string{cand(`"SEEDPAYLOAD"`, "9")},
		MaxFileBytes: 1000, MaxArgBytes: 32, Log: &log,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Accepted) != 1 || len(m.Rejected) != 10 {
		t.Fatalf("accepted=%d rejected=%d: %+v", len(m.Accepted), len(m.Rejected), m.Rejected)
	}
	acc := m.Accepted[0]
	if acc.Source != "a" || len(acc.SHA256) != 64 || acc.Path != acc.SHA256 {
		t.Fatalf("accepted %+v", acc)
	}
	got, err := os.ReadFile(filepath.Join(q, acc.Path))
	if err != nil || string(got) != cand(`"abc"`, "1") {
		t.Fatalf("quarantine file %q err=%v", got, err)
	}
	reasons := map[string]string{}
	for _, r := range m.Rejected {
		reasons[r.Source] = r.Reason
	}
	for src, want := range map[string]string{
		"b-dup": "duplicate", "c-dup-spelled-differently": "duplicate", "d-seed": "harness seed",
		"e-bad-type": "wrong type", "f-prose": "first line", "g-big-arg": "exceeds cap",
		"h-code": "string literal", "i-huge": "size cap", "j-dir": "not a regular file", "k-link": "not a regular file",
	} {
		if !strings.Contains(reasons[src], want) {
			t.Errorf("%s: reason %q, want substring %q", src, reasons[src], want)
		}
	}
	// Logs and manifest never carry candidate contents.
	mf, _ := os.ReadFile(filepath.Join(q, ManifestName))
	for _, secret := range []string{"abc", "Sure!", "Getenv", "SEEDPAYLOAD", strings.Repeat("z", 40)} {
		if strings.Contains(log.String(), secret) || strings.Contains(string(mf), secret) {
			t.Errorf("contents %q leaked into log or manifest", secret)
		}
	}
	back, err := ReadManifest(q)
	if err != nil || len(back.Accepted) != 1 {
		t.Fatalf("ReadManifest: %v", err)
	}
	if st, _ := os.Stat(filepath.Join(q, acc.Path)); st.Mode().Perm() != 0o600 {
		t.Errorf("quarantine file mode %v", st.Mode().Perm())
	}
}

func TestFileCap(t *testing.T) {
	in, q := setup(t)
	for _, n := range []string{"1", "2", "3"} {
		write(t, in, "f"+n, cand(`"x"`, n))
	}
	m, err := Run(Options{Harness: "F", Types: types, InDir: in, Quarantine: q, MaxFiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Accepted) != 2 || len(m.Rejected) != 1 || m.Rejected[0].Reason != "file count cap exceeded" {
		t.Fatalf("%+v", m)
	}
}

func TestRefusesUnsafeQuarantine(t *testing.T) {
	in, q := setup(t)
	if _, err := Run(Options{Types: types, InDir: in, Quarantine: in}); err == nil {
		t.Error("quarantine == input accepted")
	}
	if _, err := Run(Options{Types: types, InDir: in, Quarantine: filepath.Join(in, "q")}); err == nil {
		t.Error("quarantine inside input accepted")
	}
	if err := os.Mkdir(q, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, q, "old", "x")
	if _, err := Run(Options{Types: types, InDir: in, Quarantine: q}); err == nil {
		t.Error("non-empty quarantine accepted")
	}
}

func TestDeterministicManifest(t *testing.T) {
	var out [2]string
	for i := range out {
		in, q := setup(t)
		for _, n := range []string{"3", "1", "2"} {
			write(t, in, "f"+n, cand(`"x"`, n))
		}
		if _, err := Run(Options{Harness: "F", Types: types, InDir: in, Quarantine: q}); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(q, ManifestName))
		out[i] = string(b)
	}
	if out[0] != out[1] {
		t.Fatal("manifest differs between identical runs")
	}
}
