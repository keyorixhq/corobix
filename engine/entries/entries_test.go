package entries

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const samples = "testdata/entries.d"

// A conf that loads when it has a patch next to it.
const goodPlant = "PKG=./p\nRUN=^FuzzX$\nMARKERS=--- FAIL\n"

func writeDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for n, body := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestSamplesLoad(t *testing.T) {
	es, warns, err := LoadDir(samples)
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 0 {
		t.Errorf("warnings: %v", warns)
	}
	confs, err := filepath.Glob(samples + "/*.conf")
	if err != nil || len(es) != len(confs) || len(es) != 6 {
		t.Fatalf("%d entries for %d confs (%v)", len(es), len(confs), err)
	}
	byID := map[string]Entry{}
	for _, e := range es {
		byID[e.ID] = e
	}

	a := byID["admin-checkpoint-key-hex-skipped"]
	if a.Kind != KindPlant || a.Needs != NeedsNone || a.Timeout != 240 || a.Heavy || a.ModuleDir != "." ||
		a.Markers != "--- FAIL" || a.Run != "^FuzzCheckpointKeyFileParse$" || a.Lines["PKG"] != 5 {
		t.Errorf("%+v", a)
	}
	if want := []string{filepath.Join(samples, a.ID+".patch")}; !reflect.DeepEqual(a.PatchFiles, want) {
		t.Errorf("patch files %v", a.PatchFiles)
	}
	c := byID["canary-echo-pg"]
	if c.Needs != NeedsPGSuperuser || !reflect.DeepEqual(c.PatchFiles, []string{filepath.Join(samples, "echo-identity-quote.patch")}) {
		t.Errorf("%+v", c)
	}
	s := byID["authzdiff-plants"]
	if s.Kind != KindSelftest || !s.Heavy || s.Timeout != 3600 || len(s.PatchFiles) != 0 ||
		!strings.HasPrefix(s.Cmd, "AUTHZDIFF_PLANTS=1 go test ") {
		t.Errorf("%+v", s)
	}
	// A value keeps everything after the first '=', and the separators.
	if w := byID["wycheproof-planted-vectors"]; strings.Count(w.Markers, " || ") != 2 || !strings.Contains(w.Cmd, "WYCHEPROOF_REQUIRE=1") {
		t.Errorf("%+v", w)
	}
	if r := byID["core-sso-callback-provider-folded"]; r.ReplayGen != "core-sso-callback-provider-folded.replay.sh" || r.Timeout != 300 {
		t.Errorf("%+v", r)
	}
}

func TestDefect(t *testing.T) {
	es, _, err := LoadDir(samples)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Defect{}
	for _, e := range es {
		got[e.ID] = e.Defect()
	}
	want := Defect{
		ID: "canary-echo-pg", Target: "FuzzHTTPPGRequestEchoCanary", Pkg: "./server/http",
		Patch: []string{filepath.Join(samples, "echo-identity-quote.patch")}, Mode: "seeds",
		Marker: "CANARY LEAK", Requires: []string{"postgres-superuser"}, Family: "http-request-echo-canary",
		Run: "^FuzzHTTPPGRequestEchoCanary$", ModuleDir: ".", Timeout: 600,
	}
	if !reflect.DeepEqual(got["canary-echo-pg"], want) {
		t.Errorf("got  %+v\nwant %+v", got["canary-echo-pg"], want)
	}
	if d := got["authzdiff-plants"]; !d.Heavy || d.Requires != nil || d.Patch != nil || d.Mode != "seeds" || d.Difficulty != "" {
		t.Errorf("%+v", d)
	}
	// What the engine does not run is marked, with a fixed word.
	for _, c := range []struct {
		e    Entry
		want string
	}{
		{Entry{Kind: KindSelftest, ModuleDir: "."}, "selftest-not-supported"},
		{Entry{Kind: KindPlant, ModuleDir: ".", ReplayGen: "x.sh"}, "replay-gen-not-supported"},
		{Entry{Kind: KindPlant, ModuleDir: "../x"}, "module-dir-not-local"},
		{Entry{Kind: KindPlant, ModuleDir: ".", Pkg: "-race"}, "pkg-not-a-package-path"},
		{Entry{Kind: KindPlant, ModuleDir: ".", ReplayDir: "../r", Dir: "/e"}, "replay-dir-not-local"},
		{Entry{Kind: KindPlant, ModuleDir: ".", Pkg: "./p"}, ""},
	} {
		if d := c.e.Defect(); d.Unsupported != c.want {
			t.Errorf("%+v: unsupported %q, want %q", c.e, d.Unsupported, c.want)
		}
	}
	if d := (Entry{Kind: KindPlant, ModuleDir: ".", ReplayDir: "seeds", Dir: "/e"}).Defect(); d.ReplayDir != "/e/seeds" || d.Unsupported != "" {
		t.Errorf("%+v", d)
	}
	if d := (Entry{Needs: NeedsPG}).Defect(); !reflect.DeepEqual(d.Requires, []string{"postgres"}) {
		t.Errorf("%+v", d)
	}
}

func TestParseRules(t *testing.T) {
	for _, c := range []struct {
		name, conf string
		line       int
		rule       string
	}{
		{"unknown key", goodPlant + "MARKER=x\n", 4, "unknown key"},
		{"empty key", goodPlant + "=x\n", 4, "unknown key"},
		{"space before key", goodPlant + " DESC=x\n", 4, "unknown key"},
		{"no equals", "# c\n\nDESC\n" + goodPlant, 3, "not KEY=VALUE"},
		{"indented comment", goodPlant + "  # c\n", 4, "not KEY=VALUE"},
		{"blank with space", goodPlant + " \n", 4, "not KEY=VALUE"},
		{"CRLF blank line", goodPlant + "\r\n", 4, "not KEY=VALUE"},
		{"last line without newline", goodPlant + "DESC", 4, "not KEY=VALUE"},
		{"plant without PKG", "RUN=x\nMARKERS=x\n", 0, "KIND=plant needs PKG, RUN and MARKERS"},
		{"plant without RUN", "PKG=x\nMARKERS=x\n", 0, "KIND=plant needs"},
		{"plant without MARKERS", "PKG=x\nRUN=x\n", 0, "KIND=plant needs"},
		{"plant with empty MARKERS", "KIND=plant\nPKG=x\nRUN=x\nMARKERS=\n", 1, "KIND=plant needs"},
		{"selftest without CMD", "KIND=selftest\nMARKERS=x\n", 1, "KIND=selftest needs CMD and MARKERS"},
		{"selftest without MARKERS", "KIND=selftest\nCMD=x\n", 1, "KIND=selftest needs"},
		{"bad KIND", goodPlant + "KIND=mutant\n", 4, "KIND must be plant or selftest"},
		{"bad NEEDS", goodPlant + "NEEDS=mysql\n", 4, "NEEDS must be none, pg or pg-superuser"},
		{"CR in NEEDS", goodPlant + "NEEDS=pg\r\n", 4, "NEEDS must be"},
		{"TIMEOUT with unit", goodPlant + "TIMEOUT=5m\n", 4, "TIMEOUT must be"},
		{"TIMEOUT zero", goodPlant + "TIMEOUT=0\n", 4, "TIMEOUT must be"},
		{"HEAVY word", goodPlant + "HEAVY=yes\n", 4, "HEAVY must be 0 or 1"},
		{"too large", goodPlant + "#" + strings.Repeat("x", maxConfBytes), 0, "larger than 1 MiB"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(c.conf), "e1")
			var es Errors
			if !errors.As(err, &es) || len(es) != 1 {
				t.Fatalf("want one error, got %v", err)
			}
			if es[0].File != "e1.conf" || es[0].Line != c.line || !strings.Contains(es[0].Rule, c.rule) {
				t.Fatalf("got %v, want line %d, rule %q", es[0], c.line, c.rule)
			}
		})
	}
}

func TestParseDefaultsAndComments(t *testing.T) {
	// Empty values get the default, as ${VAR:=default} does.
	e, err := Parse(strings.NewReader("#KEY\n\n"+goodPlant+"KIND=\nMODULE_DIR=\nNEEDS=\nTIMEOUT=\nHEAVY=\nDESC=a=b # c \x00d"), "e1")
	if err != nil {
		t.Fatal(err)
	}
	if e.Kind != KindPlant || e.ModuleDir != "." || e.Needs != NeedsNone || e.Timeout != 300 || e.Heavy {
		t.Errorf("%+v", e)
	}
	if e.Desc != "a=b # c d" {
		t.Errorf("desc %q", e.Desc)
	}
}

func TestAllErrorsOfAllFiles(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"a.conf": "NOPE=1\nnope\n" + goodPlant, "a.patch": "x",
		"b.conf": goodPlant, // no b.patch
		"c.conf": goodPlant, "c.patch": "x",
		"d.conf": "KIND=other\nNEEDS=other\n",
	})
	es, _, err := LoadDir(dir)
	if es != nil {
		t.Fatalf("entries listed beside errors: %v", es)
	}
	want := []string{
		"a.conf:1: unknown key",
		"a.conf:2: not KEY=VALUE",
		"b.conf: the patch file b.patch does not exist",
		"d.conf:1: KIND must be plant or selftest",
		"d.conf:2: NEEDS must be none, pg or pg-superuser",
	}
	if err == nil || err.Error() != strings.Join(want, "\n") {
		t.Fatalf("got:\n%v", err)
	}
}

func TestPatchRules(t *testing.T) {
	self := "KIND=selftest\nCMD=x\nMARKERS=x\n"
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string // "" = loads
		n     int    // patch files when it loads
	}{
		{"plant, default missing", map[string]string{"e.conf": goodPlant}, "e.conf: the patch file e.patch does not exist", 0},
		{"plant, named missing", map[string]string{"e.conf": goodPlant + "PATCH=o.patch\n", "e.patch": "x"}, "e.conf:4: file 1 of PATCH does not exist", 0},
		{"plant, second missing", map[string]string{"e.conf": goodPlant + "PATCH=o.patch p.patch\n", "o.patch": "x"}, "e.conf:4: file 2 of PATCH does not exist", 0},
		{"plant, two", map[string]string{"e.conf": goodPlant + "PATCH=o.patch  p.patch\n", "o.patch": "x", "p.patch": "x"}, "", 2},
		{"plant, outside", map[string]string{"e.conf": goodPlant + "PATCH=../o.patch\n"}, "e.conf:4: file 1 of PATCH is not a path inside", 0},
		{"plant, absolute", map[string]string{"e.conf": goodPlant + "PATCH=/etc/hostname\n"}, "e.conf:4: file 1 of PATCH is not a path inside", 0},
		{"plant, directory", map[string]string{"e.conf": goodPlant + "PATCH=.\n"}, "e.conf:4: file 1 of PATCH is not a readable regular file", 0},
		{"plant, blank PATCH", map[string]string{"e.conf": goodPlant + "PATCH= \n"}, "e.conf:4: PATCH names no file", 0},
		{"selftest, none", map[string]string{"e.conf": self}, "", 0},
		{"selftest, named missing", map[string]string{"e.conf": self + "PATCH=o.patch\n"}, "", 0},
		{"selftest, has one", map[string]string{"e.conf": self, "e.patch": "x"}, "", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			es, _, err := LoadDir(writeDir(t, c.files))
			if c.want == "" {
				if err != nil || len(es) != 1 || len(es[0].PatchFiles) != c.n {
					t.Fatalf("%v %+v", err, es)
				}
				return
			}
			if err == nil || !strings.HasPrefix(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestWarnings(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"e.conf": goodPlant + "DESC=a\nDESC=b\n", "e.patch": "x", "orphan.patch": "x",
		".hidden.conf": "broken",
	})
	es, warns, err := LoadDir(dir)
	if err != nil || len(es) != 1 || es[0].Desc != "b" {
		t.Fatalf("%v %+v", err, es)
	}
	if len(warns) != 2 || warns[0].String() != "e.conf:5: DESC is set again (first on line 4); the last one counts" ||
		warns[1].String() != "orphan.patch: no entry uses this patch" {
		t.Fatalf("%v", warns)
	}
}

func TestNoEntriesIsAnError(t *testing.T) {
	for _, dir := range []string{t.TempDir(), filepath.Join(t.TempDir(), "missing")} {
		if _, _, err := LoadDir(dir); err == nil {
			t.Errorf("%s: no error", dir)
		}
	}
}

// A diagnostic names file, line and rule; nothing written in a line is in it.
func TestDiagnosticsDoNotRepeatContent(t *testing.T) {
	const s = "sEcReT"
	dir := writeDir(t, map[string]string{
		"a.conf": s + "\n" + s + "KEY=" + s + "\n" + goodPlant + "DESC=" + s + "\nDESC=" + s + "\n" +
			"NEEDS=" + s + "\nTIMEOUT=" + s + "\nHEAVY=" + s + "\n",
		"b.conf": "KIND=" + s + "\n",
		"c.conf": "KIND=selftest\nCMD=" + s + "\n",
		"d.conf": goodPlant + "PATCH=" + s + ".patch\n",
		"e.conf": goodPlant + "PATCH=../" + s + "\n",
		"f.conf": goodPlant + "PATCH=" + s + strings.Repeat("x", 300) + "\n", // name too long for the system
	})
	_, warns, err := LoadDir(dir)
	var es Errors
	if !errors.As(err, &es) || len(es) < 8 {
		t.Fatalf("too few errors: %v", err)
	}
	all := err.Error()
	for _, w := range warns {
		all += "\n" + w.String()
	}
	if len(warns) == 0 || strings.Contains(all, s) {
		t.Fatalf("content repeated (or no warning):\n%s", all)
	}
}

// Read only: files keep their bytes and times, nothing is created, and what an
// entry names as a command or script is not run.
func TestLoadNeverWrites(t *testing.T) {
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")
	touch := "touch " + ran
	files := map[string]string{
		"p.conf":  goodPlant + "REPLAY_GEN=r.sh\nDESC=$(" + touch + ")\n",
		"p.patch": "x\n",
		"r.sh":    "#!/bin/sh\n" + touch + "\n",
		"s.conf":  "KIND=selftest\nCMD=" + touch + "\nMARKERS=`" + touch + "`\n",
	}
	old := time.Unix(1_700_000_000, 0)
	for n, body := range files {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(dir, old, old); err != nil {
		t.Fatal(err)
	}
	es, _, err := LoadDir(dir)
	if err != nil || len(es) != 2 {
		t.Fatalf("%v %+v", err, es)
	}
	for _, e := range es {
		e.Defect()
	}
	// The directory time changes when a file is created or removed in it.
	if st, err := os.Stat(dir); err != nil || !st.ModTime().Equal(old) {
		t.Errorf("directory was written: %v", err)
	}
	des, err := os.ReadDir(dir)
	if err != nil || len(des) != len(files) {
		t.Fatalf("files: %v %v", des, err)
	}
	for n, body := range files {
		p := filepath.Join(dir, n)
		b, err := os.ReadFile(p)
		if err != nil || string(b) != body {
			t.Errorf("%s changed: %v", n, err)
		}
		if st, err := os.Stat(p); err != nil || !st.ModTime().Equal(old) {
			t.Errorf("%s was written: %v", n, err)
		}
	}
}
