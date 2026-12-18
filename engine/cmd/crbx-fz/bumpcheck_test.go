package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/bumpcheck"
)

// Fixture modules in testdata/bumpcheck: bl changes viaA (reached from Check) and
// Unused (reached by no input); nd changes only Unused; tm has no tree; ni has no
// kept inputs; ind is indirect and has no target; same does not change.
const (
	bcData  = "testdata/bumpcheck"
	inReach = "ASECRETBYTES-reach" // starts with 'A': goes through viaA
	inOther = "BSECRETBYTES-other"
)

func bcInputs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, id := range []string{"example.com-bl__FuzzCheck", "example.com-nd__FuzzCheck", "example.com-tm__FuzzCheck"} {
		os.MkdirAll(filepath.Join(dir, id), 0o755)
		os.WriteFile(filepath.Join(dir, id, "reach-name-marker"), []byte(inReach), 0o644)
		os.WriteFile(filepath.Join(dir, id, "other-name-marker"), []byte(inOther), 0o644)
	}
	return dir
}

func bcArgs(inputs string, extra ...string) []string {
	return append([]string{"--old-gomod", bcData + "/old.go.mod", "--new-gomod", bcData + "/new.go.mod",
		"--conf", bcData + "/targets.conf", "--inputs", inputs, "--trees", bcData + "/trees"}, extra...)
}

type bcResult struct {
	code           int
	stdout, stderr string
	rep            bumpcheck.Report
}

func bcRun(t *testing.T, args ...string) bcResult {
	t.Helper()
	old := http.DefaultTransport
	http.DefaultTransport = noNetwork{t}
	defer func() { http.DefaultTransport = old }()
	var so, se bytes.Buffer
	code := bumpcheck.Main(args, &so, &se, inProcess)
	r := bcResult{code: code, stdout: so.String(), stderr: se.String()}
	if code != 2 && containsArg(args, "--json") {
		if err := json.Unmarshal(so.Bytes(), &r.rep); err != nil {
			t.Fatalf("not JSON: %v\n%s", err, r.stdout)
		}
	}
	return r
}

func containsArg(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}

func bcModule(t *testing.T, r bumpcheck.Report, lib string) bumpcheck.Module {
	t.Helper()
	for _, m := range r.Modules {
		if m.Library == lib {
			return m
		}
	}
	t.Fatalf("no row for %s in %+v", lib, r.Modules)
	return bumpcheck.Module{}
}

// The five states, on fixtures with one deliberate behaviour change (reached by an
// input) and one change no input reaches.
func TestBumpCheckStates(t *testing.T) {
	t.Setenv("GATE", "ALLOW")
	r := bcRun(t, bcArgs(bcInputs(t), "--json")...)
	if r.code != 0 {
		t.Fatalf("exit %d, want 0 even though a module differs\n%s", r.code, r.stderr)
	}
	want := map[string]struct {
		state, kind string
	}{
		"example.com/bl":  {bumpcheck.StateDiffers, "direct"},
		"example.com/nd":  {bumpcheck.StateNoDiff, "direct"},
		"example.com/tm":  {bumpcheck.StateTreeMiss, "direct"},
		"example.com/ni":  {bumpcheck.StateNoInputs, "direct"},
		"example.com/ind": {bumpcheck.StateNoTargets, "indirect"},
	}
	if len(r.rep.Modules) != len(want) {
		t.Fatalf("modules = %+v, want %d rows (example.com/same did not change)", r.rep.Modules, len(want))
	}
	for lib, w := range want {
		m := bcModule(t, r.rep, lib)
		if m.State != w.state || m.Kind != w.kind {
			t.Errorf("%s: state %s kind %s, want %s %s", lib, m.State, m.Kind, w.state, w.kind)
		}
	}
	bl := bcModule(t, r.rep, "example.com/bl")
	if bl.Old != "v1.0.0" || bl.New != "v1.1.0" || bl.Targets != 1 || bl.Inputs != 2 || bl.Differing != 1 || bl.Changed != 2 || bl.Reached != 1 {
		t.Errorf("bl row = %+v, want 2 inputs, 1 differing, 1 of 2 changed functions reached", bl)
	}
	nd := bcModule(t, r.rep, "example.com/nd")
	if nd.Inputs != 2 || nd.Differing != 0 || nd.Changed != 1 || nd.Reached != 0 {
		t.Errorf("nd row = %+v: its one change is reached by no input", nd)
	}
	if tm := bcModule(t, r.rep, "example.com/tm"); tm.Targets != 0 || tm.Inputs != 0 {
		t.Errorf("tm = %+v: nothing was replayed", tm)
	}
	if strings.Join(r.rep.Added, ",") != "example.com/fresh" || strings.Join(r.rep.Removed, ",") != "example.com/gone" {
		t.Errorf("added %v removed %v", r.rep.Added, r.rep.Removed)
	}
	for _, tr := range r.rep.Targets {
		if tr.Target == "example.com-tm__FuzzCheck" && (tr.State != bumpcheck.StateTreeMiss || !strings.Contains(tr.Reason, "tm@v1.0.0")) {
			t.Errorf("tm record = %+v", tr)
		}
	}
}

// Input bytes (and input file names) appear in no output; the digest is the
// 12-digit SHA-256 prefix of the differing input.
func TestBumpCheckOutputHasDigestsOnly(t *testing.T) {
	t.Setenv("GATE", "ALLOW")
	out := filepath.Join(t.TempDir(), "out")
	r := bcRun(t, bcArgs(bcInputs(t), "--json", "--out", out)...)
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	sum := sha256.Sum256([]byte(inReach))
	digest := hex.EncodeToString(sum[:])[:12]
	var all []string
	all = append(all, r.stdout, r.stderr)
	filepath.Walk(out, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			b, _ := os.ReadFile(p)
			all = append(all, string(b))
		}
		return nil
	})
	if len(all) < 6 {
		t.Fatalf("expected bump-check.json, .md and per-target records in %s, read %d texts", out, len(all))
	}
	joined := strings.Join(all, "\n")
	for _, secret := range []string{inReach, inOther, "SECRETBYTES", "reach-name-marker", "other-name-marker"} {
		if strings.Contains(joined, secret) {
			t.Errorf("an input byte sequence or input name %q is in the output", secret)
		}
	}
	bl := r.rep.Targets
	found := false
	for _, tr := range bl {
		if tr.Target == "example.com-bl__FuzzCheck" {
			found = len(tr.Digests) == 1 && tr.Digests[0] == digest
		}
	}
	if !found {
		t.Errorf("the differing input's digest %s is not in the record of bl: %+v", digest, bl)
	}
}

// The same input gives the same bytes: JSON, Markdown and every record.
func TestBumpCheckIsDeterministic(t *testing.T) {
	t.Setenv("GATE", "ALLOW")
	in := bcInputs(t)
	var snaps [2]map[string]string
	for i := range snaps {
		out := filepath.Join(t.TempDir(), "out")
		if r := bcRun(t, bcArgs(in, "--out", out)...); r.code != 0 {
			t.Fatalf("exit %d\n%s", r.code, r.stderr)
		}
		snaps[i] = map[string]string{}
		filepath.Walk(out, func(p string, fi os.FileInfo, err error) error {
			if err == nil && !fi.IsDir() {
				b, _ := os.ReadFile(p)
				rel, _ := filepath.Rel(out, p)
				snaps[i][rel] = string(b)
			}
			return nil
		})
	}
	if len(snaps[0]) < 6 {
		t.Fatalf("only %d files written", len(snaps[0]))
	}
	for k, v := range snaps[0] {
		if snaps[1][k] != v {
			t.Errorf("%s differs between two runs on the same input", k)
		}
	}
	if len(snaps[0]) != len(snaps[1]) {
		t.Error("the two runs wrote different sets of files")
	}
}

// A difference is a lead: the Markdown says so in one line, never says
// "regression" and never gives a verdict on a version, JSON included.
func TestBumpCheckWordsALeadNeverARegression(t *testing.T) {
	t.Setenv("GATE", "ALLOW")
	in := bcInputs(t)
	md := bcRun(t, bcArgs(in)...)
	js := bcRun(t, bcArgs(in, "--json")...)
	if md.code != 0 || js.code != 0 {
		t.Fatalf("exit %d / %d", md.code, js.code)
	}
	if n := strings.Count(md.stdout, "is a lead for a person to read, not a finding"); n != 1 {
		t.Errorf("the lead line appears %d times, want once:\n%s", n, md.stdout)
	}
	for _, text := range []string{md.stdout, js.stdout} {
		low := strings.ToLower(text)
		for _, bad := range []string{"regress", "fixed", "bug", "vulnerab"} {
			if strings.Contains(low, bad) {
				t.Errorf("output contains %q", bad)
			}
		}
	}
	for _, col := range []string{"| Library |", "Old → New", "Targets checked", "Inputs replayed", "Differing inputs", "Changed functions reached"} {
		if !strings.Contains(md.stdout, col) {
			t.Errorf("table lacks %q", col)
		}
	}
}

// Exit 0 whatever is found; 1 only with --fail-on-diff and a module that differs.
func TestBumpCheckExitCodes(t *testing.T) {
	t.Setenv("GATE", "ALLOW")
	in := bcInputs(t)
	if r := bcRun(t, bcArgs(in)...); r.code != 0 {
		t.Errorf("default exit %d, want 0", r.code)
	}
	if r := bcRun(t, bcArgs(in, "--fail-on-diff")...); r.code != 1 {
		t.Errorf("--fail-on-diff exit %d, want 1", r.code)
	}
	// only the module without a difference: the gate does not fire
	oldF, newF := filepath.Join(t.TempDir(), "o"), filepath.Join(t.TempDir(), "n")
	os.WriteFile(oldF, []byte("module x\n\nrequire example.com/nd v1.0.0\n"), 0o644)
	os.WriteFile(newF, []byte("module x\n\nrequire example.com/nd v1.1.0\n"), 0o644)
	r := bcRun(t, "--old-gomod", oldF, "--new-gomod", newF, "--conf", bcData+"/targets.conf", "--inputs", in, "--trees", bcData+"/trees", "--fail-on-diff")
	if r.code != 0 {
		t.Errorf("--fail-on-diff without a difference: exit %d\n%s", r.code, r.stderr)
	}
	if r := bcRun(t, "--md", "--json"); r.code != 2 {
		t.Errorf("usage error exit %d, want 2", r.code)
	}
}

// Replaying runs third-party code: without GATE=ALLOW nothing is replayed (exit 2);
// states that need no replay (tree missing, no inputs) are reported without it.
func TestBumpCheckReplayNeedsTheGate(t *testing.T) {
	t.Setenv("GATE", "")
	in := bcInputs(t)
	r := bcRun(t, bcArgs(in)...)
	if r.code != 2 || !strings.Contains(r.stderr, "GATE=ALLOW") {
		t.Fatalf("exit %d, stderr %q: want a refusal naming GATE=ALLOW", r.code, r.stderr)
	}
	oldF, newF := filepath.Join(t.TempDir(), "o"), filepath.Join(t.TempDir(), "n")
	os.WriteFile(oldF, []byte("module x\n\nrequire (\n\texample.com/tm v1.0.0\n\texample.com/ni v1.0.0\n)\n"), 0o644)
	os.WriteFile(newF, []byte("module x\n\nrequire (\n\texample.com/tm v1.1.0\n\texample.com/ni v1.1.0\n)\n"), 0o644)
	r = bcRun(t, "--old-gomod", oldF, "--new-gomod", newF, "--conf", bcData+"/targets.conf", "--inputs", in, "--trees", bcData+"/trees", "--json")
	if r.code != 0 || bcModule(t, r.rep, "example.com/tm").State != bumpcheck.StateTreeMiss || bcModule(t, r.rep, "example.com/ni").State != bumpcheck.StateNoInputs {
		t.Errorf("exit %d, rep %+v", r.code, r.rep.Modules)
	}
}

// --out is a new or empty directory: a result of an earlier run is never mixed in.
func TestBumpCheckOutMustBeNewOrEmpty(t *testing.T) {
	t.Setenv("GATE", "ALLOW")
	out := t.TempDir()
	os.WriteFile(filepath.Join(out, "stale.json"), []byte("{}"), 0o644)
	if r := bcRun(t, bcArgs(bcInputs(t), "--out", out)...); r.code != 2 {
		t.Errorf("exit %d, want 2 for a non-empty --out", r.code)
	}
}

// --git-diff reads go.mod at two refs with git, locally.
func TestBumpCheckGitDiff(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	t.Setenv("GATE", "")
	repo := t.TempDir()
	g := func(args ...string) {
		t.Helper()
		c := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, b)
		}
	}
	g("init", "-q")
	ob, _ := os.ReadFile(bcData + "/old.go.mod")
	nb, _ := os.ReadFile(bcData + "/new.go.mod")
	os.WriteFile(filepath.Join(repo, "go.mod"), ob, 0o644)
	g("add", "go.mod")
	g("commit", "-q", "-m", "old")
	g("tag", "base")
	os.WriteFile(filepath.Join(repo, "go.mod"), nb, 0o644)
	g("commit", "-q", "-am", "new")
	// only the states that need no replay are asked for: the gate is closed
	in := bcInputs(t)
	r := bcRun(t, "--git-diff", "base", "--repo", repo, "--conf", bcData+"/targets.conf", "--inputs", in, "--trees", t.TempDir(), "--json")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if len(r.rep.Modules) != 5 || bcModule(t, r.rep, "example.com/bl").State != bumpcheck.StateTreeMiss {
		t.Errorf("modules = %+v", r.rep.Modules)
	}
	if r := bcRun(t, "--git-diff", "nosuchref", "--repo", repo, "--conf", bcData+"/targets.conf", "--inputs", in, "--trees", t.TempDir()); r.code != 2 {
		t.Errorf("unknown ref: exit %d, want 2", r.code)
	}
}
