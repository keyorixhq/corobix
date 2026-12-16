package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/vdiff"
)

// plantFixture copies testdata/vdiffplant (an invented two-version module with
// planted differences) so that nothing is written into the repository.
func plantFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := copyTree("testdata/vdiffplant", dir); err != nil {
		t.Fatal(err)
	}
	r, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func runPlant(t *testing.T, args ...string) (int, vdiffPlantOut, string) {
	t.Helper()
	t.Setenv("GOPROXY", "off")
	var so, se strings.Builder
	code := run(append([]string{"vdiff", "plant", "--isolated"}, args...), &so, &se)
	var out vdiffPlantOut
	if strings.HasPrefix(so.String(), "{") {
		if err := json.Unmarshal([]byte(so.String()), &out); err != nil {
			t.Fatalf("not JSON: %v\n%s", err, so.String())
		}
	}
	return code, out, so.String() + se.String()
}

func outcomes(o vdiffPlantOut) map[string]string {
	m := map[string]string{}
	for _, r := range o.Results {
		m[r.ID] = r.Outcome
	}
	return m
}

// One planted entry per class, a wrong class and a miss: the numbers must be exact.
func TestVdiffPlantRecall(t *testing.T) {
	fx := plantFixture(t)
	id := targetID(t, filepath.Join(fx, "pinned"), "Check")
	code, out, text := runPlant(t, "--target", id, "--input", filepath.Join(fx, "inputs"),
		"--against", filepath.Join(fx, "other"), "--entries", filepath.Join(fx, "entries.tsv"), "--json", filepath.Join(fx, "pinned"))
	want := map[string]string{
		"fixed": vdiff.Detected, "regress": vdiff.Detected, "change": vdiff.Detected,
		"wrongclass": vdiff.WrongClass, "unreached": vdiff.Missed,
	}
	got := outcomes(out)
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: %q, want %q", k, got[k], w)
		}
	}
	s := out.Summary
	if s.Entries != 5 || s.Counted != 5 || s.Detected != 3 || s.Missed != 1 || s.WrongClass != 1 || s.Failing != 2 {
		t.Errorf("summary %+v", s)
	}
	if !strings.Contains(out.Recall, "recall 3/5 ") || len(out.Control) != 0 {
		t.Errorf("recall %q control %v", out.Recall, out.Control)
	}
	if code != 1 {
		t.Errorf("exit %d, want 1 (a miss without an allowlist)\n%s", code, text)
	}
	if strings.Contains(text, "invented-") {
		t.Error("input bytes appear in the output")
	}
}

// The allowlist turns a named miss into exit 0 only with a reason; an unnamed one stays red.
func TestVdiffPlantAllowlist(t *testing.T) {
	fx := plantFixture(t)
	id := targetID(t, filepath.Join(fx, "pinned"), "Check")
	base := []string{"--target", id, "--input", filepath.Join(fx, "inputs"), "--against", filepath.Join(fx, "other"),
		"--entries", filepath.Join(fx, "entries.tsv"), "--json"}
	allow := filepath.Join(fx, "allow.tsv")
	os.WriteFile(allow, []byte("unreached\tthe named input never reaches the patched branch\n"), 0o644)
	code, out, text := runPlant(t, append(append([]string{}, base...), "--allow", allow, filepath.Join(fx, "pinned"))...)
	if code != 1 || out.Summary.Failing != 1 {
		t.Errorf("one row allowlisted of two: exit %d failing %d\n%s", code, out.Summary.Failing, text)
	}
	os.WriteFile(allow, []byte("unreached\tthe named input never reaches the patched branch\nwrongclass\tfixture: class differs on purpose\n"), 0o644)
	code, out, text = runPlant(t, append(append([]string{}, base...), "--allow", allow, filepath.Join(fx, "pinned"))...)
	if code != 0 || out.Summary.Failing != 0 || !strings.Contains(text, "the named input never reaches") {
		t.Errorf("both allowlisted: exit %d failing %d\n%s", code, out.Summary.Failing, text)
	}
	// no reason, no exemption
	os.WriteFile(allow, []byte("unreached\t\n"), 0o644)
	if code, _, _ := runPlant(t, append(append([]string{}, base...), "--allow", allow, filepath.Join(fx, "pinned"))...); code != 2 {
		t.Errorf("allowlist row without a reason: exit %d, want 2", code)
	}
	// an allowlist row that names no entry is stale
	os.WriteFile(allow, []byte("nosuch\tleft over\n"), 0o644)
	if code, _, _ := runPlant(t, append(append([]string{}, base...), "--allow", allow, filepath.Join(fx, "pinned"))...); code != 2 {
		t.Errorf("stale allowlist row: exit %d, want 2", code)
	}
}

// A pointer result is compared on the result word alone: the change is invisible
// by design and reported apart from a miss; it does not enter the denominator.
func TestVdiffPlantByDesign(t *testing.T) {
	fx := plantFixture(t)
	id := targetID(t, filepath.Join(fx, "ptr-pinned"), "Parse")
	code, out, text := runPlant(t, "--target", id, "--input", filepath.Join(fx, "ptr-inputs"),
		"--against", filepath.Join(fx, "ptr-other"), "--entries", filepath.Join(fx, "ptr-entries.tsv"), "--json", filepath.Join(fx, "ptr-pinned"))
	if code != 0 || outcomes(out)["ptrval"] != vdiff.MissedByDesign {
		t.Fatalf("exit %d outcomes %v\n%s", code, outcomes(out), text)
	}
	s := out.Summary
	if s.Counted != 0 || s.Missed != 0 || s.ByDesign != 1 || !strings.Contains(out.Recall, "n/a") {
		t.Errorf("summary %+v recall %q", s, out.Recall)
	}
}

func TestVdiffPlantBrokenEntries(t *testing.T) {
	fx := plantFixture(t)
	id := targetID(t, filepath.Join(fx, "pinned"), "Check")
	ents := filepath.Join(fx, "bad.tsv")
	run1 := func(content string) (int, vdiffPlantOut) {
		os.WriteFile(ents, []byte(content), 0o644)
		c, o, _ := runPlant(t, "--target", id, "--input", filepath.Join(fx, "inputs"), "--against", filepath.Join(fx, "other"),
			"--entries", ents, "--json", filepath.Join(fx, "pinned"))
		return c, o
	}
	// a digest of no input, and a patch that does not apply, are harness errors, never a miss
	c, o := run1("a\tpatches/fixed.patch\tfixed-in-latest\t000000000000\n")
	if c != 2 || outcomes(o)["a"] != vdiff.HarnessError {
		t.Errorf("unknown input: exit %d %v", c, outcomes(o))
	}
	c, o = run1("a\tpatches/fixed.patch\tfixed-in-latest\t8d04ca1f506d\nb\tptr-patches/ptrval.patch\tfixed-in-latest\t8d04ca1f506d\n")
	if c != 2 || outcomes(o)["a"] != vdiff.Detected || outcomes(o)["b"] != vdiff.HarnessError {
		t.Errorf("bad patch: exit %d %v", c, outcomes(o))
	}
	// parse errors
	for _, bad := range []string{"a\t../x.patch\tfixed-in-latest\t8d04ca1f506d\n", "a\tp\tnonsense\t8d04ca1f506d\n", "a\tp\tfixed-in-latest\tzz\n", "a\tp\tmissed-by-design\t8d04ca1f506d\n", ""} {
		if c, _ := run1(bad); c != 2 {
			t.Errorf("%q: exit %d, want 2", bad, c)
		}
	}
}

func TestVdiffPlantNeedsIsolated(t *testing.T) {
	var so, se strings.Builder
	if code := run([]string{"vdiff", "plant"}, &so, &se); code != 2 || !strings.Contains(se.String(), "--isolated") {
		t.Errorf("exit %d %s", code, se.String())
	}
}
