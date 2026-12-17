package main

import (
	"strings"
	"testing"
)

// limit is a variable, not a function: raising it changes what Check returns for
// inputs that never reach a changed function. viaA is the one function whose text
// changes. Input "z-reaches" goes through viaA; "a-unreached" does not.
const focusV1 = `package vd

var limit = 3

func Check(b []byte) bool {
	if len(b) > 0 && b[0] == 'A' {
		return viaA(b)
	}
	return len(b) > limit
}

func viaA(b []byte) bool { return len(b)%2 == 0 }
`

const focusV2 = `package vd

var limit = 5

func Check(b []byte) bool {
	if len(b) > 0 && b[0] == 'A' {
		return viaA(b)
	}
	return len(b) > limit
}

func viaA(b []byte) bool { return len(b)%2 == 1 }
`

var focusInputs = map[string]string{
	"z-reaches":   "AAAA",
	"a-unreached": "BBBB",
	"m-same":      "C",
}

// --focus adds the reach information and puts the difference on the input that
// reaches the changed function first; without it the output is what it was.
func TestVdiffFocusOrdersDifferencesByReach(t *testing.T) {
	pinned, _ := fixture(t, focusV1, focusV2)
	in := writeInputs(t, focusInputs)
	id := targetID(t, pinned, "Check")

	code, plain, _, stderr := runVdiff(t, "--target", id, "--input", in, "--newer", "--json", pinned)
	if code != 1 || plain.Focus != nil {
		t.Fatalf("plain run: exit %d, focus %v\n%s", code, plain.Focus, stderr)
	}
	if len(plain.Differences) != 2 || plain.Differences[0].Input != "a-unreached" {
		t.Fatalf("plain order = %+v, want a-unreached first (by name)", plain.Differences)
	}

	code, out, stdout, stderr := runVdiff(t, "--target", id, "--input", in, "--newer", "--focus", "--json", pinned)
	if code != 1 {
		t.Fatalf("focus run: exit %d, want 1\n%s\n%s", code, stdout, stderr)
	}
	if len(out.Differences) != 2 || out.Differences[0].Input != "z-reaches" || out.Differences[1].Input != "a-unreached" {
		t.Fatalf("focus order = %+v, want z-reaches first", out.Differences)
	}
	if got := out.Differences[0].Reaches; len(got) != 1 || !strings.HasSuffix(got[0], "viaA") {
		t.Errorf("z-reaches reaches %v, want viaA", got)
	}
	if len(out.Differences[1].Reaches) != 0 {
		t.Errorf("a-unreached reaches %v, want none", out.Differences[1].Reaches)
	}
	if f := out.Focus; f == nil || f.Changed != 1 || f.Reached != 1 {
		t.Errorf("focus = %+v, want 1 changed function, reached", f)
	}
	if out.Inputs != plain.Inputs || len(out.Differences) != len(plain.Differences) {
		t.Error("focus changed what is compared")
	}
	if !strings.Contains(out.Lead, "not a finding") {
		t.Errorf("lead = %q", out.Lead)
	}
}

// --focus-max cuts the coverage runs and says so; the set of differences does
// not change.
func TestVdiffFocusMaxCutsAndReports(t *testing.T) {
	pinned, _ := fixture(t, focusV1, focusV2)
	in := writeInputs(t, focusInputs)
	id := targetID(t, pinned, "Check")

	code, out, stdout, stderr := runVdiff(t, "--target", id, "--input", in, "--newer", "--focus", "--focus-max", "1", "--json", pinned)
	if code != 1 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if len(out.Differences) != 2 {
		t.Fatalf("the cap must not change the set of differences: %+v", out.Differences)
	}
	f := out.Focus
	if f == nil || f.Sampled != 1 || f.Capped != 2 || !strings.Contains(f.Note, "cap") {
		t.Fatalf("focus = %+v, want 1 sampled, 2 capped, a note", f)
	}
	_, def, _, _ := runVdiff(t, "--target", id, "--input", in, "--newer", "--focus", "--json", pinned)
	if def.Focus == nil || def.Focus.Capped != 0 || def.Focus.Sampled != 3 {
		t.Errorf("default cap must not cut three inputs: %+v", def.Focus)
	}
	if code, _, _, _ := runVdiff(t, "--target", id, "--input", in, "--newer", "--focus-max", "-1", pinned); code != 2 {
		t.Errorf("a negative cap is a usage error, exit %d", code)
	}
}
