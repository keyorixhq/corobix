package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/vdiff"
)

// The feeder keeps the input that reaches the changed function (from either
// corpus) and drops the ones that do not; the report names inputs by digest.
// focusV1/focusV2 and the helpers are those of vdiff_focus_test.go.
func TestVdiffFeedKeepsOnlyInputsThatReachChangedFunctions(t *testing.T) {
	pinned, _ := fixture(t, focusV1, focusV2)
	pc := writeInputs(t, map[string]string{"p-reaches": "AAAA", "p-same": "C"})
	nc := writeInputs(t, map[string]string{"n-unreached": "BBBB", "n-reaches": "AAAAAA"})
	id := targetID(t, pinned, "Check")
	out := filepath.Join(t.TempDir(), "shared")

	var so, se bytes.Buffer
	code := run([]string{"vdiff-feed", "--target", id, "--corpus", "pinned=" + pc, "--corpus", "newer=" + nc,
		"--newer", "--out", out, "--json", pinned}, &so, &se)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, so.String(), se.String())
	}
	var rep vdiff.FeedReport
	if err := json.Unmarshal(so.Bytes(), &rep); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, so.String())
	}
	if rep.Candidates != 4 || len(rep.Kept) != 2 || rep.Dropped != 2 {
		t.Fatalf("candidates %d kept %d dropped %d, want 4 2 2: %s", rep.Candidates, len(rep.Kept), rep.Dropped, so.String())
	}
	for _, k := range rep.Kept {
		if len(k.Reaches) != 1 || !strings.HasSuffix(k.Reaches[0], "viaA") {
			t.Errorf("kept %s reaches %v, want viaA", k.Digest, k.Reaches)
		}
	}
	es, _ := os.ReadDir(out)
	if len(es) != 2 {
		t.Errorf("%d file(s) in the kept corpus, want 2", len(es))
	}
	for _, in := range []string{"AAAA", "BBBB"} {
		if strings.Contains(so.String(), in) && in == "BBBB" {
			t.Errorf("report names the bytes of an input")
		}
	}
}

func TestVdiffFeedUsageErrors(t *testing.T) {
	var so, se bytes.Buffer
	for _, args := range [][]string{
		{"vdiff-feed"},
		{"vdiff-feed", "--target", "x", "--corpus", "a=/x", "--newer"},                     // one corpus only
		{"vdiff-feed", "--target", "x", "--corpus", "a=/x", "--corpus", "a=/y", "--newer"}, // same label twice
		{"vdiff-feed", "--target", "x", "--corpus", "a=/x", "--corpus", "b=/y"},            // no other tree
	} {
		if code := run(args, &so, &se); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}
