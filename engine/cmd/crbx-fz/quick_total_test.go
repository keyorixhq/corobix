package main

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestShare(t *testing.T) {
	s := time.Second
	cases := []struct {
		name           string
		total, elapsed time.Duration
		left           int
		per, want      time.Duration
		ok             bool
	}{
		{"no limit gives the per-target time", 0, 100 * s, 5, 20 * s, 20 * s, true},
		{"plenty of time is capped by the per-target time", 1000 * s, 0, 4, 20 * s, 20 * s, true},
		// 100 s total, 10 s reserved, 40 s used: 50 s over 5 targets
		{"equal part of what is left", 100 * s, 40 * s, 5, 20 * s, 10 * s, true},
		// time saved by an early finish goes to the rest
		{"saved time is passed on", 100 * s, 10 * s, 2, 60 * s, 40 * s, true},
		{"part below the minimum means stop", 100 * s, 80 * s, 5, 20 * s, 0, false},
		{"budget used up", 100 * s, 95 * s, 1, 20 * s, 0, false},
		{"left below one counts as one", 100 * s, 0, 0, 20 * s, 20 * s, true},
	}
	for _, c := range cases {
		got, ok := share(c.total, c.elapsed, c.left, c.per)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("%s: share = %v, %v; want %v, %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

// A budget that is gone before fuzzing starts must say so: no target is fuzzed and the
// ones that got no time are listed (never "0 findings" alone).
func TestQuickTotalListsTargetsWithoutTime(t *testing.T) {
	dir := tempModule(t)
	var out, errb bytes.Buffer
	rc := run([]string{"quick", "--total", "1ms", "--time", "5s", "--json", dir}, &out, &errb)
	if rc != 0 {
		t.Fatalf("rc=%d stderr=%s out=%s", rc, errb.String(), out.String())
	}
	var q struct {
		Fuzzed int      `json:"fuzzed"`
		NoTime []string `json:"no_time"`
	}
	if err := json.Unmarshal(out.Bytes(), &q); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out.String())
	}
	if q.Fuzzed != 0 || len(q.NoTime) == 0 {
		t.Fatalf("fuzzed %d, no_time %v; want 0 fuzzed and the targets listed", q.Fuzzed, q.NoTime)
	}
	var text, e2 bytes.Buffer
	run([]string{"quick", "--total", "1ms", "--time", "5s", dir}, &text, &e2)
	if !bytes.Contains(text.Bytes(), []byte("NOT FUZZED")) {
		t.Errorf("text summary does not say targets were not fuzzed:\n%s", text.String())
	}
}
