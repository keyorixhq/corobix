package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/health"
)

func metricsReport() health.Report {
	i := func(v int64) *int64 { return &v }
	cpu, median := 7.9, 411.0
	m := health.Mutant{Operator: "cmp-flip", Line: 3, Was: "==", Now: "!="}
	return health.Report{Target: "p.F", Control: health.ControlOK, Mutants: 2, Killed: 2,
		Totals: &health.Totals{WallS: 12, CPUS: &cpu, MedianExecsPerSec: &median, MinExecsPerSec: i(411)},
		Results: []health.Outcome{
			{Mutant: m, Verdict: health.Killed, Metrics: health.Metrics{Execs: i(1234), ExecsPerSec: i(411), NewInteresting: i(5),
				Elapsed: &health.KillTime{Seconds: 3}, WallS: 4.1, CPUS: &cpu, PeakRSSBytes: i(212 << 20)}},
			{Mutant: m, Verdict: health.Killed, Metrics: health.Metrics{Elapsed: &health.KillTime{Seed: true}, WallS: 1}},
		}}
}

// printHealth is what runs without --metrics: metrics in the report must not change it.
func TestPrintHealthWithoutMetricsFlagIsUnchanged(t *testing.T) {
	with := metricsReport()
	without := metricsReport()
	without.Totals = nil
	for i := range without.Results {
		without.Results[i].Metrics = health.Metrics{}
	}
	var a, b bytes.Buffer
	printHealth(&a, with)
	printHealth(&b, without)
	if a.String() != b.String() || strings.Contains(a.String(), "execs") {
		t.Errorf("metrics leak into the default output:\n%s", a.String())
	}
}

func TestPrintMetrics(t *testing.T) {
	var b bytes.Buffer
	r := metricsReport()
	r.ResourceNote = "no resources here"
	printMetrics(&b, r)
	for _, want := range []string{
		"killed at 3s, execs 1234 (411/s), new 5, wall 4.1s, cpu 7.9s, peak rss 212 MiB",
		"killed at seed, wall 1.0s\n",
		"totals: wall 12.0s, cpu of the copies 7.9s, execs/s median 411, min 411",
		"no resources here",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in\n%s", want, b.String())
		}
	}
}

func TestHealthMetricsFlagIsOffByDefault(t *testing.T) {
	var out, errb bytes.Buffer
	cmdHealth([]string{"-h"}, &out, &errb)
	_, after, ok := strings.Cut(errb.String(), "-metrics\n")
	if !ok {
		t.Fatalf("no --metrics flag:\n%s", errb.String())
	}
	// flag prints "(default true)" for a boolean that is on by default.
	desc, _, _ := strings.Cut(after, "\n  -")
	if strings.Contains(desc, "(default") {
		t.Errorf("--metrics is on by default: %s", desc)
	}
}
