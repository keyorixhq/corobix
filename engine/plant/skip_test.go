package plant

import (
	"path/filepath"
	"strings"
	"testing"
)

const secretValue = "SECRETDSNVALUE"

// skipFixture writes one defect per row of rows (id -> heavy, requires,
// known_blind, patch); a defect with an empty patch has no patch file at all,
// so a run that touches it would be a harness-error, not a skip.
func skipFixture(t *testing.T, o Options, rows map[string][4]string) (Report, string) {
	t.Helper()
	f := newFixture(t, fixtureHarness, nil, nil)
	tsv := "id\ttarget\tlib\tdifficulty\theavy\trequires\tknown_blind\n"
	for id, c := range rows {
		tsv += id + "\ttiny.Count\ttiny\teasy\t" + c[0] + "\t" + c[1] + "\t" + c[2] + "\n"
		if c[3] != "" {
			write(t, filepath.Join(f.defects, "patches", id+".patch"), c[3])
		}
	}
	write(t, filepath.Join(f.defects, "defects.tsv"), tsv)
	o.Lib, o.Defects, o.Harness, o.Out, o.Mode = f.lib, f.defects, f.harness, f.out, ModeSeeds
	rep, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	return rep, read(t, filepath.Join(f.out, "results.tsv"))
}

func byID(rep Report) map[string]Result {
	m := map[string]Result{}
	for _, r := range rep.Results {
		m[r.Defect.ID] = r
	}
	return m
}

func TestSkipHeavyRequiresKnownBlind(t *testing.T) {
	env := map[string]string{"DSN_A": secretValue}
	rows := map[string][4]string{
		"H1": {"1", "", "", ""},                  // heavy, no patch: never touched
		"H2": {"1", "", "", patchSeeded},         // heavy, run with --heavy
		"R1": {"", "postgres", "", ""},           // no --require-env
		"R2": {"", "postgres-superuser", "", ""}, // mapped to a variable that is not set
		"R3": {"", "postgres", "", patchSeeded},  // mapped to a set variable: runs
		"K1": {"", "", "finding 7", patchDeep},   // blind: survives
		"K2": {"", "", "finding 8", patchSeeded}, // blind but killed
	}
	o := Options{RequireEnv: map[string]string{"postgres": "DSN_A", "postgres-superuser": "DSN_B"},
		Getenv: func(k string) string { return env[k] }}
	rep, tsv := skipFixture(t, o, rows)
	got := byID(rep)
	want := map[string][2]string{
		"H1": {Skip, "heavy entry, pass --heavy"},
		"H2": {Skip, "heavy entry, pass --heavy"},
		"R1": {HarnessError, "patch does not apply"}, // postgres is mapped and set: it runs, and has no patch file
		"R2": {Skip, "requires postgres-superuser: set DSN_B"},
		"R3": {KilledBySeeds, "-"},
		"K1": {KnownBlind, "open finding finding 7"},
		"K2": {KilledBySeeds, "known-blind but killed: remove it from the known-blind list (finding 8)"},
	}
	for id, w := range want {
		if got[id].Outcome != w[0] || got[id].Detail != w[1] {
			t.Errorf("%s: %s %q, want %s %q", id, got[id].Outcome, got[id].Detail, w[0], w[1])
		}
	}
	if !got["K2"].BlindFixed || got["K1"].BlindFixed {
		t.Error("only K2 is a fixed known-blind entry")
	}
	if strings.Contains(tsv, secretValue) {
		t.Error("the value of an environment variable reached results.tsv")
	}
	// Skips and known-blind survivors are not failures; the rest here are.
	if n := rep.Bad(); n != 2 { // R1 harness-error, K2 blind-fixed
		t.Errorf("Bad() = %d, want 2", n)
	}
	if killed, valid, _ := rep.Score(); killed != 2 || valid != 3 { // valid: R3, K1, K2; killed: R3, K2
		t.Errorf("score %d/%d", killed, valid)
	}
}

func TestHeavyAndUnmappedRequirement(t *testing.T) {
	rows := map[string][4]string{"H2": {"1", "", "", patchSeeded}, "R1": {"", "postgres", "", patchSeeded}}
	rep, _ := skipFixture(t, Options{Heavy: true}, rows)
	got := byID(rep)
	if got["H2"].Outcome != KilledBySeeds {
		t.Errorf("H2 with --heavy: %s", got["H2"].Outcome)
	}
	if got["R1"].Outcome != Skip || got["R1"].Detail != "requires postgres: no --require-env postgres=VAR given" {
		t.Errorf("R1: %s %q", got["R1"].Outcome, got["R1"].Detail)
	}
}
