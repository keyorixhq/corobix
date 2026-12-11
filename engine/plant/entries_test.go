package plant

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/entries"
)

const entryTests = `package tiny

import (
	"strings"
	"testing"
)

func TestCount(t *testing.T) {
	for _, s := range []string{"", "aa", "` + marker + `"} {
		if got, want := Count(s), strings.Count(s, "a"); got != want {
			t.Errorf("Count(%q) = %d, want %d", s, got, want)
		}
	}
}

func FuzzCount(f *testing.F) {
	f.Fuzz(func(t *testing.T, s string) {
		if got, want := Count(s), strings.Count(s, "a"); got != want {
			t.Errorf("Count(%q) = %d, want %d", s, got, want)
		}
	})
}

func TestAlwaysFails(t *testing.T) { t.Fatal("red on the clean tree") }

func TestSkipper(t *testing.T) { t.Skip("needs a service") }
`

// patchSub changes the nested module in sub/.
const patchSub = `--- a/sub/sub.go
+++ b/sub/sub.go
@@ -1,3 +1,3 @@
 package sub

-func One() int { return 1 }
+func One() int { return 2 }
`

// entryTree is the synthetic tree: a root module and a nested module sub/.
func entryTree(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "tree")
	write(t, filepath.Join(root, "go.mod"), "module example.com/tiny\n\ngo 1.22\n")
	write(t, filepath.Join(root, "tiny.go"), fixtureLib)
	write(t, filepath.Join(root, "tiny_test.go"), entryTests)
	write(t, filepath.Join(root, "sub", "go.mod"), "module example.com/sub\n\ngo 1.22\n")
	write(t, filepath.Join(root, "sub", "sub.go"), "package sub\n\nfunc One() int { return 1 }\n")
	write(t, filepath.Join(root, "sub", "sub_test.go"), "package sub\n\nimport \"testing\"\n\nfunc TestOne(t *testing.T) {\n\tif One() != 1 {\n\t\tt.Errorf(\"OneIsWrong %d\", One())\n\t}\n}\n")
	return root
}

// entryDir writes the entries directory: id -> conf text (without the common lines).
func entryDir(t *testing.T, confs map[string]string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "entries.d")
	for id, c := range confs {
		write(t, filepath.Join(dir, id+".conf"), c)
	}
	write(t, filepath.Join(dir, "seeded.patch"), patchSeeded)
	write(t, filepath.Join(dir, "deep.patch"), patchDeep)
	write(t, filepath.Join(dir, "stale.patch"), patchStale)
	write(t, filepath.Join(dir, "sub.patch"), patchSub)
	write(t, filepath.Join(dir, "replay", "seed1"), "go test fuzz v1\nstring(\"bbbbbbbbaaaa\")\n")
	write(t, filepath.Join(dir, "replay", "seed2"), "go test fuzz v1\nstring(\"b\")\n")
	return dir
}

func conf(kv ...string) string {
	s := "PKG=.\nRUN=^TestCount$\nMARKERS=" + marker + "\nPATCH=seeded.patch\n"
	for i := 0; i < len(kv); i += 2 {
		// A later line replaces the earlier one: the last setting counts.
		s += kv[i] + "=" + kv[i+1] + "\n"
	}
	return s
}

func runEntries(t *testing.T, confs map[string]string, o Options) (Report, string) {
	t.Helper()
	dir := entryDir(t, confs)
	es, _, err := entries.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	tree := entryTree(t)
	o.Lib, o.Out, o.Mode = tree, filepath.Join(filepath.Dir(tree), "out"), ModeSeeds
	o.Entries = FromEntries(es, "")
	rep, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	return rep, o.Out
}

func TestEntriesAdapter(t *testing.T) {
	confs := map[string]string{
		"e-kill":      conf(),
		"e-wrong":     conf("MARKERS", "NoSuchText"),
		"e-generic":   conf("MARKERS", "TestCount"),
		"e-exempt":    conf("MARKERS", "TestCount"),
		"e-blind":     conf("PATCH", "deep.patch"),
		"e-known":     conf("PATCH", "deep.patch", "KNOWN_BLIND", "finding 3"),
		"e-fixed":     conf("KNOWN_BLIND", "finding 4"),
		"e-stale":     conf("PATCH", "stale.patch"),
		"e-ctlred":    conf("RUN", "^TestAlwaysFails$", "MARKERS", "red on the clean"),
		"e-ctlskip":   conf("RUN", "^TestSkipper$", "MARKERS", "x"),
		"e-norun":     conf("RUN", "^TestNoSuch$"),
		"e-self":      "KIND=selftest\nCMD=true\nMARKERS=x\n",
		"e-heavy":     conf("HEAVY", "1"),
		"e-pg":        conf("NEEDS", "pg"),
		"e-pg-set":    conf("NEEDS", "pg-superuser"),
		"e-module":    "PKG=.\nRUN=^TestOne$\nMODULE_DIR=sub\nMARKERS=OneIsWrong\nPATCH=sub.patch\n",
		"e-replay":    "PKG=.\nRUN=^FuzzCount$\nTARGET=FuzzCount\nREPLAY_DIR=replay\nMARKERS=bbbbbbbbaaaa\nPATCH=deep.patch\n",
		"e-replaygen": conf("REPLAY_GEN", "gen.sh"),
	}
	o := Options{GenericExempt: map[string]bool{"e-exempt": true},
		RequireEnv: map[string]string{"postgres-superuser": "DSN_X"},
		Getenv:     func(k string) string { return map[string]string{"DSN_X": secretValue}[k] }}
	rep, out := runEntries(t, confs, o)
	got := byID(rep)
	want := map[string][2]string{
		"e-kill":      {KilledBySeeds, "-"},
		"e-wrong":     {WrongMarker, "failed without: NoSuchText"},
		"e-generic":   {WrongMarker, "every marker already in the passing control log: TestCount"},
		"e-exempt":    {KilledBySeeds, "-"},
		"e-blind":     {Survived, "seeds only, planted run passed"},
		"e-known":     {KnownBlind, "open finding finding 3"},
		"e-fixed":     {KilledBySeeds, "known-blind but killed: remove it from the known-blind list (finding 4)"},
		"e-stale":     {HarnessError, "patch does not apply"},
		"e-ctlred":    {ControlFailed, "control: killed-by-seeds"},
		"e-ctlskip":   {Skip, "the control skipped itself"},
		"e-norun":     {ControlFailed, "control: harness-error"},
		"e-self":      {Skip, "selftest-not-supported"},
		"e-heavy":     {Skip, "heavy entry, pass --heavy"},
		"e-pg":        {Skip, "requires postgres: no --require-env postgres=VAR given"},
		"e-pg-set":    {KilledBySeeds, "-"},
		"e-module":    {KilledBySeeds, "-"},
		"e-replay":    {KilledBySeeds, "-"},
		"e-replaygen": {Skip, "replay-gen-not-supported"},
	}
	for id, w := range want {
		if got[id].Outcome != w[0] || got[id].Detail != w[1] {
			t.Errorf("%s: %s %q, want %s %q", id, got[id].Outcome, got[id].Detail, w[0], w[1])
		}
	}
	if len(rep.Results) != len(want) {
		t.Errorf("%d results, want %d", len(rep.Results), len(want))
	}
	if !got["e-fixed"].BlindFixed {
		t.Error("e-fixed is not flagged")
	}
	// The control of a red entry is recorded, and its planted run never happened.
	ctl := read(t, filepath.Join(out, "controls.tsv"))
	for _, line := range []string{"entries\te-kill\tcontrol-ok\tseeds only\n", "entries\te-ctlred\tcontrol-FAIL(killed-by-seeds)\t-\n", "entries\te-norun\tcontrol-FAIL(harness-error)\tseeds step did not build/run\n"} {
		if !strings.Contains(ctl, line) {
			t.Errorf("controls.tsv lacks %q:\n%s", line, ctl)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "logs", "e-ctlred-entries.seeds.log")); err == nil {
		t.Error("a planted run happened after a red control")
	}
	if strings.Contains(read(t, filepath.Join(out, "results.tsv")), secretValue) {
		t.Error("an environment value reached results.tsv")
	}
	// bad: e-wrong, e-generic, e-blind, e-fixed, e-stale, e-ctlred, e-norun.
	if n := rep.Bad(); n != 7 {
		t.Errorf("Bad() = %d, want 7", n)
	}
	c := rep.Counts()
	if c[Skip] != 5 || c[KnownBlind] != 1 || c[WrongMarker] != 2 || c[ControlFailed] != 2 {
		t.Errorf("counts %v", c)
	}
}

func TestEntriesRefusals(t *testing.T) {
	tree := entryTree(t)
	d := []Defect{{ID: "x", Entry: true, Pkg: ".", Run: "^TestCount$"}}
	if _, err := Run(Options{Lib: tree, Out: filepath.Join(t.TempDir(), "o"), Entries: d, Mode: ModeFuzz}); err == nil {
		t.Error("entries in fuzz mode were accepted")
	}
}
