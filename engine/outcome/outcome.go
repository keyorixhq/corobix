// Package outcome is the one vocabulary of how a harness fared against a
// planted defect, shared by plant, health and the keyorix oracle-health script
// (docs/design/2026-12-11-outcome-vocabulary.md). Every checker keeps writing
// its own words where readers depend on them; Map says what each of them means.
package outcome

import "strings"

// Outcome is one word of the vocabulary.
type Outcome string

// The unified words.
const (
	KilledBySeeds Outcome = "killed-by-seeds" // the tests and seed inputs fail (with the right marker, if one is required)
	KilledByFuzz  Outcome = "killed-by-fuzz"  // the seeds pass, a fuzz function finds a failure
	Survived      Outcome = "survived"        // everything passes: the harness did not see the defect
	HarnessError  Outcome = "harness-error"   // did not build, did not run, patch did not apply: says nothing about the defect
	ControlFailed Outcome = "control-failed"  // the harness is red on the clean code: nothing can be judged
	WrongMarker   Outcome = "wrong-marker"    // failed, but not with the text that names the planted defect
	Skip          Outcome = "skip"            // not run: heavy, a missing requirement, not supported
	KnownBlind    Outcome = "known-blind"     // survived, and is on the list of known blind spots
)

// All lists the vocabulary in a fixed order.
var All = []Outcome{KilledBySeeds, KilledByFuzz, Survived, HarnessError, ControlFailed, WrongMarker, Skip, KnownBlind}

func (o Outcome) String() string { return string(o) }

// Parse reads a word of the vocabulary and nothing else.
func Parse(s string) (Outcome, bool) {
	for _, o := range All {
		if string(o) == s {
			return o, true
		}
	}
	return "", false
}

// Killed reports a kill: the harness saw the defect.
func (o Outcome) Killed() bool { return o == KilledBySeeds || o == KilledByFuzz }

// Mapping is one row of the table: a word a checker writes today.
type Mapping struct {
	Source string  // where the word is written
	Word   string  // as written; a trailing "*" stands for any suffix
	Is     Outcome // what it means
	Note   string
}

// Table maps today's words onto the vocabulary. The README and the design note
// print it; TestTableIsDocumented keeps them equal.
var Table = []Mapping{
	{"plant results.tsv", "killed-by-seeds", KilledBySeeds, "same word"},
	{"plant results.tsv", "killed-by-fuzz", KilledByFuzz, "same word"},
	{"plant results.tsv", "survived", Survived, "same word"},
	{"plant results.tsv", "harness-error", HarnessError, "same word"},
	{"plant results.tsv", "wrong-marker", WrongMarker, "new in --mode seeds"},
	{"plant results.tsv", "skip", Skip, "new; the reason is in the detail column"},
	{"plant results.tsv", "known-blind", KnownBlind, "new"},
	{"plant results.tsv", "control-failed", ControlFailed, "new, entries mode (a control per entry)"},
	{"plant controls.tsv / telemetry plant-control", "control-ok", Survived, "the harness is green on the clean code"},
	{"plant controls.tsv", "control-FAIL(*", ControlFailed, "the clean-code outcome is in the parentheses"},
	{"plant telemetry plant-control", "control-FAIL:*", ControlFailed, "the clean-code outcome follows the colon"},
	{"health telemetry health-mutant", "killed", KilledByFuzz, "health always fuzzes"},
	{"health telemetry health-mutant", "survived", Survived, "same word"},
	{"health telemetry health-mutant", "not-built", HarnessError, "the changed copy does not compile"},
	{"health telemetry health-mutant", "inconclusive", HarnessError, "the failure could not be reproduced"},
	{"health telemetry health-control", "ok", Survived, "the harness is green on the unchanged code"},
	{"health telemetry health-control", "failed", ControlFailed, ""},
	{"health telemetry health-control", "not-built", ControlFailed, "the harness does not build on the unchanged code"},
	{"health telemetry health-control", "inconclusive", ControlFailed, ""},
	{"oracle-health.sh", "DETECTED", KilledBySeeds, "failed with the marker"},
	{"oracle-health.sh", "MISSED", Survived, ""},
	{"oracle-health.sh", "KNOWN-BLIND", KnownBlind, ""},
	{"oracle-health.sh", "BLIND-FIXED", KilledBySeeds, "a known-blind entry that is now killed: flagged for cleaning"},
	{"oracle-health.sh", "WRONG-MARKER", WrongMarker, ""},
	{"oracle-health.sh", "CONTROL-RED", ControlFailed, ""},
	{"oracle-health.sh", "PLANT-STALE", HarnessError, "the patch does not apply"},
	{"oracle-health.sh", "PLANT-BROKEN", HarnessError, "the planted run did not build or run"},
	{"oracle-health.sh", "SKIP", Skip, ""},
}

// Map turns a word a checker writes today into the vocabulary. The source is
// not needed: no word means two things, except "ok", "failed" and "not-built",
// which only health writes. An unknown word is not guessed.
func Map(word string) (Outcome, bool) {
	if o, ok := Parse(word); ok {
		return o, true
	}
	for _, m := range Table {
		if w, wild := strings.CutSuffix(m.Word, "*"); wild {
			if strings.HasPrefix(word, w) {
				return m.Is, true
			}
		} else if w == word {
			return m.Is, true
		}
	}
	return "", false
}
