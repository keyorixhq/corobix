package sast

import (
	"sort"

	"github.com/keyorixhq/corobix/engine/triage"
)

// Candidate is a finding in the shape the triage stage works with: a class from
// its vocabulary, a signature, frames, a rating. Triage has no class for a
// static finding and is not changed: the class is unclassified, the rating is
// the rubric's NEEDS HUMAN, and Source says where it came from.
type Candidate struct {
	Source    string         `json:"source"` // always "sast"
	Mark      string         `json:"mark"`   // sast:<tool>:<rule>, see Mark
	Tool      string         `json:"tool"`
	Rule      string         `json:"rule"`
	Level     string         `json:"level"`
	Class     string         `json:"class"`
	Signature string         `json:"signature"`
	Message   string         `json:"message"`
	Frames    []triage.Frame `json:"frames"` // one frame: Func is the rule, File and Line the start
	EndLine   int            `json:"end_line"`
	Rating    triage.Rating  `json:"rating"`
}

// Candidates adapts findings. root, when set, is scrubbed out of messages.
func Candidates(fs []Finding, root string) []Candidate {
	out := make([]Candidate, 0, len(fs))
	for _, f := range fs {
		fr := []triage.Frame{{Func: f.Tool + ":" + f.Rule, File: f.File, Line: f.Start}}
		out = append(out, Candidate{
			Source: "sast", Mark: Mark(f.Tool, f.Rule), Tool: f.Tool, Rule: f.Rule, Level: f.Level,
			Class:     triage.ClassUnknown,
			Signature: triage.Signature(triage.ClassUnknown, f.File, fr) + "@" + f.File,
			Message:   triage.Scrub(f.Message, root),
			Frames:    fr, EndLine: f.End,
			Rating: triage.Rubric(triage.ClassUnknown, f.Rule, f.Message, fr),
		})
	}
	return out
}

// Count is the number of findings of one tool, rule and level.
type Count struct {
	Tool  string `json:"tool"`
	Rule  string `json:"rule"`
	Level string `json:"level"`
	N     int    `json:"n"`
}

// Counts groups findings by tool, rule and level, sorted.
func Counts(fs []Finding) []Count {
	m := map[[3]string]int{}
	for _, f := range fs {
		m[[3]string{f.Tool, f.Rule, f.Level}]++
	}
	var out []Count
	for k, n := range m {
		out = append(out, Count{k[0], k[1], k[2], n})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Tool != b.Tool {
			return a.Tool < b.Tool
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.Level < b.Level
	})
	return out
}
