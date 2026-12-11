package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"github.com/keyorixhq/corobix/engine/sast"
)

// Counts of one group of findings by verdict.
type Counts struct {
	Keep, Drop, Unsure, NoVerdict int
}

func (c *Counts) add(v string) {
	switch v {
	case Keep:
		c.Keep++
	case Drop:
		c.Drop++
	case Unsure:
		c.Unsure++
	default:
		c.NoVerdict++
	}
}

// Total of a group.
func (c Counts) Total() int { return c.Keep + c.Drop + c.Unsure + c.NoVerdict }

// DefectResult says what became of one planted defect: its overlapping
// findings by verdict. Lost means it had findings before and every one was
// dropped.
type DefectResult struct {
	ID       string `json:"id"`
	Findings Counts `json:"findings"`
	Lost     bool   `json:"lost"`
}

// Report of eval.
type Report struct {
	Window     int            `json:"window"`
	TP         Counts         `json:"tp"`         // overlap a planted defect range
	Unlabelled Counts         `json:"unlabelled"` // everything else: NOT "false positive"
	Total      Counts         `json:"total"`
	Defects    []DefectResult `json:"defects"`
}

var patchName = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9_.-]*)\.patch$`)

// Eval labels each finding with the line-overlap rule of `crbx-fz sast
// compare` (sast.PatchRanges and sast.Overlaps): TP if it overlaps a changed
// range of a planted defect, unlabelled otherwise.
func Eval(cs []Cand, defectsDir string, window int) (*Report, error) {
	if window < 0 {
		return nil, fmt.Errorf("window must not be negative")
	}
	ents, err := os.ReadDir(filepath.Join(defectsDir, "patches"))
	if err != nil {
		return nil, err
	}
	type def struct {
		id     string
		ranges map[string][]sast.Range
	}
	var defs []def
	for _, e := range ents {
		m := patchName.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(defectsDir, "patches", e.Name()))
		if err != nil {
			return nil, err
		}
		rg, err := sast.PatchRanges(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %v", e.Name(), err)
		}
		defs = append(defs, def{m[1], rg})
	}
	if len(defs) == 0 {
		return nil, fmt.Errorf("no patches/<id>.patch in %s", defectsDir)
	}
	sort.Slice(defs, func(i, j int) bool { return defs[i].id < defs[j].id })
	r := &Report{Window: window}
	per := make([]Counts, len(defs))
	for _, c := range cs {
		if len(c.Frames) == 0 {
			return nil, fmt.Errorf("finding %q has no frame", c.Signature)
		}
		file, start := c.Frames[0].File, c.Frames[0].Line
		end := max(c.EndLine, start)
		tp := false
		for i, d := range defs {
			for _, rg := range d.ranges[file] {
				if sast.Overlaps(start, end, rg, window) {
					per[i].add(c.Verdict)
					tp = true
					break
				}
			}
		}
		if tp {
			r.TP.add(c.Verdict)
		} else {
			r.Unlabelled.add(c.Verdict)
		}
		r.Total.add(c.Verdict)
	}
	for i, d := range defs {
		p := per[i]
		r.Defects = append(r.Defects, DefectResult{ID: d.id, Findings: p, Lost: p.Total() > 0 && p.Drop == p.Total()})
	}
	return r, nil
}

// Text renders the report. The wording about "unlabelled" is part of the contract.
func (r *Report) Text() string {
	s := fmt.Sprintf("window %d\n", r.Window)
	line := func(n string, c Counts) {
		s += fmt.Sprintf("%-11s total %d: keep %d, drop %d, unsure %d, no verdict %d\n", n, c.Total(), c.Keep, c.Drop, c.Unsure, c.NoVerdict)
	}
	line("TP", r.TP)
	line("unlabelled", r.Unlabelled)
	line("all", r.Total)
	s += fmt.Sprintf("false negatives (TP dropped): %d of %d\n", r.TP.Drop, r.TP.Total())
	s += fmt.Sprintf("unlabelled dropped: %d of %d\n", r.Unlabelled.Drop, r.Unlabelled.Total())
	for _, d := range r.Defects {
		s += fmt.Sprintf("defect %s: %d findings (keep %d, drop %d, unsure %d), lost=%v\n", d.ID, d.Findings.Total(), d.Findings.Keep, d.Findings.Drop, d.Findings.Unsure, d.Lost)
	}
	s += "note: TP means the finding's lines overlap a planted defect range (same rule as `crbx-fz sast compare`).\n" +
		"unlabelled does NOT mean false positive: the finding may be a real defect nobody planted. A dropped TP is a false negative of the model;\n" +
		"a dropped unlabelled finding is not a correct drop until a human has checked it.\n"
	return s
}
