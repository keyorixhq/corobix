package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// Methods, in column order.
var Methods = []string{"sast", "sast+llm", "fuzz", "review"}

// Row is one defect with one cell per method.
type Row struct {
	ID    string            `json:"id"`
	Loc   string            `json:"file_line,omitempty"`
	Cells map[string]string `json:"cells"`
}

// Total is the per-method count; Rate is found over the defects the method ran on.
type Total struct {
	Method                                 string `json:"method"`
	Supplied                               bool   `json:"supplied"`
	Found, Missed, Dropped, Unsure, NotRun int
	N                                      int     `json:"n"`
	Rate                                   Rate    `json:"-"`
	RateText                               string  `json:"rate"`
	Lo                                     float64 `json:"ci_lo"`
	Hi                                     float64 `json:"ci_hi"`
}

// Pair is the paired exact test of two methods on the defects both ran on.
type Pair struct {
	A, B  string
	Both  int     `json:"n_both"`
	OnlyA int     `json:"only_a_found"` // discordant: A found, B did not
	OnlyB int     `json:"only_b_found"`
	P     float64 `json:"p_exact"`
}

// Overlap counts defects by the number of methods that found them.
type Overlap struct {
	Methods []string    `json:"methods"`
	ByCount map[int]int `json:"by_count"`
}

// Table is the whole result.
type Table struct {
	Rows     []Row     `json:"rows"`
	Totals   []Total   `json:"totals"`
	Overlaps []Overlap `json:"overlaps"`
	Pairs    []Pair    `json:"pairs"`
	OnlyFuzz []string  `json:"only_fuzz"`
	OnlySast []string  `json:"only_sast"`
	LLMLost  []string  `json:"dropped_by_llm"`
	Window   string    `json:"-"`
}

// Build joins the per-method maps (nil = method not supplied) onto the defect list.
// A map entry for an id that is not in the defect list is an error: it means
// the inputs belong to another defect set.
func Build(ds []Defect, in map[string]map[string]string) (*Table, error) {
	known := map[string]bool{}
	for _, d := range ds {
		known[d.ID] = true
	}
	for m, cells := range in {
		for id := range cells {
			if !known[id] {
				return nil, fmt.Errorf("%s input names defect %s which is not in the defect list", m, id)
			}
		}
	}
	t := &Table{}
	for _, d := range ds {
		r := Row{ID: d.ID, Loc: d.Loc, Cells: map[string]string{}}
		for _, m := range Methods {
			c := NotRun
			if v, ok := in[m][d.ID]; ok {
				c = v
			}
			r.Cells[m] = c
		}
		t.Rows = append(t.Rows, r)
	}
	for _, m := range Methods {
		tot := Total{Method: m, Supplied: in[m] != nil}
		for _, r := range t.Rows {
			switch r.Cells[m] {
			case Found:
				tot.Found++
			case Missed:
				tot.Missed++
			case Dropped:
				tot.Dropped++
			case Unsure:
				tot.Unsure++
			default:
				tot.NotRun++
			}
		}
		// n excludes not-run; a drop and an unsure are runs that did not find it.
		tot.N = len(t.Rows) - tot.NotRun
		tot.Rate = NewRate(tot.Found, tot.N)
		tot.RateText, tot.Lo, tot.Hi = tot.Rate.String(), round6(tot.Rate.Lo), round6(tot.Rate.Hi)
		t.Totals = append(t.Totals, tot)
	}
	t.pairs()
	t.overlaps()
	for _, r := range t.Rows {
		c := r.Cells
		if c["fuzz"] == Found && c["sast"] == Missed && c["review"] != Found {
			t.OnlyFuzz = append(t.OnlyFuzz, r.ID)
		}
		if c["sast"] == Found && c["fuzz"] == Missed && c["review"] != Found {
			t.OnlySast = append(t.OnlySast, r.ID)
		}
		if c["sast+llm"] == Dropped {
			t.LLMLost = append(t.LLMLost, r.ID)
		}
	}
	return t, nil
}

func (t *Table) pairs() {
	for i, a := range Methods {
		for _, b := range Methods[i+1:] {
			p := Pair{A: a, B: b}
			for _, r := range t.Rows {
				ca, cb := r.Cells[a], r.Cells[b]
				if ca == NotRun || cb == NotRun {
					continue
				}
				p.Both++
				if ca == Found && cb != Found {
					p.OnlyA++
				}
				if cb == Found && ca != Found {
					p.OnlyB++
				}
			}
			p.P = McNemarExact(p.OnlyA, p.OnlyB)
			t.Pairs = append(t.Pairs, p)
		}
	}
}

// overlaps: sast+llm is sast filtered by the model, so it is never counted
// together with sast; a second histogram swaps it in.
func (t *Table) overlaps() {
	supplied := map[string]bool{}
	for _, tot := range t.Totals {
		supplied[tot.Method] = tot.Supplied
	}
	for _, set := range [][]string{{"sast", "fuzz", "review"}, {"sast+llm", "fuzz", "review"}} {
		var ms []string
		for _, m := range set {
			if supplied[m] {
				ms = append(ms, m)
			}
		}
		if len(ms) == 0 || (set[0] == "sast+llm" && !supplied["sast+llm"]) {
			continue
		}
		o := Overlap{Methods: ms, ByCount: map[int]int{}}
		for _, r := range t.Rows {
			n := 0
			for _, m := range ms {
				if r.Cells[m] == Found {
					n++
				}
			}
			o.ByCount[n]++
		}
		t.Overlaps = append(t.Overlaps, o)
	}
}

// Markdown renders the table. Every percentage comes from Rate.String.
func (t *Table) Markdown() string {
	var b strings.Builder
	b.WriteString("# Defect comparison\n\n")
	b.WriteString("| defect | file:line | " + strings.Join(Methods, " | ") + " |\n|---|---|" + strings.Repeat("---|", len(Methods)) + "\n")
	for _, r := range t.Rows {
		fmt.Fprintf(&b, "| %s | %s |", r.ID, r.Loc)
		for _, m := range Methods {
			fmt.Fprintf(&b, " %s |", r.Cells[m])
		}
		b.WriteString("\n")
	}
	b.WriteString("\n## Totals per method\n\n| method | found | missed | dropped-by-llm | unsure | not-run | found / n run |\n|---|---|---|---|---|---|---|\n")
	for _, x := range t.Totals {
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %s |\n", x.Method, x.Found, x.Missed, x.Dropped, x.Unsure, x.NotRun, x.Rate)
	}
	b.WriteString("\nn = defects the method ran on (not-run excluded). A defect the model dropped or marked unsure counts in n and not as found.\n")
	b.WriteString("\n## Overlap (defects by number of methods that found them)\n\n")
	for _, o := range t.Overlaps {
		var parts []string
		for k := 0; k <= len(o.Methods); k++ {
			parts = append(parts, fmt.Sprintf("%d method(s): %d", k, o.ByCount[k]))
		}
		fmt.Fprintf(&b, "- over {%s} (of %d defects): %s\n", strings.Join(o.Methods, ", "), len(t.Rows), strings.Join(parts, "; "))
	}
	fmt.Fprintf(&b, "\n- found only by fuzzing (sast missed, review not found): %s\n", list(t.OnlyFuzz))
	fmt.Fprintf(&b, "- found only by SAST (fuzz missed, review not found): %s\n", list(t.OnlySast))
	fmt.Fprintf(&b, "- found by SAST and dropped by the model (false negatives of the LLM layer, not SAST misses): %s\n", list(t.LLMLost))
	b.WriteString("\n## Paired exact tests (McNemar exact / sign test on discordant pairs)\n\n| A | B | n both ran | only A found | only B found | p (two-sided) |\n|---|---|---|---|---|---|\n")
	for _, p := range t.Pairs {
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %.4f |\n", p.A, p.B, p.Both, p.OnlyA, p.OnlyB, p.P)
	}
	b.WriteString("\nNo method is called better than another here. A difference is only worth mentioning when its p is shown beside it and small; with a few dozen defects the test has little power, so a large p is not evidence of equality.\n")
	b.WriteString(`
## Rules

- not-run is never counted as missed: it is left out of n. A defect missing from an input file is not-run.
- plant words: killed-by-seeds and killed-by-fuzz are found; survived and known-blind are missed; harness-error, skip, control-failed, wrong-marker, or a failed control are not-run.
- dropped-by-llm: SAST saw the defect and every finding on it was dropped by the model: a false negative of the LLM layer, shown apart from a SAST miss. unsure: no kept finding, at least one unsure; also review "partial". Neither is found.
- sast = line overlap of a finding with the defect's changed lines, not proof the finding is about the defect.
- Unlabelled SAST findings (overlapping no planted defect) are not false positives and are not used here.
- Intervals are exact Clopper-Pearson 95%; every rate is printed with its k/n.
`)
	return b.String()
}

func list(ids []string) string {
	if len(ids) == 0 {
		return "none"
	}
	s := append([]string(nil), ids...)
	sort.Strings(s)
	return strings.Join(s, ", ")
}

// round6 rounds an interval bound to 6 decimals so the JSON does not depend on
// the last bit of the bisection (it differs between amd64 and arm64).
func round6(x float64) float64 { return math.Round(x*1e6) / 1e6 }
