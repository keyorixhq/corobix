package health

import "sort"

// Selection says how the copies of a run were picked when --operators or --callee-depth
// is given (Report.Selection; absent otherwise, where the copies are spread over the
// list as they always were).
type Selection struct {
	Order     string   `json:"order"`
	Operators []string `json:"operators"`
	Pool      int      `json:"pool"`       // copies found before --max
	Max       int      `json:"max"`        // 0 = no cap
	Selected  int      `json:"selected"`   // copies kept
	CutByMax  int      `json:"cut_by_max"` // pool - selected
}

const selectionOrder = "target function first, then callees by depth, then file and source position (line, column), then operator; --max keeps the first N"

// Select orders ms as selectionOrder says and keeps the first max (0 = all). The order
// does not depend on how many callee levels were followed, so the copies a run at one
// depth keeps are a prefix of what a deeper run keeps when the cap is not reached by the
// deeper levels, and a max at or above the pool keeps every copy.
func Select(ms []Mutant, max int, ops []string) ([]Mutant, *Selection) {
	out := append([]Mutant(nil), ms...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.level != b.level {
			return a.level < b.level
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.col != b.col {
			return a.col < b.col
		}
		return opRank(a.Operator) < opRank(b.Operator)
	})
	sel := &Selection{Order: selectionOrder, Operators: append([]string(nil), ops...), Pool: len(out), Max: max}
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	sel.Selected, sel.CutByMax = len(out), sel.Pool-len(out)
	return out, sel
}
