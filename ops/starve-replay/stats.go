package main

import "fmt"

// Bound is the zero-failure upper bound of the contract (rule of three).
type Bound struct {
	N          int     `json:"n"`
	Fails      int     `json:"fails"`
	Upper95    float64 `json:"upper_bound_95,omitempty"` // 3/n, only when fails == 0 and n > 0
	TargetRate float64 `json:"target_rate"`
	Reached    bool    `json:"reached"` // fails == 0 and 3/n <= target_rate
	Line       string  `json:"line"`
}

func computeBound(n, fails int, target float64) Bound {
	b := Bound{N: n, Fails: fails, TargetRate: target}
	switch {
	case n <= 0:
		b.Line = fmt.Sprintf("bound: n/a (n=0), target %.2f%% NOT reached", target*100)
	case fails > 0:
		b.Line = fmt.Sprintf("bound: n/a, %d/%d runs failed (rate %.3f%%); target %.2f%% bound applies to zero failures only", fails, n, 100*float64(fails)/float64(n), target*100)
	default:
		b.Upper95 = 3 / float64(n)
		b.Reached = b.Upper95 <= target
		y := "NOT reached"
		if b.Reached {
			y = "reached"
		}
		b.Line = fmt.Sprintf("bound: 0/%d failed, 3/n = %s (95%%, rule of three); %.2f%% target %s", n, pct(b.Upper95), target*100, y)
	}
	return b
}

// pct prints a bound; 3/n at or above 100% says nothing about the rate.
func pct(x float64) string {
	if x >= 1 {
		return "no information (>= 100%)"
	}
	return fmt.Sprintf("%.3f%%", x*100)
}
