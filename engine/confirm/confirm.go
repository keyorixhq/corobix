// Package confirm measures a kept input again, outside fuzzing, and judges
// whether its cost really grows faster than linearly.
//
// Why: the superlinear-cost check inside the fuzzer runs beside the fuzzing
// engine's own threads, on inputs of a few hundred bytes. It can fire on noise,
// and the saved input then passes a plain replay, so nothing in the finding says
// whether it is real. Here the generated harness repeats the input 1, 2, 4, ...
// times in a quiet process and prints the cost of each size (harness/confirm.go.txt);
// this package reads those lines and decides.
package confirm

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/target"
)

// Verdicts.
const (
	Confirmed    = "confirmed"     // cost grows about quadratically or worse over several doublings, and is large enough to matter
	NotConfirmed = "not-confirmed" // cost stays small, or growth stops or is linear
	Inconclusive = "inconclusive"  // some growth, but not enough points or not clear enough
	Failed       = "failed"        // the measurement itself did not run
)

// Thresholds. A doubling factor of 2 is linear work, 4 is quadratic.
const (
	minMeasurable   = 200 * time.Microsecond // below this the clock is too coarse to form a ratio
	minLargest      = 5 * time.Millisecond   // the largest measured cost must be at least this for "confirmed"
	tinyLargest     = 1 * time.Millisecond   // under this at the largest size: nothing to see
	confirmFactor   = 3.0
	notConfirmBelow = 2.5
	minRatios       = 3
)

// Point is the cost of the input repeated K times.
type Point struct {
	K     int    `json:"k"`
	Bytes int    `json:"bytes"`
	Cost  int64  `json:"cost_ns"`
	Alloc uint64 `json:"alloc"`
}

// Result is the measurement of one input and the verdict on it.
type Result struct {
	Target   string  `json:"target"`
	Input    string  `json:"input"`
	Len      int     `json:"len"`
	Clock    string  `json:"clock"` // cpu or wall
	Points   []Point `json:"points"`
	Note     string  `json:"note,omitempty"`
	Verdict  string  `json:"verdict"`
	Doubling float64 `json:"doubling,omitempty"` // median cost growth per doubling over the measurable range
	Reason   string  `json:"reason"`
}

// Judge decides from the points. It is the only place where the rule lives.
func Judge(pts []Point) (verdict string, doubling float64, reason string) {
	if len(pts) < 3 {
		return Inconclusive, 0, fmt.Sprintf("only %d size(s) measured", len(pts))
	}
	largest := pts[len(pts)-1]
	for _, p := range pts {
		if p.Cost > largest.Cost {
			largest = p
		}
	}
	if time.Duration(largest.Cost) < tinyLargest {
		return NotConfirmed, 0, fmt.Sprintf("the cost stays under %s up to %d bytes", tinyLargest, largest.Bytes)
	}
	var ratios []float64
	for i := 1; i < len(pts); i++ {
		if time.Duration(pts[i-1].Cost) >= minMeasurable && pts[i-1].Cost > 0 {
			ratios = append(ratios, float64(pts[i].Cost)/float64(pts[i-1].Cost))
		}
	}
	if len(ratios) == 0 {
		return Inconclusive, 0, "no pair of sizes is measurable"
	}
	// Judge on the last ratios: small sizes are dominated by fixed costs.
	use := ratios
	if len(use) > 4 {
		use = use[len(use)-4:]
	}
	s := append([]float64(nil), use...)
	sort.Float64s(s)
	med := s[len(s)/2]
	if len(s)%2 == 0 {
		med = (s[len(s)/2-1] + s[len(s)/2]) / 2
	}
	// Growth that has stopped at the largest sizes means the work is bounded
	// there, whatever it did at small sizes.
	if n := len(use); n >= 2 && use[n-1] < notConfirmBelow && use[n-2] < notConfirmBelow {
		return NotConfirmed, med, fmt.Sprintf("growth stops at the largest sizes (last two doublings x%.1f and x%.1f; linear is x2)", use[n-2], use[n-1])
	}
	switch {
	case med >= confirmFactor && len(use) >= minRatios && time.Duration(largest.Cost) >= minLargest:
		return Confirmed, med, fmt.Sprintf("cost grew x%.1f per doubling over %d doublings (linear would be x2, quadratic x4), largest %s at %d bytes", med, len(use), time.Duration(largest.Cost).Round(time.Microsecond), largest.Bytes)
	case med < notConfirmBelow:
		return NotConfirmed, med, fmt.Sprintf("cost grew only x%.1f per doubling (linear is x2)", med)
	}
	return Inconclusive, med, fmt.Sprintf("cost grew x%.1f per doubling over %d doublings; not clear enough", med, len(use))
}

// Parse reads the lines the generated confirmation test prints.
func Parse(output string) []Result {
	var out []Result
	sc := bufio.NewScanner(strings.NewReader(output))
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		l := sc.Text()
		i := strings.Index(l, "CRBXFZ-CONFIRM ")
		if i < 0 {
			continue
		}
		var r Result
		if err := json.Unmarshal([]byte(l[i+len("CRBXFZ-CONFIRM "):]), &r); err != nil {
			continue
		}
		r.Verdict, r.Doubling, r.Reason = Judge(r.Points)
		out = append(out, r)
	}
	return out
}

// Run measures the kept input (a file or a directory of files; "" means the
// harness's own testdata/fuzz directory) through the harness of t under root.
func Run(root string, t target.Target, input string) ([]Result, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	rel := "./" + filepath.ToSlash(t.HarnessDir)
	cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-run", "^"+harness.ConfirmName(t)+"$", "-v", rel)
	cmd.Dir = root
	cmd.Env = append(harness.GoEnv(), "CRBXFZ_CALL_TIMEOUT=60s", "CRBXFZ_HEAP_MIB=3072")
	if input != "" {
		abs, err := filepath.Abs(input)
		if err != nil {
			return nil, "", err
		}
		cmd.Env = append(cmd.Env, "CRBXFZ_INPUT="+abs)
	}
	b, err := cmd.CombinedOutput()
	out := string(b)
	res := Parse(out)
	if len(res) == 0 {
		msg := "the confirmation test printed no measurement"
		if err != nil {
			msg = err.Error()
		}
		return nil, out, fmt.Errorf("%s", msg)
	}
	return res, out, nil
}

// Overall is the verdict for a set of results: the strongest one wins, since a
// finding needs only one input that really shows the cost.
func Overall(rs []Result) (verdict string, doubling float64, reason string) {
	if len(rs) == 0 {
		return Failed, 0, "no measurement"
	}
	rank := map[string]int{Confirmed: 3, Inconclusive: 2, NotConfirmed: 1, Failed: 0}
	best := rs[0]
	for _, r := range rs[1:] {
		if rank[r.Verdict] > rank[best.Verdict] {
			best = r
		}
	}
	return best.Verdict, best.Doubling, best.Reason
}
