package confirm

import (
	"strings"
	"testing"
	"time"
)

func pts(costs ...time.Duration) []Point {
	var out []Point
	k := 1
	for _, c := range costs {
		out = append(out, Point{K: k, Bytes: 40 * k, Cost: int64(c)})
		k *= 2
	}
	return out
}

func TestJudge(t *testing.T) {
	us, ms := time.Microsecond, time.Millisecond
	cases := []struct {
		name string
		in   []Point
		want string
	}{
		// numbers measured by hand on the fixed x/net tree (B08): quadratic
		{"quadratic", pts(78*us, 230*us, 808*us, 3030*us, 12296*us, 48845*us), Confirmed},
		// x/net v0.63.0: the same input stops growing
		{"plateau", pts(92*us, 241*us, 883*us, 3032*us, 4865*us, 4873*us), NotConfirmed},
		{"linear", pts(100*us, 200*us, 400*us, 800*us, 1600*us, 3200*us, 6400*us), NotConfirmed},
		{"tiny", pts(2*us, 3*us, 5*us, 9*us), NotConfirmed},
		{"too few", pts(1*ms, 4*ms), Inconclusive},
		{"quadratic but small", pts(100*us, 300*us, 900*us), NotConfirmed}, // largest under 1 ms
	}
	for _, c := range cases {
		got, f, why := Judge(c.in)
		if got != c.want {
			t.Errorf("%s: got %s (x%.2f, %s), want %s", c.name, got, f, why, c.want)
		}
	}
}

func TestParseAndOverall(t *testing.T) {
	out := `=== RUN   TestCrbxConfirm_Parse
CRBXFZ-CONFIRM {"target":"html.Parse","input":"a","len":12,"clock":"cpu","points":[{"k":1,"bytes":12,"cost_ns":1000,"alloc":1},{"k":2,"bytes":24,"cost_ns":2000,"alloc":1}]}
CRBXFZ-CONFIRM {"target":"html.Parse","input":"b","len":12,"clock":"cpu","points":[{"k":1,"bytes":12,"cost_ns":300000,"alloc":1},{"k":2,"bytes":24,"cost_ns":1200000,"alloc":1},{"k":4,"bytes":48,"cost_ns":4800000,"alloc":1},{"k":8,"bytes":96,"cost_ns":19200000,"alloc":1},{"k":16,"bytes":192,"cost_ns":76800000,"alloc":1}]}
--- PASS: TestCrbxConfirm_Parse (0.50s)
`
	rs := Parse(out)
	if len(rs) != 2 {
		t.Fatalf("got %d results", len(rs))
	}
	if rs[0].Verdict != Inconclusive || rs[1].Verdict != Confirmed {
		t.Errorf("verdicts %s, %s", rs[0].Verdict, rs[1].Verdict)
	}
	v, f, why := Overall(rs)
	if v != Confirmed || f < 3.9 || !strings.Contains(why, "per doubling") {
		t.Errorf("overall %s x%.2f %q", v, f, why)
	}
	if v, _, _ := Overall(nil); v != Failed {
		t.Errorf("empty overall = %s", v)
	}
}
