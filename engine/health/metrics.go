package health

import (
	"encoding/json"
	"math"
	"slices"
	"time"

	fzrun "github.com/keyorixhq/corobix/engine/run"
)

const noteNoResources = "CPU time and memory are measured on Linux only; those fields are absent."

// Metrics says how the run against one changed copy went. A field is absent when
// the run did not say: a copy that did not build or failed on a seed never printed
// an execution count.
type Metrics struct {
	Execs          *int64 `json:"execs,omitempty"`           // executions, from the last progress line
	ExecsPerSec    *int64 `json:"execs_per_sec,omitempty"`   // rate of the last progress interval, not the average
	NewInteresting *int64 `json:"new_interesting,omitempty"` // inputs that added coverage
	// Elapsed is the time to kill, set for killed copies only.
	Elapsed *KillTime `json:"elapsed_s,omitempty"`
	// WallS is the time in go test for this copy: build and fuzzing, a second try included.
	WallS        float64  `json:"wall_s,omitempty"`
	CPUS         *float64 `json:"cpu_s,omitempty"`          // with Options.Resources, Linux only
	PeakRSSBytes *int64   `json:"peak_rss_bytes,omitempty"` // with Options.Resources, Linux only
}

// KillTime is how long fuzzing ran until the failure was reported, in whole seconds
// as Go prints them, or the seed phase. In JSON it is a number or the string "seed".
type KillTime struct {
	Seed    bool // the harness failed on a starting input, before any fuzzing
	Seconds float64
}

// MarshalJSON writes the number of seconds, or "seed".
func (k KillTime) MarshalJSON() ([]byte, error) {
	if k.Seed {
		return []byte(`"seed"`), nil
	}
	return json.Marshal(k.Seconds)
}

// Totals sums up the changed copies of a run.
type Totals struct {
	// WallS is the whole health run: the control, coverage and every copy.
	WallS float64 `json:"wall_s"`
	// CPUS is summed over the changed copies (not the control or coverage run).
	CPUS *float64 `json:"cpu_s,omitempty"`
	// Median and minimum over the copies that printed a rate.
	MedianExecsPerSec *float64 `json:"median_execs_per_sec,omitempty"`
	MinExecsPerSec    *int64   `json:"min_execs_per_sec,omitempty"`
}

// metricsOf reads the metrics of one copy from its fuzz run.
func metricsOf(o fzrun.Outcome, verdict string) Metrics {
	m := Metrics{WallS: round(o.Wall.Seconds())}
	p, ok := fzrun.LastProgress(o.Output)
	seed := fzrun.SeedFailure(o.Output)
	if ok {
		m.Execs, m.ExecsPerSec, m.NewInteresting = &p.Execs, &p.ExecsPerSec, p.NewInteresting
	}
	if verdict == Killed {
		switch {
		case seed:
			m.Elapsed = &KillTime{Seed: true}
		case ok:
			m.Elapsed = &KillTime{Seconds: p.Elapsed.Seconds()}
		}
	}
	if o.Usage != nil {
		cpu := round(o.Usage.CPUSeconds)
		m.CPUS = &cpu
		if o.Usage.PeakRSSBytes > 0 {
			rss := o.Usage.PeakRSSBytes
			m.PeakRSSBytes = &rss
		}
	}
	return m
}

func totalsOf(results []Outcome, wall time.Duration) *Totals {
	t := &Totals{WallS: round(wall.Seconds())}
	var rates []int64
	var cpu float64
	haveCPU := false
	for _, r := range results {
		if r.ExecsPerSec != nil {
			rates = append(rates, *r.ExecsPerSec)
		}
		if r.CPUS != nil {
			cpu, haveCPU = cpu+*r.CPUS, true
		}
	}
	if haveCPU {
		cpu = round(cpu)
		t.CPUS = &cpu
	}
	if n := len(rates); n > 0 {
		slices.Sort(rates)
		median := float64(rates[(n-1)/2]+rates[n/2]) / 2
		t.MedianExecsPerSec, t.MinExecsPerSec = &median, &rates[0]
	}
	return t
}

// round keeps two decimals: more is noise in a report.
func round(s float64) float64 { return math.Round(s*100) / 100 }
