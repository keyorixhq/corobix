package gomailwave1

import (
	"math/rand"
	"os"
	"sort"
	"testing"
	"time"
)

// TestDiagSessionDurations is a throughput diagnostic, skipped unless
// WAVE1_DIAG=1. It runs pseudo-random scripts through runSession and reports
// how many sessions ended on a timeout rather than a definite event, grouped
// by mode and the last command the stub saw.
func TestDiagSessionDurations(t *testing.T) {
	if os.Getenv("WAVE1_DIAG") != "1" {
		t.Skip("diagnostic; set WAVE1_DIAG=1")
	}
	rng := rand.New(rand.NewSource(1))
	var durs []time.Duration
	slow := map[string]int{}
	for i := 0; i < 2000; i++ {
		b := make([]byte, rng.Intn(64))
		rng.Read(b)
		mode := rng.Intn(modeCount)
		ext := uint16(rng.Intn(1 << 15))
		st := &stub{sc: &script{data: b}}
		t0 := time.Now()
		if _, err := runSessionWith(st, mode, ext); err != nil {
			t.Fatal(err)
		}
		d := time.Since(t0)
		durs = append(durs, d)
		if d > sessionTimeout/2 {
			key := st.lastVerb + "/mode" + string(rune('0'+mode))
			if st.lastVerb == "" {
				key = "no-command/greeting=" + st.greetKind
			}
			slow[key]++
		}
	}
	sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
	t.Logf("p50=%v p90=%v p99=%v max=%v", durs[len(durs)/2], durs[len(durs)*9/10], durs[len(durs)*99/100], durs[len(durs)-1])
	t.Logf("slow (> %v) by last verb/mode: %v", sessionTimeout/2, slow)
}
