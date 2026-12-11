package run

import (
	"testing"
	"time"
)

// Recorded from go1.27.4 on a toy target (-parallel 2, -fuzzminimizetime 0s).
const (
	outPassed = `fuzz: elapsed: 0s, gathering baseline coverage: 0/1 completed
fuzz: elapsed: 0s, gathering baseline coverage: 1/1 completed, now fuzzing with 2 workers
fuzz: elapsed: 3s, execs: 206871 (68936/sec), new interesting: 2 (total: 3)
fuzz: elapsed: 6s, execs: 425075 (72753/sec), new interesting: 2 (total: 3)
fuzz: elapsed: 7s, execs: 502148 (73546/sec), new interesting: 2 (total: 3)
PASS
ok  	toy	7.051s
`
	outClosingRepeat = `fuzz: elapsed: 3s, execs: 200635 (66872/sec), new interesting: 0 (total: 3)
fuzz: elapsed: 6s, execs: 408379 (69234/sec), new interesting: 0 (total: 3)
fuzz: elapsed: 6s, execs: 408379 (0/sec), new interesting: 0 (total: 3)
PASS
`
	outFailed = `fuzz: elapsed: 0s, gathering baseline coverage: 1/1 completed, now fuzzing with 2 workers
fuzz: elapsed: 0s, execs: 7361 (35566/sec), new interesting: 2 (total: 3)
--- FAIL: FuzzFail (0.21s)
FAIL
`
	outSeed = `fuzz: elapsed: 0s, gathering baseline coverage: 0/1 completed
failure while testing seed corpus entry: FuzzSeed/seed#0
fuzz: elapsed: 0s, gathering baseline coverage: 0/1 completed
--- FAIL: FuzzSeed (0.00s)
FAIL
`
)

func TestLastProgress(t *testing.T) {
	two, zero := int64(2), int64(0)
	cases := []struct {
		name, out string
		ok        bool
		want      Progress
	}{
		{"passed", outPassed, true, Progress{7 * time.Second, 502148, 73546, &two}},
		{"closing line repeats the tick with 0/sec", outClosingRepeat, true, Progress{6 * time.Second, 408379, 69234, &zero}},
		{"failed", outFailed, true, Progress{0, 7361, 35566, &two}},
		{"no new interesting part", "fuzz: elapsed: 3s, execs: 1234 (411/sec)\n", true, Progress{3 * time.Second, 1234, 411, nil}},
		{"minutes", "fuzz: elapsed: 15m3s, execs: 9 (1/sec)\n", true, Progress{15*time.Minute + 3*time.Second, 9, 1, nil}},
		{"a stalled target stays at 0", "fuzz: elapsed: 3s, execs: 9 (3/sec)\nfuzz: elapsed: 6s, execs: 9 (0/sec)\n", true, Progress{6 * time.Second, 9, 0, nil}},
		{"seed phase", outSeed, false, Progress{}},
		{"indented text of a failure message", "    fuzz: elapsed: 3s, execs: 1234 (411/sec)\n", false, Progress{}},
	}
	for _, c := range cases {
		got, ok := LastProgress(c.out)
		if ok != c.ok || got.Elapsed != c.want.Elapsed || got.Execs != c.want.Execs || got.ExecsPerSec != c.want.ExecsPerSec {
			t.Errorf("%s: got %+v %v, want %+v %v", c.name, got, ok, c.want, c.ok)
		}
		if (got.NewInteresting == nil) != (c.want.NewInteresting == nil) || got.NewInteresting != nil && *got.NewInteresting != *c.want.NewInteresting {
			t.Errorf("%s: new interesting differs", c.name)
		}
	}
}

func TestSeedFailure(t *testing.T) {
	if !SeedFailure(outSeed) {
		t.Error("seed failure not seen")
	}
	if SeedFailure(outFailed) || SeedFailure(outPassed) {
		t.Error("a run that fuzzed is called a seed failure")
	}
}
