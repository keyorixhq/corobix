package run

import (
	"regexp"
	"strconv"
	"time"
)

// Progress is what a statistics line of go test -fuzz says, e.g.
//
//	fuzz: elapsed: 3s, execs: 1234 (411/sec), new interesting: 5 (total: 17)
type Progress struct {
	Elapsed        time.Duration // since fuzzing started (not the build), in whole seconds
	Execs          int64         // executions so far
	ExecsPerSec    int64         // rate since the previous line, not the average
	NewInteresting *int64        // nil when the line has no such part (a build without coverage)
}

// Lines about the baseline ("gathering baseline coverage") and minimizing have no execs and do not match.
var progressRe = regexp.MustCompile(`(?m)^fuzz: elapsed: ([0-9hms]+), execs: (\d+) \((\d+)/sec\)(?:, new interesting: (\d+))?`)

var seedFailureRe = regexp.MustCompile(`(?m)^failure while testing seed corpus entry: `)

// LastProgress reads the last statistics line of the output of a fuzz run; false when there is none.
//
// When a run stops right after a periodic line (-fuzztime a multiple of 3s), Go prints
// a closing line with the same time and count and a rate of 0, because no time has passed
// to run anything. The rate is then taken from the line before.
func LastProgress(out string) (Progress, bool) {
	var last Progress
	found := false
	for _, m := range progressRe.FindAllStringSubmatch(out, -1) {
		el, err := time.ParseDuration(m[1])
		if err != nil {
			continue
		}
		p := Progress{Elapsed: el}
		p.Execs, _ = strconv.ParseInt(m[2], 10, 64)
		p.ExecsPerSec, _ = strconv.ParseInt(m[3], 10, 64)
		if m[4] != "" {
			n, _ := strconv.ParseInt(m[4], 10, 64)
			p.NewInteresting = &n
		}
		if found && p.ExecsPerSec == 0 && p.Execs == last.Execs && p.Elapsed == last.Elapsed {
			p.ExecsPerSec = last.ExecsPerSec
		}
		last, found = p, true
	}
	return last, found
}

// SeedFailure reports a run that failed on one of its starting inputs, before any fuzzing.
func SeedFailure(out string) bool { return seedFailureRe.MatchString(out) }
