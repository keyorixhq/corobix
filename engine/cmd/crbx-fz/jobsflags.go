package main

import (
	"flag"
	"fmt"
	"io"
	"runtime"

	"github.com/keyorixhq/corobix/engine/jobs"
)

// jobsFlags are --jobs and --parallel, shared by health and quick.
type jobsFlags struct {
	jobs, parallel *int
	privateCache   *bool
}

func addJobsFlags(fs *flag.FlagSet) jobsFlags {
	return jobsFlags{
		jobs:         fs.Int("jobs", 1, "run up to this many units (changed copies of health, targets of quick) at the same time, 1..16; -parallel of each is derived so that jobs x parallel does not exceed the CPUs"),
		privateCache: fs.Bool("private-cache", false, "with --jobs > 1: give every running unit its own GOCACHE (own build and fuzz cache; cold, so slower); every unit has its own TMPDIR either way"),
		parallel:     fs.Int("parallel", 0, "-parallel of every fuzz process (default 2 with --jobs 1, else CPUs / jobs); a value given here wins, with a warning when jobs x parallel exceeds the CPUs"),
	}
}

// resolve checks the values and says what -parallel each fuzz process gets. ok is false
// after an error was printed.
func (j jobsFlags) resolve(name string, stderr io.Writer) (n, parallel int, ok bool) {
	if err := jobs.Validate(*j.jobs); err != nil {
		fmt.Fprintf(stderr, "crbx-fz %s: %v\n", name, err)
		return 0, 0, false
	}
	if *j.parallel < 0 {
		fmt.Fprintf(stderr, "crbx-fz %s: --parallel %d: must not be negative\n", name, *j.parallel)
		return 0, 0, false
	}
	p, warn := jobs.Parallel(*j.jobs, runtime.NumCPU(), *j.parallel)
	if warn != "" {
		fmt.Fprintf(stderr, "crbx-fz %s: warning: %s\n", name, warn)
	}
	if *j.jobs == 1 && *j.parallel == 0 {
		p = 0 // today's behaviour: the run package's own default
	}
	return *j.jobs, p, true
}
