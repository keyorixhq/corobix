package health

import (
	"fmt"
	"os"
	"path"
	"path/filepath"

	"golang.org/x/tools/cover"

	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
)

// Reach of a surviving copy: did the seeds of the harness execute the changed place?
const (
	Reached      = "reached"     // the seeds run it and nothing failed: the oracle did not see the change
	NotReached   = "not-reached" // no seed runs it (the fuzzer may still have)
	ReachUnknown = "unknown"     // coverage could not say
)

// coverage is what the seeds of a harness execute in the package of the target.
type coverage struct {
	// blocks is keyed by file base name: the profile names files by import path, and
	// all of them are in one package.
	blocks map[string][]cover.ProfileBlock
	err    error // why nothing could be measured; every reach is then unknown
}

// measureReach runs the seeds of t on the unchanged code with coverage of the package
// that holds file. The target file and the callees --callees changes are all in it.
// It must run before any changed copy: a copy that is caught leaves its failing input
// in testdata/fuzz, which would then count as a seed.
func measureReach(root string, t target.Target, file, tmp string) coverage {
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	pkg, err := filepath.Rel(root, filepath.Dir(file))
	if err != nil {
		return coverage{err: err}
	}
	profile := filepath.Join(tmp, "seeds.cover")
	if err := fzrun.CoverSeeds(root, t, pkg, profile); err != nil {
		return coverage{err: err}
	}
	if _, err := os.Stat(profile); err != nil {
		return coverage{err: fmt.Errorf("the coverage run wrote no profile")}
	}
	ps, err := cover.ParseProfiles(profile)
	if err != nil {
		return coverage{err: err}
	}
	c := coverage{blocks: map[string][]cover.ProfileBlock{}}
	for _, p := range ps {
		c.blocks[path.Base(p.FileName)] = p.Blocks
	}
	return c
}

// at says whether the position (1-based line and byte column) of file was executed.
// The column matters: one line can hold a condition that ran and a body that did not.
// A position in no block is unknown, not not-reached: go's coverage has no block for
// the expressions of a case clause, for one.
func (c coverage) at(file string, line, col int) string {
	res := ReachUnknown
	for _, b := range c.blocks[filepath.Base(file)] {
		if before(line, col, b.StartLine, b.StartCol) || !before(line, col, b.EndLine, b.EndCol) {
			continue
		}
		if b.Count > 0 {
			return Reached
		}
		res = NotReached
	}
	return res
}

func before(l1, c1, l2, c2 int) bool { return l1 < l2 || (l1 == l2 && c1 < c2) }

// labelReach sets Reach on every survivor of rep and counts them. file is the target
// file, used for the copies that are not in a callee.
func labelReach(rep *Report, c coverage, file string) {
	rep.SurvivedReached, rep.SurvivedNotReached, rep.SurvivedReachUnknown = 0, 0, 0
	if c.err != nil {
		rep.ReachError = c.err.Error()
	}
	for i := range rep.Results {
		o := &rep.Results[i]
		if o.Verdict != Survived {
			continue
		}
		f := file
		if o.File != "" {
			f = o.File
		}
		o.Reach = c.at(f, o.Line, o.col)
		switch o.Reach {
		case Reached:
			rep.SurvivedReached++
		case NotReached:
			rep.SurvivedNotReached++
		default:
			rep.SurvivedReachUnknown++
		}
	}
}
