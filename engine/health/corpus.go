package health

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/keyorixhq/corobix/engine/target"
)

// corpus remembers what the seed directory of one harness held before the changed copies
// ran. When a copy is caught, go writes the failing input to
// <harness dir>/testdata/fuzz/<FuzzFunc>/, where every later run takes it as a seed: a later
// copy could then be "caught" by an input an earlier one produced, and a harness a person
// wrote would be left with files in it.
type corpus struct {
	dir string          // the seed directory of the fuzz function
	had map[string]bool // names in dir at the snapshot; they are never removed
	// made lists dir and the parents of it (up to testdata) that did not exist at the
	// snapshot, deepest first.
	made []string
}

// snapshotCorpus lists the seed directory of t. If it cannot be listed the error is
// returned: without the list nothing can safely be removed.
func snapshotCorpus(root string, t target.Target) (*corpus, error) {
	testdata := filepath.Join(root, t.HarnessDir, "testdata")
	c := &corpus{dir: filepath.Join(testdata, "fuzz", t.FuzzFunc), had: map[string]bool{}}
	for _, d := range []string{c.dir, filepath.Dir(c.dir), testdata} {
		switch _, err := os.Lstat(d); {
		case errors.Is(err, fs.ErrNotExist):
			c.made = append(c.made, d)
		case err != nil:
			return nil, fmt.Errorf("listing the seeds of the harness: %w", err)
		}
	}
	es, err := os.ReadDir(c.dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("listing the seeds of the harness: %w", err)
	}
	for _, e := range es {
		c.had[e.Name()] = true
	}
	return c, nil
}

// restore removes the files that appeared in the seed directory since the snapshot, then
// the directories that did not exist then and are empty now. Anything else is left alone:
// what was there before, new directories, and files elsewhere under testdata. It can be
// called any number of times.
func (c *corpus) restore() error {
	es, err := os.ReadDir(c.dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("removing the failing inputs of changed copies: %w", err)
	}
	var errs []error
	for _, e := range es {
		if c.had[e.Name()] || !e.Type().IsRegular() {
			continue
		}
		if err := os.Remove(filepath.Join(c.dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	for _, d := range c.made {
		// os.Remove refuses a directory that is not empty; that one stays, on purpose.
		_ = os.Remove(d)
	}
	if len(errs) > 0 {
		return fmt.Errorf("removing the failing inputs of changed copies: %w", errors.Join(errs...))
	}
	return nil
}
