package health

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/keyorixhq/corobix/engine/target"
)

// slot is where one running changed copy fuzzes. With one job it is the harness directory of
// the target and its seed snapshot. With several, it is a private copy of that directory
// (name + "-j<slot>"): the failing input a copy saves, and the fuzz cache of the package
// path, then belong to that copy's slot alone.
type slot struct {
	t     target.Target
	seeds *corpus
	own   string // the private directory to remove at the end, "" for the shared one
}

func newSlot(root string, t target.Target, shared *corpus, private bool, n int) (*slot, error) {
	if !private {
		return &slot{t: t, seeds: shared}, nil
	}
	src := filepath.Join(root, t.HarnessDir)
	st := t
	st.HarnessDir = fmt.Sprintf("%s-j%d", t.HarnessDir, n)
	dst := filepath.Join(root, st.HarnessDir)
	if _, err := os.Lstat(dst); err == nil {
		return nil, fmt.Errorf("%s exists: remove it, --jobs needs it for a private copy of the harness", dst)
	}
	s := &slot{t: st, own: dst}
	if err := copyDir(src, dst); err != nil {
		return nil, errJoin(err, s.close())
	}
	c, err := snapshotCorpus(root, st)
	if err != nil {
		return nil, errJoin(err, s.close())
	}
	s.seeds = c
	return s, nil
}

func (s *slot) close() error {
	if s.own == "" {
		return nil
	}
	return os.RemoveAll(s.own)
}

func errJoin(a, b error) error {
	if b == nil {
		return a
	}
	return fmt.Errorf("%w (and removing the private copy failed: %v)", a, b)
}

// copyDir copies the regular files and directories under src; links and other files are
// left out.
func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		out := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(out, 0o755)
		case d.Type().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return os.WriteFile(out, b, 0o644)
		}
		return nil
	})
}
