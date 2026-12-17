package health

import (
	"errors"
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
	env   []string
	priv  string // private TMPDIR (and GOCACHE) parent, removed at the end
}

func newSlot(root string, t target.Target, shared *corpus, private bool, n int, cache bool) (*slot, error) {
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
	var err error
	if s.priv, s.env, err = privateEnv(cache); err != nil {
		return nil, errJoin(err, s.close())
	}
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
	var err error
	if s.priv != "" {
		err = os.RemoveAll(s.priv)
	}
	if s.own == "" {
		return err
	}
	return errors.Join(err, os.RemoveAll(s.own))
}

// PrivateEnv makes a directory holding a TMPDIR (and a GOCACHE when cache is set) for one
// concurrent unit; the first value is the directory to remove, the second the environment.
func PrivateEnv(cache bool) (string, []string, error) { return privateEnv(cache) }

func privateEnv(cache bool) (string, []string, error) {
	d, err := os.MkdirTemp("", "crbxfz-unit-")
	if err != nil {
		return "", nil, err
	}
	env := []string{"TMPDIR=" + filepath.Join(d, "tmp")}
	dirs := []string{filepath.Join(d, "tmp")}
	if cache {
		env = append(env, "GOCACHE="+filepath.Join(d, "gocache"))
		dirs = append(dirs, filepath.Join(d, "gocache"))
	}
	for _, x := range dirs {
		if err := os.MkdirAll(x, 0o700); err != nil {
			os.RemoveAll(d)
			return "", nil, err
		}
	}
	return d, env, nil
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
