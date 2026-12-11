package plant

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Defect is one row of defects.tsv.
//
// The optional columns marker (text a failing seeds run must print, seeds.go),
// heavy (1), requires (comma separated names) and known_blind (free text)
// carry the oracle-health rules (skip.go).
type Defect struct {
	ID, Target, Lib, Difficulty string
	Marker                      string // " || " separates parts that must all be printed

	Heavy      bool     // skipped unless Options.Heavy
	Requires   []string // requirement names; each needs an Options.RequireEnv entry whose variable is set
	KnownBlind string   // non-empty: a known blind spot, the text says which

	// Entry fields, set by FromEntries: such a defect runs "go test Pkg -run
	// Run" in the tree itself (no harness directory) with a control of its own.
	Entry       bool
	Pkg, Run    string
	ModuleDir   string        // relative to the tree root
	Timeout     time.Duration // go test -timeout
	Patches     []string      // absolute paths, applied in order with patch -p1
	ReplayDir   string        // absolute; its files are copied to <ModuleDir>/<Pkg>/testdata/fuzz/<Target>
	Unsupported string        // why the engine cannot run it (then it is skipped)
}

var safeName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// readDefects reads a tab-separated file whose header names at least the
// columns id, target, lib and difficulty; other columns are ignored.
func readDefects(path string) ([]Defect, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	col := map[string]int{}
	for i, h := range strings.Split(lines[0], "\t") {
		col[h] = i
	}
	for _, need := range []string{"id", "target", "lib", "difficulty"} {
		if _, ok := col[need]; !ok {
			return nil, fmt.Errorf("%s: the header has no %q column", path, need)
		}
	}
	var out []Defect
	seen := map[string]bool{}
	for n, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\t")
		get := func(name string) string {
			if i, ok := col[name]; ok && i < len(f) {
				return f[i]
			}
			return ""
		}
		d := Defect{ID: get("id"), Target: get("target"), Lib: get("lib"), Difficulty: get("difficulty"), Marker: get("marker"), KnownBlind: get("known_blind")}
		d.Heavy = get("heavy") == "1"
		for _, q := range strings.Split(get("requires"), ",") {
			if q = strings.TrimSpace(q); q != "" {
				d.Requires = append(d.Requires, q)
			}
		}
		// The id names the patch file, the logs and the working copy.
		if !safeName.MatchString(d.ID) {
			return nil, fmt.Errorf("%s line %d: id %q is not a plain name", path, n+2, d.ID)
		}
		if seen[d.ID] {
			return nil, fmt.Errorf("%s line %d: id %q appears twice", path, n+2, d.ID)
		}
		seen[d.ID] = true
		out = append(out, d)
	}
	return out, nil
}

// resolveDir returns the absolute, symlink-free path of an existing directory.
func resolveDir(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", fmt.Errorf("%s is not a directory", p)
	}
	return abs, nil
}

// makeOut creates the result directory with logs/ and w/. It refuses one that
// exists, and one inside a directory that is copied from.
func makeOut(out string, sources ...string) (string, error) {
	if out == "" {
		out = "plant-" + time.Now().Format("20060102-150405")
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(abs); err == nil {
		return "", fmt.Errorf("--out %s exists, refusing to overwrite", out)
	}
	parent, base := filepath.Dir(abs), filepath.Base(abs)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", err
	}
	if parent, err = filepath.EvalSymlinks(parent); err != nil {
		return "", err
	}
	abs = filepath.Join(parent, base)
	for _, s := range sources {
		if rel, err := filepath.Rel(s, abs); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("--out %s is inside %s", out, s)
		}
	}
	if err := os.Mkdir(abs, 0o700); err != nil {
		return "", err
	}
	for _, d := range []string{"logs", "w"} {
		if err := os.Mkdir(filepath.Join(abs, d), 0o700); err != nil {
			return "", err
		}
	}
	return abs, nil
}

// copyTree copies the directory src to dst, writable (a module cache tree is
// read-only). Symlinks are recreated when links is true and refused otherwise:
// a link in an untrusted harness could pull any file into the build. The error
// names no file content.
func copyTree(src, dst string, links bool) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return os.MkdirAll(to, info.Mode().Perm()|0o700)
		case info.Mode()&fs.ModeSymlink != 0 && links:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(target, to)
		case !info.Mode().IsRegular():
			return fmt.Errorf("%q is not a regular file", rel)
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm()|0o200)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
}
