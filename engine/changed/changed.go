// Package changed narrows the fuzz targets to the code a change touched, so a
// pull-request run costs minutes: only functions whose package has a changed
// non-test Go file are fuzzed.
package changed

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/keyorixhq/corobix/engine/target"
)

// Files lists the Go files that differ between ref and the working tree
// (committed and uncommitted changes), as absolute paths. Deleted files are
// left out: there is nothing to fuzz in them.
func Files(root, ref string) ([]string, error) {
	if ref == "" || strings.HasPrefix(ref, "-") {
		return nil, fmt.Errorf("invalid ref %q", ref)
	}
	top, err := git(root, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, err
	}
	top = strings.TrimSpace(top)
	if r, err := filepath.EvalSymlinks(top); err == nil {
		top = r
	}
	out, err := git(root, "diff", "--name-only", "--diff-filter=ACMR", ref, "--", "*.go")
	if err != nil {
		return nil, err
	}
	var files []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			files = append(files, filepath.Join(top, l))
		}
	}
	return files, nil
}

func git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	b, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(b)))
	}
	return string(b), nil
}

// Filter keeps the targets whose package directory holds a changed non-test
// Go file: a change next to a function can change what the function does, even
// when the function's own file is untouched.
func Filter(targets []target.Target, files []string) []target.Target {
	dirs := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		dirs[filepath.Dir(f)] = true
	}
	var out []target.Target
	for _, t := range targets {
		if dirs[filepath.Dir(t.File)] {
			out = append(out, t)
		}
	}
	return out
}
