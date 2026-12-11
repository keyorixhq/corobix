package run

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/target"
)

// CoverSeeds runs the harness of t once over its seeds (f.Add and testdata/fuzz), without
// fuzzing, and writes the coverage of the package in pkgDir (relative to root) to profile.
// go test refuses -coverprofile together with -fuzz, so inputs the fuzzer would generate
// are not part of it. A run that fails, or that has no seed to run, is an error: its
// profile would not say what the seeds reach.
func CoverSeeds(root string, t target.Target, pkgDir, profile string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", coverArgs(t, pkgDir, profile)...)
	cmd.Dir = root
	cmd.Env = goEnv(t, Options{})
	out, err := cmd.CombinedOutput()
	if err != nil {
		// The output can quote an input, so it is not part of the error.
		return fmt.Errorf("the coverage run of the seeds did not pass (%v)", err)
	}
	// -v prints one "=== RUN FuzzX/name" line per seed; without any, all counts are zero.
	seed := regexp.MustCompile(`(?m)^=== RUN\s+` + regexp.QuoteMeta(t.FuzzFunc) + `/`)
	if !seed.Match(out) {
		return fmt.Errorf("the harness has no seed and no testdata/fuzz entry, so the coverage run executed nothing")
	}
	return nil
}

// coverArgs is the go test command line of the coverage run.
func coverArgs(t target.Target, pkgDir, profile string) []string {
	rel := func(d string) string { return "./" + strings.TrimPrefix(filepath.ToSlash(d), "./") }
	return []string{"test", "-count=1", "-v", "-run", "^" + t.FuzzFunc + "$",
		"-coverpkg=" + rel(pkgDir), "-coverprofile=" + profile, rel(t.HarnessDir)}
}
