package keep

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/profile"
)

// IsolationEnv must be set to "1" by the operator of an isolated runner. The
// replayer executes the harness over model-written seeds, so it refuses to
// run anywhere else and never on darwin (the developer Mac).
const IsolationEnv = "PLATEAU_KEEP_ISOLATED"

// GoTest replays through `go test` in a scratch checkout of the harness
// package: PkgDir/testdata/fuzz/<Fuzz> is created for each replay and removed
// afterwards, and must not exist beforehand.
type GoTest struct {
	PkgDir   string // harness package directory (a scratch checkout, not a shared tree)
	Fuzz     string // Fuzz function name
	CoverPkg string // -coverpkg value (comma separated import paths)
	GoBin    string // default "go"
	Timeout  time.Duration
}

// Args is the go test command line (exposed for tests).
func (g GoTest) Args(profilePath string) []string {
	a := []string{"test", "-run", "^" + g.Fuzz + "$", "-count=1", "-covermode=set", "-coverprofile=" + profilePath}
	if g.CoverPkg != "" {
		a = append(a, "-coverpkg="+g.CoverPkg)
	}
	return append(a, ".")
}

// Allowed reports why the replayer may not run here ("" = allowed).
func Allowed(goos string, env func(string) string) string {
	if goos == "darwin" {
		return "refusing to execute seed-consuming harnesses on darwin; run on the isolated runner"
	}
	if env(IsolationEnv) != "1" {
		return "set " + IsolationEnv + "=1 only on an isolated runner (model-written seeds are untrusted)"
	}
	return ""
}

func (g GoTest) Replay(files []string) ([]profile.Block, error) {
	if why := Allowed(runtime.GOOS, os.Getenv); why != "" {
		return nil, errors.New(why)
	}
	dir := filepath.Join(g.PkgDir, "testdata", "fuzz", g.Fuzz)
	if _, err := os.Stat(dir); err == nil {
		return nil, fmt.Errorf("%s already exists; use a clean scratch checkout", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(f)), b, 0o600); err != nil {
			return nil, err
		}
	}
	tmp, err := os.MkdirTemp("", "plateau-keep-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	pp := filepath.Join(tmp, "cover.out")
	to := g.Timeout
	if to == 0 {
		to = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	bin := g.GoBin
	if bin == "" {
		bin = "go"
	}
	cmd := exec.CommandContext(ctx, bin, g.Args(pp)...)
	cmd.Dir = g.PkgDir
	// Output is discarded on purpose: a failing replay prints the candidate.
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, ErrHarnessFailed
		}
		return nil, fmt.Errorf("go test: %w", err)
	}
	f, err := os.Open(pp)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return profile.Parse(f)
}
