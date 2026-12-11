package sast

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Options of Run beyond the three arguments.
type Options struct {
	Timeout       time.Duration // 0 = 10 minutes
	SemgrepConfig string        // a local rules file or directory; required for semgrep (no registry, no network)
}

// envAllow is the whole environment a scanner gets, besides the fixed values
// below. Tokens, proxies and cloud credentials of the caller are not passed.
var envAllow = []string{"PATH", "HOME", "TMPDIR", "LANG", "GOCACHE", "GOMODCACHE", "GOPATH", "GOROOT"}

// Run executes gosec or semgrep over moduleDir and writes its SARIF to outFile,
// which must not exist. The caller opts in (crbx-fz sast ingest --run); nothing
// here is reached otherwise. The scanner's stderr is dropped: it can quote code.
func Run(tool, moduleDir, outFile string) error { return RunWith(tool, moduleDir, outFile, Options{}) }

// RunWith is Run with options.
func RunWith(tool, moduleDir, outFile string, o Options) error {
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Minute
	}
	var args []string
	switch tool {
	case "gosec":
		args = []string{"-fmt=sarif", "-no-fail", "-quiet", "./..."}
	case "semgrep":
		if o.SemgrepConfig == "" {
			return fmt.Errorf("semgrep needs a local --semgrep-config (the registry would use the network)")
		}
		args = []string{"scan", "--sarif", "--metrics=off", "--disable-version-check", "--quiet", "--config", o.SemgrepConfig, "."}
	default:
		return fmt.Errorf("tool %q is not allowed: gosec or semgrep", tool)
	}
	dir, err := filepath.Abs(moduleDir)
	if err != nil {
		return err
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return fmt.Errorf("%s is not a directory", moduleDir)
	}
	bin, err := exec.LookPath(tool)
	if err != nil {
		return fmt.Errorf("%s not found on PATH (nothing is installed by crbx-fz)", tool)
	}
	out, err := os.OpenFile(outFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("output file: %w", err)
	}
	defer out.Close()
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = scannerEnv()
	cmd.Stdout = out
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%s: stopped after %s", tool, o.Timeout)
		}
		return fmt.Errorf("%s: %v", tool, err)
	}
	return out.Close()
}

func scannerEnv() []string {
	var env []string
	for _, k := range envAllow {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	// No module downloads, no telemetry.
	return append(env, "GOPROXY=off", "SEMGREP_SEND_METRICS=off")
}
