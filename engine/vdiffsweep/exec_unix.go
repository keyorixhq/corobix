//go:build unix

package vdiffsweep

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// ExecRunner runs `crbx-fz vdiff` as a child process of this program, in its own
// process group so that the budget kills the replay and everything it started.
// GOPROXY=off keeps the child offline; its standard error is dropped.
func ExecRunner(ctx context.Context, args []string) (int, []byte, error) {
	self, err := os.Executable()
	if err != nil {
		return 2, nil, err
	}
	cmd := exec.CommandContext(ctx, self, args...)
	cmd.Env = append(os.Environ(), "GOPROXY=off")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 10 * time.Second
	var so bytes.Buffer
	cmd.Stdout = &so
	err = cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), so.Bytes(), nil
	}
	if err != nil {
		return 2, so.Bytes(), err
	}
	return 0, so.Bytes(), nil
}
