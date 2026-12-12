package main

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

const gateAllow = "GATE=ALLOW"

// gateAllows runs the gate command and allows only when it exits 0 AND the
// last non-empty line of its stdout is exactly GATE=ALLOW. Everything else
// (other text, a failure, a timeout, no output) is a deny. There is no
// override and no "unknown means allow".
func gateAllows(cmdline string, timeout time.Duration) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "sh", "-c", cmdline).Output()
	if err != nil {
		return false, "gate command failed or timed out"
	}
	lines := strings.Split(strings.TrimRight(string(out), "\r\n \t"), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if last != gateAllow {
		return false, "last line of gate output is not " + gateAllow
	}
	return true, ""
}
