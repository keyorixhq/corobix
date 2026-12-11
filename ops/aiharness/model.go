package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Model describes the external command that stands for a model. The tool holds
// no key and makes no network call: the command does, if it wants to. Name,
// Version and Temperature are recorded verbatim and mean nothing to the tool.
type Model struct {
	Cmd         string
	Name        string
	Version     string
	Temperature string
	Timeout     time.Duration
	MaxOut      int      // bytes of stdout kept; more is an error
	EnvAllow    []string // names of caller variables passed on, besides the base list
	PriceIn     float64  // per million tokens; negative = unknown
	PriceOut    float64
}

// Reply is one run of the model command.
type Reply struct {
	Text      string
	TokensIn  int // -1 = unknown
	TokensOut int
	Wall      time.Duration
	Cost      string // "unknown" unless usage and both prices are known
}

var usageRe = regexp.MustCompile(`(?m)^USAGE in=(\d+) out=(\d+)\s*$`)

// capBuffer keeps at most max bytes and notes the overflow.
type capBuffer struct {
	b    bytes.Buffer
	max  int
	over bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.b.Len(); len(p) > room {
		c.over = true
		if room > 0 {
			c.b.Write(p[:room])
		}
		return len(p), nil
	}
	return c.b.Write(p)
}

// baseEnv is the allow-list for children: nothing else of the caller's
// environment is inherited.
func baseEnv(extra []string) []string {
	env := []string{"LANG=C.UTF-8"}
	for _, k := range append([]string{"PATH", "HOME", "TMPDIR"}, extra...) {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// Run feeds prompt to the command on stdin and returns its stdout. The command
// runs in its own process group and is killed whole on timeout or on too much
// output.
func (m *Model) Run(prompt string) (Reply, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), m.Timeout)
	defer cancel()
	cmd := exec.Command("/bin/sh", "-c", m.Cmd)
	cmd.Env = baseEnv(m.EnvAllow)
	cmd.Stdin = strings.NewReader(prompt)
	out := &capBuffer{max: m.MaxOut}
	errb := &capBuffer{max: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, errb
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return Reply{}, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	killGroup := func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	var werr error
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
loop:
	for {
		select {
		case werr = <-done:
			break loop
		case <-ctx.Done():
			killGroup()
			<-done
			return Reply{Wall: time.Since(start)}, fmt.Errorf("model command timed out after %s", m.Timeout)
		case <-tick.C:
			if out.over {
				killGroup()
				<-done
				return Reply{Wall: time.Since(start)}, fmt.Errorf("model output over %d bytes", m.MaxOut)
			}
		}
	}
	r := Reply{Text: out.b.String(), TokensIn: -1, TokensOut: -1, Wall: time.Since(start), Cost: "unknown"}
	if out.over {
		return r, fmt.Errorf("model output over %d bytes", m.MaxOut)
	}
	if werr != nil {
		var ee *exec.ExitError
		if errors.As(werr, &ee) {
			return r, fmt.Errorf("model command exited with status %d", ee.ExitCode())
		}
		return r, werr
	}
	if mm := usageRe.FindAllStringSubmatch(errb.b.String(), -1); len(mm) > 0 {
		last := mm[len(mm)-1]
		r.TokensIn, _ = strconv.Atoi(last[1])
		r.TokensOut, _ = strconv.Atoi(last[2])
		if m.PriceIn >= 0 && m.PriceOut >= 0 {
			r.Cost = strconv.FormatFloat((float64(r.TokensIn)*m.PriceIn+float64(r.TokensOut)*m.PriceOut)/1e6, 'f', 6, 64)
		}
	}
	return r, nil
}
