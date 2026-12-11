package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"time"
)

// Model is the external command and what is recorded about it. The runner is a
// copy of the small pattern in ops/sastllm and ops/aiharness on purpose: the ops
// tools stay independent of each other, so a change in one cannot reach another.
type Model struct {
	Cmd         string        `json:"-"` // may carry a secret: only its hash is recorded
	Args        []string      `json:"-"`
	Name        string        `json:"name"`
	Version     string        `json:"version"`
	Temperature string        `json:"temperature"` // verbatim as given
	Timeout     time.Duration `json:"-"`
	MaxReply    int           `json:"max_reply_bytes"`
	HomeDir     string        `json:"-"` // empty directory used as HOME and cwd
}

// Call is the outcome of one model invocation.
type Call struct {
	Reply     []byte
	TokensIn  int
	TokensOut int
	HaveUsage bool
	Wall      time.Duration
	Err       error
}

var usageRe = regexp.MustCompile(`(?m)^USAGE in=(\d+) out=(\d+)\s*$`)

// limitBuf keeps at most max bytes and notes the overflow.
type limitBuf struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (l *limitBuf) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); len(p) > room {
		l.over = true
		if room > 0 {
			l.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return l.buf.Write(p)
}

// env is the whole environment of the model command: no key, no proxy and
// nothing else of the caller's.
func (m *Model) env() []string {
	e := []string{"HOME=" + m.HomeDir, "LANG=C.UTF-8", "TMPDIR=" + m.HomeDir}
	if p := os.Getenv("PATH"); p != "" {
		e = append(e, "PATH="+p)
	}
	return e
}

// Run starts the command directly (no shell), writes the prompt on stdin and reads
// the reply from stdout. Reply and stderr are size-capped.
func (m *Model) Run(prompt string) Call {
	ctx, cancel := context.WithTimeout(context.Background(), m.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.Cmd, m.Args...)
	cmd.Env = m.env()
	cmd.Dir = m.HomeDir
	cmd.Stdin = bytes.NewReader([]byte(prompt))
	out := &limitBuf{max: m.MaxReply}
	errb := &limitBuf{max: 4096}
	cmd.Stdout, cmd.Stderr = out, errb
	cmd.WaitDelay = time.Second
	t0 := time.Now()
	err := cmd.Run()
	c := Call{Wall: time.Since(t0), Reply: out.buf.Bytes()}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		c.Err = fmt.Errorf("model command timed out after %s", m.Timeout)
	case err != nil:
		c.Err = fmt.Errorf("model command failed: %v", err)
	case out.over:
		c.Err = fmt.Errorf("reply larger than %d bytes", m.MaxReply)
	}
	if u := usageRe.FindSubmatch(errb.buf.Bytes()); u != nil {
		c.TokensIn, _ = strconv.Atoi(string(u[1]))
		c.TokensOut, _ = strconv.Atoi(string(u[2]))
		c.HaveUsage = true
	}
	return c
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
