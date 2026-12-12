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
	"strings"
	"time"
)

// Model describes the external command and what is recorded about it.
type Model struct {
	Cmd         string        `json:"cmd"`
	Args        []string      `json:"args,omitempty"`
	Name        string        `json:"name"`
	Version     string        `json:"version"`
	Temperature string        `json:"temperature"` // verbatim as given
	Timeout     time.Duration `json:"-"`
	MaxReply    int           `json:"max_reply_bytes"`
	PriceIn     float64       `json:"price_in_per_mtok,omitempty"`
	PriceOut    float64       `json:"price_out_per_mtok,omitempty"`
	HomeDir     string        `json:"-"`                   // empty directory used as HOME
	EnvNames    []string      `json:"env_names,omitempty"` // names passed with --model-env; never the values
	envKV       []string      // NAME=value of those names; not serialised, never recorded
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

// allowedEnv is the whole environment of the model command: no key, no proxy
// and nothing else of the caller's. A command that needs a credential reads
// its own file.
func (m *Model) env() []string {
	e := []string{"HOME=" + m.HomeDir, "LANG=C.UTF-8", "TMPDIR=" + m.HomeDir}
	if p := os.Getenv("PATH"); p != "" {
		e = append(e, "PATH="+p)
	}
	return append(e, m.envKV...)
}

var envNameRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// Names the runner sets itself: passing them would replace the empty HOME/TMPDIR or duplicate the others.
var envReserved = map[string]bool{"HOME": true, "TMPDIR": true, "LANG": true, "PATH": true}

// envDenied says why a name is refused even when asked for: it looks like a credential, or it can
// load code into the model command.
func envDenied(n string) string {
	for _, s := range []string{"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL"} {
		if strings.Contains(n, s) {
			return "contains " + s
		}
	}
	for _, p := range []string{"AWS_", "GITHUB_", "GH_", "ANTHROPIC_", "OPENAI_", "SSH_", "DYLD_"} {
		if strings.HasPrefix(n, p) {
			return "starts with " + p
		}
	}
	if n == "LD_PRELOAD" || n == "LD_LIBRARY_PATH" {
		return "loads code into the command"
	}
	return ""
}

// SetEnv validates the names and takes their values from the caller's environment. A refused,
// reserved or unset name is an error; an empty value is accepted only when the variable is set.
func (m *Model) SetEnv(names []string) error {
	seen := map[string]bool{}
	var kv []string
	for _, n := range names {
		switch {
		case !envNameRe.MatchString(n):
			return fmt.Errorf("--model-env %q: name must match ^[A-Z][A-Z0-9_]*$", n)
		case envDenied(n) != "":
			return fmt.Errorf("--model-env %s: refused (%s)", n, envDenied(n))
		case envReserved[n]:
			return fmt.Errorf("--model-env %s: set by the runner itself", n)
		case seen[n]:
			continue
		}
		v, ok := os.LookupEnv(n)
		if !ok {
			return fmt.Errorf("--model-env %s: not set in the environment", n)
		}
		seen[n] = true
		kv = append(kv, n+"="+v)
		m.EnvNames = append(m.EnvNames, n)
	}
	m.envKV = kv
	return nil
}

// Run starts the command directly (no shell), writes the prompt on stdin and
// reads the reply from stdout. Reply and stderr are size-capped.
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

// Cost in the currency of the price flags; zero when usage or prices are unknown.
func (m *Model) Cost(c Call) float64 {
	if !c.HaveUsage {
		return 0
	}
	return float64(c.TokensIn)/1e6*m.PriceIn + float64(c.TokensOut)/1e6*m.PriceOut
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
