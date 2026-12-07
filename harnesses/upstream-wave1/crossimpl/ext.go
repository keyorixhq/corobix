// Package crossimpl runs Go libraries against independent non-Go
// implementations. This file: running external tools with a hard timeout and
// the recorded-oracle cache.
package crossimpl

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// ErrNoOracle means the external answer is not available (tool missing or
// replay miss). Callers skip the input; it is never counted as agreement.
var ErrNoOracle = errors.New("external oracle not available")

type extResult struct {
	Out      []byte `json:"out"`
	Code     int    `json:"code"`
	TimedOut bool   `json:"timed_out,omitempty"`
}

func cacheDir() string { return os.Getenv("CROSSIMPL_CACHE") }
func replayOnly() bool { return os.Getenv("CROSSIMPL_REPLAY") == "1" }

func timeout() time.Duration {
	if s := os.Getenv("CROSSIMPL_TIMEOUT"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return 10 * time.Second
}

func toolPath(env, def string) (string, error) {
	if v := os.Getenv(env); v != "" {
		return v, nil
	}
	return exec.LookPath(def)
}

func cacheKey(tool string, args []string, in []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%q\x00", tool, args)
	h.Write(in)
	return hex.EncodeToString(h.Sum(nil))
}

func cacheGet(key string) (extResult, bool) {
	d := cacheDir()
	if d == "" {
		return extResult{}, false
	}
	b, err := os.ReadFile(filepath.Join(d, key+".json"))
	if err != nil {
		return extResult{}, false
	}
	var r extResult
	if json.Unmarshal(b, &r) != nil {
		return extResult{}, false
	}
	return r, true
}

func cachePut(key string, r extResult) {
	d := cacheDir()
	if d == "" {
		return
	}
	_ = os.MkdirAll(d, 0o700)
	b, _ := json.Marshal(r)
	tmp := filepath.Join(d, key+".tmp"+strconv.Itoa(os.Getpid()))
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, filepath.Join(d, key+".json"))
	}
}

// runTool runs `tool args` with in on stdin. envVar/def locate the binary.
func runTool(envVar, def string, args []string, in []byte) (extResult, error) {
	key := cacheKey(def, args, in)
	if r, ok := cacheGet(key); ok {
		return r, nil
	}
	if replayOnly() {
		return extResult{}, ErrNoOracle
	}
	path, err := toolPath(envVar, def)
	if err != nil {
		return extResult{}, fmt.Errorf("%w: %s not found", ErrNoOracle, def)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout())
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = bytes.NewReader(in)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	r := extResult{Out: out.Bytes()}
	var ee *exec.ExitError
	switch {
	case ctx.Err() != nil:
		r.TimedOut, r.Code = true, -1
		return r, nil // timeouts are not cached: they say nothing about the answer
	case errors.As(err, &ee):
		r.Code = ee.ExitCode()
	case err != nil:
		return extResult{}, fmt.Errorf("%w: %v", ErrNoOracle, err)
	}
	cachePut(key, r)
	return r, nil
}

// ---- persistent python worker (JSON Schema) --------------------------------

//go:embed oracle_jsonschema.py
var pyOracleSrc []byte

type pyWorker struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	in     *bytes.Buffer
	stdinW interface{ Write([]byte) (int, error) }
	lines  chan string
	script string
}

var py pyWorker

func (w *pyWorker) start() error {
	path, err := toolPath("CROSSIMPL_PYTHON", "python3")
	if err != nil {
		return fmt.Errorf("%w: python3 not found", ErrNoOracle)
	}
	if w.script == "" {
		f, err := os.CreateTemp("", "oracle_jsonschema_*.py")
		if err != nil {
			return err
		}
		f.Write(pyOracleSrc)
		f.Close()
		w.script = f.Name()
	}
	cmd := exec.Command(path, "-u", w.script)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%w: %v", ErrNoOracle, err)
	}
	w.cmd, w.stdinW = cmd, stdin
	w.lines = make(chan string, 1)
	go func(lines chan string) {
		buf := make([]byte, 0, 1<<16)
		tmp := make([]byte, 1<<16)
		for {
			n, err := stdout.Read(tmp)
			buf = append(buf, tmp[:n]...)
			for {
				i := bytes.IndexByte(buf, '\n')
				if i < 0 {
					break
				}
				lines <- string(buf[:i])
				buf = buf[i+1:]
			}
			if err != nil {
				close(lines)
				return
			}
		}
	}(w.lines)
	// handshake: the script prints {"ready": "<jsonschema version>"} or {"error": ...}
	select {
	case l, ok := <-w.lines:
		if !ok || !bytes.Contains([]byte(l), []byte(`"ready"`)) {
			w.kill()
			return fmt.Errorf("%w: python jsonschema unavailable: %s", ErrNoOracle, l)
		}
	case <-time.After(30 * time.Second):
		w.kill()
		return fmt.Errorf("%w: python start timeout", ErrNoOracle)
	}
	return nil
}

func (w *pyWorker) kill() {
	if w.cmd != nil && w.cmd.Process != nil {
		_ = w.cmd.Process.Kill()
		_ = w.cmd.Wait()
	}
	w.cmd = nil
}

// pyRequest is one JSON Schema question.
type pyRequest struct {
	Schema   json.RawMessage `json:"schema"`
	Instance json.RawMessage `json:"instance"`
}

type pyAnswer struct {
	SchemaInvalid bool   `json:"schema_invalid"`
	Valid         bool   `json:"valid"`
	Err           string `json:"err,omitempty"`
	Timeout       bool   `json:"-"`
}

func askPython(schema, instance []byte) (pyAnswer, error) {
	req, _ := json.Marshal(pyRequest{Schema: schema, Instance: instance})
	key := cacheKey("pyjsonschema", nil, req)
	if r, ok := cacheGet(key); ok {
		var a pyAnswer
		if json.Unmarshal(r.Out, &a) == nil {
			return a, nil
		}
	}
	if replayOnly() {
		return pyAnswer{}, ErrNoOracle
	}
	py.mu.Lock()
	defer py.mu.Unlock()
	if py.cmd == nil {
		if err := py.start(); err != nil {
			return pyAnswer{}, err
		}
	}
	if _, err := py.stdinW.Write(append(req, '\n')); err != nil {
		py.kill()
		return pyAnswer{}, fmt.Errorf("%w: %v", ErrNoOracle, err)
	}
	select {
	case l, ok := <-py.lines:
		if !ok {
			py.kill()
			return pyAnswer{}, fmt.Errorf("%w: python exited", ErrNoOracle)
		}
		var a pyAnswer
		if err := json.Unmarshal([]byte(l), &a); err != nil {
			py.kill()
			return pyAnswer{}, fmt.Errorf("%w: bad answer", ErrNoOracle)
		}
		cachePut(key, extResult{Out: []byte(l)})
		return a, nil
	case <-time.After(timeout()):
		py.kill()
		return pyAnswer{Timeout: true}, nil
	}
}
