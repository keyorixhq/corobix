package death

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// Re-exec support for tests and small tools: register named targets, call
// MaybeChild first thing in main/TestMain, and RunSelf runs one of them in a
// fresh child of the same binary.

const envChild = "CGOFUZZ_CHILD"

var (
	mu      sync.Mutex
	targets = map[string]func(){}
)

// Register adds a named target. Call from init or TestMain before MaybeChild.
func Register(name string, fn func()) {
	mu.Lock()
	defer mu.Unlock()
	targets[name] = fn
}

// MaybeChild runs the registered target and exits if this process is a child
// started by RunSelf. It returns immediately in the parent.
func MaybeChild() {
	name := os.Getenv(envChild)
	if name == "" {
		return
	}
	mu.Lock()
	fn := targets[name]
	mu.Unlock()
	if fn == nil {
		fmt.Fprintln(os.Stderr, "crbx-fz-cgo: unknown child target")
		os.Exit(97)
	}
	fn()
	fmt.Fprint(os.Stdout, EndMarker)
	os.Exit(0)
}

// RunSelf runs the named target in a child copy of the current binary.
func RunSelf(name string, timeout time.Duration, extraEnv ...string) Result {
	exe, err := os.Executable()
	if err != nil {
		return Result{Verdict: Signal, ExitCode: -1, Signal: "no-executable"}
	}
	env := append([]string{envChild + "=" + name}, extraEnv...)
	return RunBinary(exe, nil, env, timeout, true)
}
