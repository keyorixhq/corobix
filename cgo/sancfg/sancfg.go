// Package sancfg holds tested build recipes for running cgo code under
// sanitizers, and a helper that builds a binary with one.
//
// The support table is not folklore: the Linux-only rows come from
// internal/platform/supported.go in the Go source (go1.27.3), the macOS rows
// were measured on darwin/arm64 with Apple clang 21 (see docs/FINDINGS.md).
// A recipe whose Supported field is false carries the reason.
package sancfg

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Kind names a sanitizer or checker.
type Kind string

const (
	ASan      Kind = "asan"      // AddressSanitizer: overflow, use-after-free, double free
	UBSan     Kind = "ubsan"     // UndefinedBehaviorSanitizer: signed overflow, bad shifts, ...
	LSan      Kind = "lsan"      // LeakSanitizer: leaked C.malloc / C.CString buffers (runs with ASan)
	TSan      Kind = "tsan"      // ThreadSanitizer for the C side
	MSan      Kind = "msan"      // MemorySanitizer: uninitialised reads (Linux, needs instrumented libc)
	CgoCheck2 Kind = "cgocheck2" // Go pointer-passing rules, checked at build time
)

// Recipe says how to build and run under one checker on one platform.
type Recipe struct {
	Kind       Kind
	Supported  bool
	Why        string   // reason when not supported, or a caveat
	BuildFlags []string // go build flags, e.g. -asan
	BuildEnv   []string // KEY=VALUE for the build
	RunEnv     []string // KEY=VALUE for the run
}

const cflagsBase = "-g -O1 -fno-omit-frame-pointer"

// For returns the recipe for kind on goos/goarch.
func For(kind Kind, goos, goarch string) Recipe {
	r := Recipe{Kind: kind, Supported: true}
	linux := goos == "linux"
	switch kind {
	case ASan:
		r.BuildEnv = []string{"CGO_ENABLED=1", "CGO_CFLAGS=-fsanitize=address " + cflagsBase, "CGO_LDFLAGS=-fsanitize=address"}
		r.RunEnv = []string{"ASAN_OPTIONS=halt_on_error=1:abort_on_error=0:detect_leaks=0:symbolize=1"}
		if linux && (goarch == "amd64" || goarch == "arm64" || goarch == "riscv64" || goarch == "ppc64le" || goarch == "loong64") {
			r.BuildFlags = []string{"-asan"} // also instruments Go-side pointer handling at the boundary
		} else {
			r.Why = "C side only: go -asan is not supported on " + goos + "/" + goarch + ", clang's -fsanitize=address still instruments the C code"
		}
	case UBSan:
		r.BuildEnv = []string{"CGO_ENABLED=1", "CGO_CFLAGS=-fsanitize=undefined -fno-sanitize-recover=undefined " + cflagsBase, "CGO_LDFLAGS=-fsanitize=undefined"}
		r.RunEnv = []string{"UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1"}
	case LSan:
		if !linux {
			return Recipe{Kind: kind, Why: "LeakSanitizer is not supported on " + goos + " (ASAN_OPTIONS=detect_leaks=1 prints 'detect_leaks is not supported on this platform'); use the rss leak oracle instead"}
		}
		r = For(ASan, goos, goarch)
		r.Kind = LSan
		r.RunEnv = []string{"ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:symbolize=1"}
	case TSan:
		if !linux {
			return Recipe{Kind: kind, Why: "measured on darwin/arm64: a Go program with clang -fsanitize=thread aborts with 'ThreadSanitizer: nested bug in the same thread' in runtime.sigtramp; run it on Linux"}
		}
		r.BuildFlags = []string{"-race"}
		r.BuildEnv = []string{"CGO_ENABLED=1", "CGO_CFLAGS=-fsanitize=thread " + cflagsBase, "CGO_LDFLAGS=-fsanitize=thread"}
		r.RunEnv = []string{"TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1"}
		r.Why = "built, not run on the development Mac; -race is Go's own TSan runtime, the C flags add the C side"
	case MSan:
		if !linux || (goarch != "amd64" && goarch != "arm64") {
			return Recipe{Kind: kind, Why: "go -msan supports linux/amd64, linux/arm64, linux/loong64 and freebsd/amd64 only"}
		}
		r.BuildFlags = []string{"-msan"}
		r.BuildEnv = []string{"CC=clang", "CGO_ENABLED=1", "CGO_CFLAGS=-fsanitize=memory -fsanitize-memory-track-origins " + cflagsBase, "CGO_LDFLAGS=-fsanitize=memory"}
		r.RunEnv = []string{"MSAN_OPTIONS=halt_on_error=1"}
		r.Why = "needs clang; every C library the program links must be MSan-instrumented or it reports false positives"
	case CgoCheck2:
		// GODEBUG=cgocheck=2 no longer works: the runtime throws "cgocheck > 1 mode is no
		// longer supported at runtime. Use GOEXPERIMENT=cgocheck2 at build time instead."
		r.BuildEnv = []string{"CGO_ENABLED=1", "GOEXPERIMENT=cgocheck2"}
		r.Why = "build-time experiment; GODEBUG=cgocheck=2 throws in current Go (verified in runtime/runtime1.go, go1.27.3)"
	default:
		return Recipe{Kind: kind, Why: "unknown kind"}
	}
	return r
}

// Env returns the build environment merged with the process environment.
func (r Recipe) Env() []string { return append(os.Environ(), r.BuildEnv...) }

// Build runs `go build` for pkg into out using the recipe. dir is the module directory.
func Build(dir, pkg, out string, r Recipe) error {
	if !r.Supported {
		return fmt.Errorf("sancfg: %s not supported here: %s", r.Kind, r.Why)
	}
	args := append([]string{"build"}, r.BuildFlags...)
	args = append(args, "-o", out, pkg)
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = r.Env()
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("sancfg: go %s: %v: %s", strings.Join(args, " "), err, lastLine(string(b)))
	}
	return nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}
