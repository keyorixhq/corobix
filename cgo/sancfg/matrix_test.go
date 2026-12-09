package sancfg_test

import (
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/cgo/death"
	"github.com/keyorixhq/corobix/cgo/sancfg"
)

// build compiles cmd/badlibrun with the recipe for the current platform.
func build(t *testing.T, kind sancfg.Kind) (string, sancfg.Recipe) {
	t.Helper()
	r := sancfg.For(kind, runtime.GOOS, runtime.GOARCH)
	if !r.Supported {
		t.Skipf("%s not supported on %s/%s: %s", kind, runtime.GOOS, runtime.GOARCH, r.Why)
	}
	out := filepath.Join(t.TempDir(), "badlibrun-"+string(kind))
	if err := sancfg.Build("..", "./cmd/badlibrun", out, r); err != nil {
		t.Fatal(err)
	}
	return out, r
}

func run(bin string, r sancfg.Recipe, c string) death.Result {
	return death.RunBinary(bin, []string{c}, r.RunEnv, 30*time.Second, true)
}

func TestPlainBuildDeathVerdicts(t *testing.T) {
	bin, r := build(t, sancfg.CgoCheck2) // cgo build, no sanitizer; cgocheck2 only adds pointer checks
	want := map[string]death.Verdict{
		"clean": death.Clean, "abort": death.Abort, "exit3": death.ExitNonzero,
		"exit0": death.ExitZeroEarly, "segv": death.CFault, "go-panic": death.GoPanic,
		"abort-ok": death.Clean,
	}
	for c, v := range want {
		if got := run(bin, r, c); got.Verdict != v {
			t.Errorf("case %s: verdict %q, want %q (signal %q, exit %d)", c, got.Verdict, v, got.Signal, got.ExitCode)
		}
	}
	res := death.RunBinary(bin, []string{"hang"}, r.RunEnv, 2*time.Second, true)
	if res.Verdict != death.Timeout {
		t.Errorf("hang: %q", res.Verdict)
	}
}

func TestASanPlantedBugsAndTwins(t *testing.T) {
	bin, r := build(t, sancfg.ASan)
	for c, class := range map[string]string{"heap-overflow": "heap-buffer-overflow", "uaf": "heap-use-after-free"} {
		got := run(bin, r, c)
		if got.Verdict != death.Sanitizer || got.Sanitizer != "asan" || got.Class != class {
			t.Errorf("%s: %+v, want asan/%s", c, got, class)
		}
	}
	for _, c := range []string{"heap-overflow-ok", "uaf-ok", "clean", "leak-ok"} {
		if got := run(bin, r, c); got.Failed() {
			t.Errorf("control %s: false positive %+v", c, got)
		}
	}
}

func TestUBSanPlantedBugAndTwin(t *testing.T) {
	bin, r := build(t, sancfg.UBSan)
	got := run(bin, r, "ubsan")
	if got.Verdict != death.Sanitizer || got.Sanitizer != "ubsan" {
		t.Errorf("ubsan: %+v", got)
	}
	if got := run(bin, r, "ubsan-ok"); got.Failed() {
		t.Errorf("control: false positive %+v", got)
	}
}

func TestLSanPlantedLeakAndTwin(t *testing.T) {
	bin, r := build(t, sancfg.LSan) // skipped on macOS: LeakSanitizer is unsupported there
	got := run(bin, r, "leak")
	if got.Verdict != death.Sanitizer || got.Sanitizer != "lsan" {
		t.Errorf("leak: %+v", got)
	}
	if got := run(bin, r, "leak-ok"); got.Failed() {
		t.Errorf("control: %+v", got)
	}
}

func TestUnsupportedRecipesSayWhy(t *testing.T) {
	for _, k := range []sancfg.Kind{sancfg.LSan, sancfg.TSan, sancfg.MSan} {
		r := sancfg.For(k, "darwin", "arm64")
		if r.Supported || r.Why == "" {
			t.Errorf("%s on darwin/arm64 should be unsupported with a reason: %+v", k, r)
		}
	}
	if r := sancfg.For(sancfg.ASan, "linux", "amd64"); len(r.BuildFlags) != 1 || r.BuildFlags[0] != "-asan" {
		t.Errorf("linux ASan should use go -asan: %+v", r)
	}
	if r := sancfg.For(sancfg.ASan, "darwin", "arm64"); len(r.BuildFlags) != 0 || r.Why == "" {
		t.Errorf("darwin ASan is C-side only: %+v", r)
	}
}
