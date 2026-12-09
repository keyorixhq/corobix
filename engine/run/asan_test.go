package run

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/target"
)

func cgoTarget() target.Target {
	return target.Target{ID: "p.F", FuzzFunc: "FuzzCrbx_F", HarnessDir: ".crbx-fz/harness/p", Cgo: true}
}

func TestASanSupported(t *testing.T) {
	for _, c := range []struct {
		os, arch string
		ok       bool
	}{
		{"linux", "amd64", true}, {"linux", "arm64", true}, {"linux", "loong64", true},
		{"darwin", "arm64", false}, {"windows", "amd64", false}, {"linux", "386", false},
	} {
		ok, why := ASanSupported(c.os, c.arch)
		if ok != c.ok {
			t.Errorf("ASanSupported(%s,%s) = %v", c.os, c.arch, ok)
		}
		if !ok && !strings.Contains(why, c.os+"/"+c.arch) {
			t.Errorf("reason for %s/%s does not name the platform: %q", c.os, c.arch, why)
		}
	}
}

func TestFuzzArgsAsanOnlyForCgoTargets(t *testing.T) {
	d := 20 * time.Second
	plain := target.Target{ID: "p.G", FuzzFunc: "FuzzCrbx_G", HarnessDir: ".crbx-fz/harness/p"}
	has := func(a []string) bool {
		for _, s := range a {
			if s == "-asan" {
				return true
			}
		}
		return false
	}
	if has(fuzzArgs(cgoTarget(), d, Options{})) {
		t.Error("-asan without the option")
	}
	if !has(fuzzArgs(cgoTarget(), d, Options{ASan: true})) {
		t.Error("no -asan for a cgo target with the option")
	}
	if has(fuzzArgs(plain, d, Options{ASan: true})) {
		t.Error("-asan for a target that does not use cgo")
	}
	// -asan comes before the package so it is a build flag, and the package stays last.
	a := fuzzArgs(cgoTarget(), d, Options{ASan: true})
	if a[len(a)-1] != "./.crbx-fz/harness/p" {
		t.Errorf("package is not last: %v", a)
	}
}

func TestReplayArgsUseTheSameBuild(t *testing.T) {
	got := replayArgs(cgoTarget(), "FuzzCrbx_F/abc", Options{ASan: true})
	want := []string{"test", "-count=1", "-asan", "-run", "^FuzzCrbx_F/abc$", "./.crbx-fz/harness/p"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("replayArgs = %v, want %v", got, want)
	}
	got = replayArgs(cgoTarget(), "FuzzCrbx_F/abc", Options{})
	if strings.Contains(strings.Join(got, " "), "-asan") {
		t.Fatalf("replay used -asan without the option: %v", got)
	}
}

func TestOverlayReachesFuzzAndReplay(t *testing.T) {
	o := Options{Overlay: "/tmp/ov.json"}
	for name, args := range map[string][]string{
		"fuzz":   fuzzArgs(cgoTarget(), time.Second, o),
		"replay": replayArgs(cgoTarget(), "FuzzCrbx_F/x", o),
	} {
		if !strings.Contains(strings.Join(args, " "), "-overlay=/tmp/ov.json") {
			t.Errorf("%s: no overlay in %v", name, args)
		}
	}
	if strings.Contains(strings.Join(fuzzArgs(cgoTarget(), time.Second, Options{}), " "), "-overlay") {
		t.Error("overlay without the option")
	}
}

func TestGoEnvAsan(t *testing.T) {
	t.Setenv("ASAN_OPTIONS", "")
	env := strings.Join(goEnv(cgoTarget(), Options{ASan: true}), "\n")
	if !strings.Contains(env, "CGO_ENABLED=1") || !strings.Contains(env, "ASAN_OPTIONS=detect_leaks=0") {
		t.Errorf("sanitizer env missing: %s", env)
	}
	if e := strings.Join(goEnv(cgoTarget(), Options{}), "\n"); strings.Contains(e, "detect_leaks") {
		t.Error("sanitizer settings leaked into a normal run")
	}
	t.Setenv("ASAN_OPTIONS", "halt_on_error=1")
	if e := strings.Join(goEnv(cgoTarget(), Options{ASan: true}), "\n"); strings.Contains(e, "detect_leaks=0") {
		t.Error("the caller's ASAN_OPTIONS was overridden")
	}
}
