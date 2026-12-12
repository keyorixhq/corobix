package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/vdiff"
)

// Two tiny versions of one module. Check is the target; the inputs are chosen
// by their first byte.
//
//	P  pinned panics, newer returns         -> fixed-in-latest
//	R  pinned returns, newer panics         -> regression-in-latest
//	C  pinned accepts, newer rejects (both return normally, the bool differs) -> behaviour-change
//	E  both return an error, the newer one words it differently               -> no difference (errors are compared by type)
//	B  both panic, with different texts     -> no difference
//	anything else: the same answer in both  -> no difference
const fixtureV1 = `package vd

import "errors"

func Check(b []byte) (bool, error) {
	if len(b) == 0 {
		return false, nil
	}
	switch b[0] {
	case 'P':
		var a []int
		_ = a[len(b)]
	case 'R', 'C':
		return true, nil
	case 'E':
		return false, errors.New("bad input")
	case 'B':
		panic("boom")
	}
	return len(b)%2 == 0, nil
}
`

const fixtureV2 = `package vd

import "errors"

func Check(b []byte) (bool, error) {
	if len(b) == 0 {
		return false, nil
	}
	switch b[0] {
	case 'P':
		return false, nil
	case 'R':
		panic("regressed")
	case 'C':
		return false, nil
	case 'E':
		return false, errors.New("invalid input: rejected")
	case 'B':
		panic("a different text")
	}
	return len(b)%2 == 0, nil
}
`

// The results of Parse hold a pointer: they cannot be normalised.
const ptrV1 = `package vd

type Node struct{ Val string }

func Parse(b []byte) (*Node, error) {
	if len(b) > 0 && b[0] == 'P' {
		var a []int
		_ = a[len(b)]
	}
	return &Node{Val: "old"}, nil
}
`

const ptrV2 = `package vd

type Node struct{ Val string }

func Parse(b []byte) (*Node, error) {
	return &Node{Val: "new"}, nil
}
`

// Check hangs on 'T' in the pinned version.
const hangV1 = `package vd

func Check(b []byte) bool {
	if len(b) > 0 && b[0] == 'T' {
		for {
		}
	}
	return len(b) > 1
}
`

const hangV2 = `package vd

func Check(b []byte) bool { return len(b) > 1 }
`

func writeModule(t *testing.T, dir, src string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"go.mod": "module example.com/vd\n\ngo 1.21\n", "vd.go": src} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// fixture writes the pinned tree and puts the newer version in a module cache of
// its own (the cache is what --newer reads), so the test needs no network.
func fixture(t *testing.T, v1, v2 string) (pinned, cache string) {
	t.Helper()
	base := t.TempDir()
	pinned = writeModule(t, filepath.Join(base, "pinned"), v1)
	cache = filepath.Join(base, "modcache")
	writeModule(t, filepath.Join(cache, "example.com", "vd@v1.1.0"), v2)
	t.Setenv("GOMODCACHE", cache)
	return pinned, cache
}

func writeInputs(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func targetID(t *testing.T, root, fn string) string {
	t.Helper()
	res, err := discover.Scan(discover.Options{Root: root, Max: 0})
	if err != nil {
		t.Fatal(err)
	}
	for _, tg := range res.Targets {
		if tg.Name == fn {
			return tg.ID
		}
	}
	t.Fatalf("discover found no target %s", fn)
	return ""
}

// noNetwork replaces the transport behind http.DefaultClient (what fetchLatest
// and downloadModule use) with one that fails the test when it is used.
type noNetwork struct{ t *testing.T }

func (n noNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	n.t.Errorf("vdiff opened a connection to %s without --latest", r.URL)
	return nil, http.ErrNotSupported
}

func runVdiff(t *testing.T, args ...string) (code int, out vdiffOut, stdout, stderr string) {
	t.Helper()
	old := http.DefaultTransport
	http.DefaultTransport = noNetwork{t}
	defer func() { http.DefaultTransport = old }()
	var so, se bytes.Buffer
	code = run(append([]string{"vdiff"}, args...), &so, &se)
	stdout, stderr = so.String(), se.String()
	if code != 2 && strings.Contains(strings.Join(args, " "), "--json") {
		if err := json.Unmarshal(so.Bytes(), &out); err != nil {
			t.Fatalf("not JSON: %v\n%s", err, stdout)
		}
	}
	return
}

func classes(r vdiff.Report) map[string]string {
	m := map[string]string{}
	for _, d := range r.Differences {
		m[d.Input] = d.Class
	}
	return m
}

var fixtureInputs = map[string]string{
	"p-fixed":    "PSECRETMARKER",
	"r-regress":  "RSECRETMARKER",
	"c-change":   "CSECRETMARKER",
	"e-reworded": "ESECRETMARKER",
	"b-both":     "BSECRETMARKER",
	"s-odd":      "abc",
	"s-even":     "abcd",
}

func TestVdiffFindsOneInputPerClass(t *testing.T) {
	pinned, _ := fixture(t, fixtureV1, fixtureV2)
	in := writeInputs(t, fixtureInputs)
	id := targetID(t, pinned, "Check")
	code, out, stdout, stderr := runVdiff(t, "--target", id, "--input", in, "--newer", "--json", pinned)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s\n%s", code, stdout, stderr)
	}
	want := map[string]string{"p-fixed": vdiff.FixedInLatest, "r-regress": vdiff.RegressionInLatest, "c-change": vdiff.BehaviourChange}
	got := classes(out.Report)
	if len(got) != len(want) {
		t.Errorf("differences = %v, want %v", got, want)
	}
	for n, c := range want {
		if got[n] != c {
			t.Errorf("%s: class %q, want %q (all: %v)", n, got[n], c, got)
		}
	}
	if out.Inputs != len(fixtureInputs) || !out.Normalised || !out.Compared || out.Network {
		t.Errorf("report = inputs %d normalised %v compared %v network %v", out.Inputs, out.Normalised, out.Compared, out.Network)
	}
	for _, d := range out.Differences {
		if d.Input == "c-change" && (!d.OutputDiffers || d.Pinned != "ok" || d.Other != "ok") {
			t.Errorf("c-change: %+v, want the same word and different results", d)
		}
		if len(d.InputDigest) != 12 {
			t.Errorf("%s: input digest %q", d.Input, d.InputDigest)
		}
	}
	if out.Other.Version != "v1.1.0" || out.Other.Source != "module cache" {
		t.Errorf("other = %+v", out.Other)
	}
	// input bytes never reach the output
	if strings.Contains(stdout+stderr, "SECRETMARKER") {
		t.Error("input bytes appear in the output")
	}
	if !strings.Contains(out.Lead, "not a finding") {
		t.Errorf("the output does not say a difference is only a lead: %q", out.Lead)
	}
	// nothing is left in the trees under test
	if _, err := os.Stat(filepath.Join(pinned, ".crbx-fz")); err == nil {
		t.Error("the pinned tree was left with a .crbx-fz directory")
	}
}

// The digest must cover the results, not only the result word: with the results
// left out, the input on which both versions return normally but a different bool
// is missed. This is the red side of TestVdiffFindsOneInputPerClass.
func TestVdiffWordOnlyMissesAnOutputChange(t *testing.T) {
	t.Setenv("CRBXFZ_VDIFF_WORD_ONLY", "1")
	pinned, _ := fixture(t, fixtureV1, fixtureV2)
	in := writeInputs(t, fixtureInputs)
	id := targetID(t, pinned, "Check")
	code, out, stdout, stderr := runVdiff(t, "--target", id, "--input", in, "--newer", "--json", pinned)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s\n%s", code, stdout, stderr)
	}
	got := classes(out.Report)
	if len(got) != 2 || got["p-fixed"] != vdiff.FixedInLatest || got["r-regress"] != vdiff.RegressionInLatest {
		t.Errorf("differences = %v, want only the two panic classes", got)
	}
	if out.Normalised || !strings.Contains(out.Note, "result word only") {
		t.Errorf("the output must say it compared the result word only: normalised=%v note=%q", out.Normalised, out.Note)
	}
}

func TestVdiffUnnormalisableTarget(t *testing.T) {
	pinned, _ := fixture(t, ptrV1, ptrV2)
	in := writeInputs(t, map[string]string{"p-fixed": "PSECRETMARKER", "same": "abc"})
	id := targetID(t, pinned, "Parse")
	code, out, stdout, stderr := runVdiff(t, "--target", id, "--input", in, "--newer", "--json", pinned)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s\n%s", code, stdout, stderr)
	}
	// Val changed from "old" to "new" on every input, but a pointer result is not
	// compared: only the panic that went away shows.
	got := classes(out.Report)
	if len(got) != 1 || got["p-fixed"] != vdiff.FixedInLatest {
		t.Errorf("differences = %v, want only p-fixed", got)
	}
	if out.Normalised || out.WordOnly != 1 || !strings.Contains(out.Note, "cannot be normalised") || !strings.Contains(out.Note, "*vd.Node") {
		t.Errorf("the output must say the results cannot be normalised: normalised=%v word_only=%d note=%q", out.Normalised, out.WordOnly, out.Note)
	}
}

// A call that never returns ends the process (the watchdog's timeout). It is
// recorded as a timeout and the replay goes on with the inputs after it.
func TestVdiffTimeoutResumes(t *testing.T) {
	t.Setenv("CRBXFZ_CALL_TIMEOUT", "1s")
	pinned, _ := fixture(t, hangV1, hangV2)
	in := writeInputs(t, map[string]string{"a-hang": "Tx", "b-after": "abc", "c-after": "xy"})
	id := targetID(t, pinned, "Check")
	code, out, stdout, stderr := runVdiff(t, "--target", id, "--input", in, "--newer", "--json", pinned)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s\n%s", code, stdout, stderr)
	}
	got := classes(out.Report)
	if len(got) != 1 || got["a-hang"] != vdiff.FixedInLatest {
		t.Errorf("differences = %v, want only a-hang", got)
	}
	if out.Inputs != 3 || len(out.Differences) != 1 || out.Differences[0].Pinned != vdiff.WordTimeout {
		t.Errorf("inputs %d, differences %+v", out.Inputs, out.Differences)
	}
}

func TestVdiffIdenticalTreesExitZero(t *testing.T) {
	pinned, _ := fixture(t, fixtureV1, fixtureV1)
	in := writeInputs(t, fixtureInputs)
	id := targetID(t, pinned, "Check")
	same := writeModule(t, filepath.Join(t.TempDir(), "same"), fixtureV1)
	code, out, stdout, stderr := runVdiff(t, "--target", id, "--input", in, "--against", same, "--json", pinned)
	if code != 0 || len(out.Differences) != 0 || out.Inputs != len(fixtureInputs) {
		t.Errorf("exit %d, differences %v\n%s\n%s", code, out.Differences, stdout, stderr)
	}
}

func TestVdiffUsageErrors(t *testing.T) {
	cases := map[string][]string{
		"no target":                   {"--input", "x", "--newer"},
		"no input":                    {"--target", "x", "--newer"},
		"no second version":           {"--target", "x", "--input", "x"},
		"both second versions":        {"--target", "x", "--input", "x", "--newer", "--against", "y"},
		"latest without newer":        {"--target", "x", "--input", "x", "--against", "y", "--latest"},
		"two directories":             {"--target", "x", "--input", "x", "--newer", "a", "b"},
		"input that does not exist":   {"--target", "x", "--input", filepath.Join(t.TempDir(), "none"), "--newer"},
		"against that does not exist": {"--target", "x", "--input", t.TempDir(), "--against", filepath.Join(t.TempDir(), "none")},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			var so, se bytes.Buffer
			if code := run(append([]string{"vdiff"}, args...), &so, &se); code != 2 {
				t.Errorf("exit %d, want 2\n%s%s", code, so.String(), se.String())
			}
		})
	}
}

// Without --latest the offline settings reach the go command and no HTTP client
// is used (the transport tripwire in runVdiff covers the in-process side).
func TestVdiffEnvOfflineByDefault(t *testing.T) {
	// vdiff.Env inherits the process environment; an ambient GOPROXY must not
	// decide this test.
	t.Setenv("GOPROXY", "")
	t.Setenv("GOSUMDB", "")
	has := func(env []string, kv string) bool {
		for _, e := range env {
			if e == kv {
				return true
			}
		}
		return false
	}
	if env := vdiff.Env(true, defaultProxy); !has(env, "GOPROXY=off") {
		t.Error("the offline environment must set GOPROXY=off")
	}
	if env := vdiff.Env(false, "https://proxy.example"); has(env, "GOPROXY=off") || !has(env, "GOPROXY=https://proxy.example") {
		t.Error("with --latest the go command may ask only the proxy that was named")
	}
	if latestFor(false, defaultProxy) != nil {
		t.Error("latestFor must be nil without --latest")
	}
}
