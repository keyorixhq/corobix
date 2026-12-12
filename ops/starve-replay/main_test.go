package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fixtureTests = `package fx

import "testing"

var first = true

func FuzzPass(f *testing.F) {
	f.Add([]byte("seed-one"))
	f.Fuzz(func(t *testing.T, b []byte) {})
}

// fails on the first run of every process only: with K=2 exactly 1 of 2.
func FuzzFirstFails(f *testing.F) {
	f.Add([]byte("x"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if first {
			first = false
			t.Errorf("mismatch on %q", "CANARY-INPUT-BYTES")
		}
	})
}

func FuzzAlwaysFails(f *testing.F) {
	f.Add([]byte("x"))
	f.Fuzz(func(t *testing.T, b []byte) { t.Errorf("bad %q", "CANARY-INPUT-BYTES") })
}

func FuzzPanics(f *testing.F) {
	f.Add([]byte("x"))
	f.Fuzz(func(t *testing.T, b []byte) { panic("CANARY-INPUT-BYTES") })
}
`

func fixture(t *testing.T, dirName string) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), dirName)
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, "go.mod"), []byte("module fx\n\ngo 1.26\n"), 0o644)
	os.WriteFile(filepath.Join(d, "fx_test.go"), []byte(fixtureTests), 0o644)
	return d
}

func do(t *testing.T, args ...string) (Record, int, string, string) {
	t.Helper()
	var so, se bytes.Buffer
	code := run(args, &so, &se)
	var r Record
	if so.Len() > 0 {
		if err := json.Unmarshal(so.Bytes(), &r); err != nil {
			t.Fatalf("bad json: %v\n%s", err, so.String())
		}
	}
	return r, code, so.String(), se.String()
}

func TestAlwaysPasses(t *testing.T) {
	d := fixture(t, "fx")
	r, code, _, _ := do(t, "--pkg", d, "--func", "FuzzPass", "--p", "2", "--count", "2")
	if code != 0 || r.Runs != 4 || r.Fails != 0 || r.Mode != "starved" || r.Commit == "" || r.Arch == "" {
		t.Fatalf("code=%d rec=%+v", code, r)
	}
	if r.Params.TestCPU != 1 || r.Params.Nice != 19 || r.SecondsPerRunThroughput <= 0 {
		t.Fatalf("params %+v spr=%v", r.Params, r.SecondsPerRunThroughput)
	}
	if r.Bound.Reached || !strings.Contains(r.Bound.Line, "NOT reached") || !strings.Contains(r.Bound.Line, "< target-runs 300") {
		t.Fatalf("bound line %q", r.Bound.Line)
	}
}

func TestDeterministicFailCount(t *testing.T) {
	d := fixture(t, "fx")
	r, code, _, _ := do(t, "--pkg", d, "--func", "FuzzFirstFails", "--p", "2", "--count", "2")
	if code != 0 || r.Runs != 4 || r.Fails != 2 {
		t.Fatalf("code=%d runs=%d fails=%d", code, r.Runs, r.Fails)
	}
	for _, c := range r.Copies {
		if c.Runs != 2 || c.Fails != 1 || c.ExitCode == 0 || len(c.Failures) == 0 {
			t.Fatalf("copy %+v", c)
		}
	}
	r2, _, _, _ := do(t, "--pkg", d, "--func", "FuzzAlwaysFails", "--p", "2", "--count", "2")
	if r2.Runs != 4 || r2.Fails != 4 {
		t.Fatalf("runs=%d fails=%d", r2.Runs, r2.Fails)
	}
}

// Red/green: with redaction removed (parse.go keeping the message text) this
// fails; see report.
func TestNoInputBytesInRecord(t *testing.T) {
	d := fixture(t, "fx")
	for _, fn := range []string{"FuzzAlwaysFails", "FuzzPanics"} {
		r, _, out, errs := do(t, "--pkg", d, "--func", fn, "--p", "2", "--count", "2")
		if r.Fails == 0 {
			t.Fatalf("%s: expected failures", fn)
		}
		if strings.Contains(out, "CANARY") || strings.Contains(errs, "CANARY") {
			t.Fatalf("%s: input bytes leaked:\n%s", fn, out)
		}
		if len(r.Copies[0].Failures) == 0 || r.Copies[0].Failures[0].MsgSHA == "" {
			t.Fatalf("%s: no redacted failure line: %+v", fn, r.Copies[0])
		}
	}
}

func TestPanicCountsAsFailure(t *testing.T) {
	d := fixture(t, "fx")
	r, code, _, _ := do(t, "--pkg", d, "--func", "FuzzPanics", "--p", "2", "--count", "2")
	if r.Fails < 2 || r.Copies[0].ExitCode == 0 || code == 0 && r.Incomplete {
		t.Fatalf("code=%d %+v", code, r.Copies[0])
	}
	if r.Copies[0].Failures[0].Kind != "panic" {
		t.Fatalf("kind %+v", r.Copies[0].Failures)
	}
}

func TestOneInputByNameAndHash(t *testing.T) {
	d := fixture(t, "fx")
	in := filepath.Join(t.TempDir(), "in.bin")
	os.WriteFile(in, []byte("CANARY-INPUT-BYTES"), 0o644)
	r, code, out, _ := do(t, "--pkg", d, "--func", "FuzzAlwaysFails", "--input", "seed#0", "--input-file", in, "--p", "2", "--count", "2")
	if code != 0 || r.Runs != 4 || r.Fails != 4 {
		t.Fatalf("code=%d runs=%d fails=%d", code, r.Runs, r.Fails)
	}
	if r.Input == nil || r.Input.Name != "seed#0" || r.Input.SHA256Of != "file" || len(r.Input.SHA256) != 64 || strings.Contains(out, "CANARY") {
		t.Fatalf("input %+v", r.Input)
	}
}

func TestVacuousIsNotAPass(t *testing.T) {
	d := fixture(t, "fx")
	for _, args := range [][]string{{"--func", "FuzzNoSuch"}, {"--func", "FuzzPass", "--input", "nosuchsub"}} {
		r, code, _, _ := do(t, append([]string{"--pkg", d, "--p", "2", "--count", "2"}, args...)...)
		if code != 4 || !r.Incomplete || r.Runs != 0 || r.Copies[0].Status != "vacuous" || r.Bound.Reached {
			t.Fatalf("%v: code=%d %+v", args, code, r)
		}
	}
}

func TestSerialForced(t *testing.T) {
	d := fixture(t, "xx-pgx-driver")
	r, code, _, _ := do(t, "--pkg", d, "--func", "FuzzPass", "--p", "2", "--count", "1")
	if code != 0 || !r.Params.Serial || r.Params.MaxConc != 1 || !strings.Contains(r.Params.SerialReason, "pgx") {
		t.Fatalf("code=%d params=%+v", code, r.Params)
	}
	if !strings.Contains(strings.Join(r.Params.Limits, " "), "partly covered") {
		t.Fatal("limit not stated")
	}
	// flag, and content marker
	d2 := fixture(t, "plain")
	r, _, _, _ = do(t, "--pkg", d2, "--func", "FuzzPass", "--p", "2", "--count", "1", "--serial")
	if !r.Params.Serial || r.Params.MaxConc != 1 {
		t.Fatalf("%+v", r.Params)
	}
	os.WriteFile(filepath.Join(d2, "db.go"), []byte("package fx\n\nconst _ = \"KEYORIX_TEST_PG_DSN\"\n"), 0o644)
	r, _, _, _ = do(t, "--pkg", d2, "--func", "FuzzPass", "--p", "2", "--count", "1")
	if !r.Params.Serial || !strings.Contains(r.Params.SerialReason, "KEYORIX_TEST_PG_DSN") {
		t.Fatalf("%+v", r.Params)
	}
	// patterns configurable: disabling them frees the pgx-named package
	r, _, _, _ = do(t, "--pkg", d, "--func", "FuzzPass", "--p", "2", "--count", "1", "--serial-patterns", "")
	if r.Params.Serial {
		t.Fatalf("patterns not configurable: %+v", r.Params)
	}
}

func TestCapsRefused(t *testing.T) {
	d := fixture(t, "fx")
	for _, a := range [][]string{{"--p", "65"}, {"--count", "1001"}, {"--max-wall", "5h"}, {"--nice", "20"}, {"--func", "bad name"}, {"--input", "line\nbreak"}} {
		args := append([]string{"--pkg", d, "--func", "FuzzPass"}, a...)
		_, code, _, errs := do(t, args...)
		if code != 2 {
			t.Fatalf("%v: code=%d %s", a, code, errs)
		}
	}
	// derived count above the cap is refused too
	_, code, _, _ := do(t, "--pkg", d, "--func", "FuzzPass", "--p", "1", "--target-runs", "5000")
	if code != 2 {
		t.Fatalf("derived count not capped: %d", code)
	}
}

func TestGate(t *testing.T) {
	d := fixture(t, "fx")
	cases := []struct {
		cmd   string
		allow bool
	}{
		{"echo GATE=ALLOW", true},
		{"echo noise; echo GATE=ALLOW", true},
		{"echo GATE=DENY", false},
		{"echo GATE=ALLOW; echo GATE=DENY", false},
		{"echo GATE=ALLOW; echo more", false},
		{"echo GATE=ALLOW; exit 1", false},
		{"false", false},
		{"true", false},
		{"nosuchcommand-xyz 2>/dev/null", false},
	}
	for _, c := range cases {
		_, code, out, _ := do(t, "--pkg", d, "--func", "FuzzPass", "--p", "1", "--count", "1", "--gate-cmd", c.cmd)
		if c.allow && code != 0 || !c.allow && (code != 3 || out != "") {
			t.Errorf("%q: code=%d out=%q", c.cmd, code, out)
		}
	}
}

func TestGateTimeoutDenies(t *testing.T) {
	if ok, _ := gateAllows("sleep 5; echo GATE=ALLOW", 200*time.Millisecond); ok {
		t.Fatal("timeout allowed")
	}
}

func TestBound(t *testing.T) {
	b := computeBound(300, 0, 0.01)
	if !b.Reached || b.Upper95 != 0.01 {
		t.Fatalf("%+v", b)
	}
	if computeBound(299, 0, 0.01).Reached || computeBound(40, 0, 0.01).Reached {
		t.Fatal("reached too early")
	}
	if b := computeBound(300, 1, 0.01); b.Reached || b.Upper95 != 0 {
		t.Fatalf("failures must not give a bound: %+v", b)
	}
	if computeBound(0, 0, 0.01).Reached {
		t.Fatal("n=0 reached")
	}
}

func TestOutNeverOverwrites(t *testing.T) {
	d := fixture(t, "fx")
	o := filepath.Join(t.TempDir(), "r.json")
	os.WriteFile(o, []byte("keep"), 0o644)
	_, code, _, _ := do(t, "--pkg", d, "--func", "FuzzPass", "--p", "1", "--count", "1", "--out", o)
	b, _ := os.ReadFile(o)
	if code != 1 || string(b) != "keep" {
		t.Fatalf("code=%d %q", code, b)
	}
}
