package harness

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/discover"
)

const encFixture = `package kv

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strconv"
)

// Parse reads "key=value;" pairs.
func Parse(b []byte) (map[string]string, error) {
	m := map[string]string{}
	for _, p := range bytes.Split(b, []byte(";")) {
		if len(p) == 0 {
			continue
		}
		kv := bytes.SplitN(p, []byte("="), 2)
		if len(kv) != 2 {
			return nil, errors.New("bad pair")
		}
		m[string(kv[0])] = string(kv[1])
	}
	return m, nil
}

// MarshalPair writes one pair.
func MarshalPair(k string, n int) []byte { return []byte(k + "=" + strconv.Itoa(n) + ";") }

// EncodeTo writes a pair to w.
func EncodeTo(w io.Writer, k string, ok bool) error {
	_, err := w.Write([]byte(k + "=" + strconv.FormatBool(ok) + ";"))
	return err
}

// StringOf renders a bool.
func StringOf(b bool) string { return "flag=" + strconv.FormatBool(b) + ";" }

// MarshalBoom panics: the call at seed time must survive it.
func MarshalBoom(s string) []byte { panic("boom " + s) }

// WriteFile touches the file system: never called at seed time.
func WriteFile(path string, n int) []byte { _ = os.WriteFile(path, nil, 0644); return nil }

// MarshalAny takes a non-basic argument: not a candidate.
func MarshalAny(v interface{}) []byte { return nil }
`

func TestEncoderCallsPicksBasicArgumentEncodersOnly(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kv.go"), []byte(encFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	names := map[string]int{}
	for _, c := range EncoderCalls(dir) {
		names[c.Func]++
	}
	for _, want := range []string{"MarshalPair", "EncodeTo", "StringOf", "MarshalBoom"} {
		if names[want] != 3 {
			t.Errorf("%s: %d call sites, want 3 (names %v)", want, names[want], names)
		}
	}
	for _, not := range []string{"WriteFile", "MarshalAny", "Parse"} {
		if names[not] != 0 {
			t.Errorf("%s must not be called at seed time", not)
		}
	}
}

func TestEncoderCallsNeverForMainPackages(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "m.go"), []byte("package main\nfunc MarshalX(s string) []byte { return nil }\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := EncoderCalls(dir); len(got) != 0 {
		t.Fatalf("main package gave %d calls", len(got))
	}
}

// End to end: the generated seed file compiles, the encoder outputs are among the seeds,
// a panicking or non-returning encoder costs nothing, and no file is written by the helper.
func TestEncoderSeedsEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go tool")
	}
	encoderEndToEnd(t, false)
}

// A seed-time call that never returns costs its time limit once, and the target stays validated.
// Slow (minutes: the abandoned goroutine keeps a core busy in every harness run), so opt in with
// CRBXFZ_SLOW_TESTS=1.
func TestEncoderSeedsSpinningEncoderIsAbandoned(t *testing.T) {
	if testing.Short() || os.Getenv("CRBXFZ_SLOW_TESTS") == "" {
		t.Skip("slow; set CRBXFZ_SLOW_TESTS=1")
	}
	encoderEndToEnd(t, true)
}

const encSpin = `
// MarshalSpin never returns for a non-empty string: the seed-time call must give up.
func MarshalSpin(s string) []byte {
	for len(s) > 0 {
	}
	return nil
}
`

func encoderEndToEnd(t *testing.T, spin bool) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fixture := encFixture
	if spin {
		fixture += encSpin
	}
	for name, body := range map[string]string{"go.mod": "module example.com/kv\n\ngo 1.12\n", "kv.go": fixture} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := discover.Scan(discover.Options{Root: root, Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	if err := Generate(root, res.Targets, Options{}); err != nil {
		t.Fatal(err)
	}
	Validate(root, res.Targets, t.Logf)
	var parse bool
	for _, tg := range res.Targets {
		if tg.Name == "Parse" {
			parse = true
			if tg.Status != StatusValidated {
				t.Fatalf("Parse status %s: %s", tg.Status, tg.StatusNote)
			}
			src, err := os.ReadFile(filepath.Join(root, tg.HarnessDir, "crbxfz_seeds_test.go"))
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"crbxfzEncoderSeeds", "recover()", "time.After", "target.MarshalPair("} {
				if !strings.Contains(string(src), want) {
					t.Errorf("seed file lacks %q", want)
				}
			}
			if strings.Contains(string(src), "WriteFile") {
				t.Error("the side-effecting function is called")
			}
		}
	}
	if !parse {
		t.Fatal("no Parse target")
	}
	if _, err := os.Stat(filepath.Join(root, "a")); err == nil {
		t.Error("a file was written by a seed-time call")
	}
}
