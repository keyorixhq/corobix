package taint_test

// V2 (planted defects) and V3 (negative controls) from PREREG.md.
// Run with: taint/taintgo test ./taint/

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"fuzzcorpus/fuzzguard/taint"
)

// ---- stub sql driver -------------------------------------------------------

type stubDrv struct{}
type stubConn struct{}
type stubStmt struct{}
type stubRows struct{}

func (stubDrv) Open(string) (driver.Conn, error)            { return stubConn{}, nil }
func (stubConn) Prepare(q string) (driver.Stmt, error)      { return stubStmt{}, nil }
func (stubConn) Close() error                               { return nil }
func (stubConn) Begin() (driver.Tx, error)                  { return nil, errors.New("no tx") }
func (stubStmt) Close() error                               { return nil }
func (stubStmt) NumInput() int                              { return -1 }
func (stubStmt) Exec([]driver.Value) (driver.Result, error) { return driver.RowsAffected(0), nil }
func (stubStmt) Query([]driver.Value) (driver.Rows, error)  { return stubRows{}, nil }
func (stubRows) Columns() []string                          { return []string{"a"} }
func (stubRows) Close() error                               { return nil }
func (stubRows) Next([]driver.Value) error                  { return io.EOF }

func init() { sql.Register("taintstub", stubDrv{}) }

func openDB(t testing.TB) *sql.DB {
	db, err := sql.Open("taintstub", "")
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// ---- planted defects -------------------------------------------------------

func p1Exec(in string) { _ = exec.Command(in, "-x").Run() }
func p2Open(in string) {
	f, err := os.Open(in)
	if err == nil {
		f.Close()
	}
}
func p3Dial(in string) {
	d := net.Dialer{Timeout: 50 * time.Millisecond}
	c, err := d.Dial("tcp", in+":9")
	if err == nil {
		c.Close()
	}
}
func p4Query(db *sql.DB, in string) {
	rows, err := db.Query("SELECT a FROM t WHERE n = '" + in + "'")
	if err == nil {
		rows.Close()
	}
}
func p5Cond(in string) {
	if strings.HasPrefix(in, "GO") || strings.Contains(in, "GO") {
		p2Open(in)
	}
}
func p6Hex(in string) { p2Open("/nonexistent/" + hex.EncodeToString([]byte(in))) }

func run(t *testing.T, name string, want taint.Class, fn func(string)) {
	t.Helper()
	taint.Reset()
	fn(taint.Str("seed"))
	got, _ := taint.Flows()
	for _, v := range got {
		if v.Class == want {
			t.Logf("%s: detected %s via %s form=%s", name, v.Class, v.Op, v.Form)
			return
		}
	}
	t.Errorf("%s: want class %s, got %v", name, want, taint.Summary(got))
}

func TestPlanted(t *testing.T) {
	taint.RequireOverlay(t.Fatalf)
	db := openDB(t)
	run(t, "P1 exec", taint.Command, p1Exec)
	run(t, "P2 open", taint.Path, p2Open)
	run(t, "P3 dial", taint.Host, p3Dial)
	run(t, "P4 query", taint.Query, func(s string) { p4Query(db, s) })
	run(t, "P6 hex-encoded path", taint.Path, p6Hex)
}

func TestPlantedHTTPAndTemplate(t *testing.T) {
	taint.RequireOverlay(t.Fatalf)
	taint.Reset()
	c := &http.Client{Timeout: 100 * time.Millisecond}
	_, _ = c.Get("http://" + taint.Str("a") + ".invalid/x")
	fl, _ := taint.Flows()
	if !strings.Contains(taint.Summary(fl), "host") {
		t.Errorf("http host flow not detected: %v", taint.Summary(fl))
	}
}

// ---- negative controls -----------------------------------------------------

func neg(t *testing.T, name string, fn func(string)) {
	t.Helper()
	taint.Reset()
	iters := 2000
	if v := os.Getenv("TAINT_NEG_ITERS"); v != "" {
		iters, _ = strconv.Atoi(v) // PREREG V3 uses 100000
	}
	for i := 0; i < iters; i++ {
		fn(taint.Str(strings.Repeat("x", i%7)))
	}
	got, _ := taint.Flows()
	for _, v := range got {
		if v.Class != taint.URLTail && v.Class != taint.Log {
			t.Errorf("%s: false positive: %s", name, v)
		}
	}
}

func TestNegativeControls(t *testing.T) {
	taint.RequireOverlay(t.Fatalf)
	db := openDB(t)
	dir := t.TempDir()
	const_ := filepath.Join(dir, "const.txt")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "echo") }))
	defer srv.Close()
	neg(t, "N1 bound param", func(in string) {
		rows, err := db.Query("SELECT a FROM t WHERE n = ?", in)
		if err == nil {
			rows.Close()
		}
	})
	neg(t, "N2 file content", func(in string) { _ = os.WriteFile(const_, []byte(in), 0o600) })
	neg(t, "N3 hashed path component", func(in string) {
		h := sha256.Sum256([]byte(in))
		_, _ = os.Stat(filepath.Join(dir, hex.EncodeToString(h[:])))
	})
	neg(t, "N4 compare/err/response", func(in string) {
		_ = errors.New("bad: " + in)
		_ = len(in) > 3 && in == "x"
		resp, err := http.Post(srv.URL, "text/plain", strings.NewReader(in))
		if err == nil {
			resp.Body.Close()
		}
	})
	neg(t, "N5 constants", func(in string) {
		_ = in
		_, _ = os.Stat(const_)
		_ = exec.Command("true").Run()
	})
	// N6: marker in URL query of a fixed host is urltail, recorded, not fatal.
	taint.Reset()
	resp, err := http.Get(srv.URL + "/?q=" + taint.Str("a"))
	if err == nil {
		resp.Body.Close()
	}
	fl, _ := taint.Flows()
	if taint.Summary(fl) != "urltail:1" {
		t.Errorf("N6: want urltail:1, got %q", taint.Summary(fl))
	}
	var fatalMsg string
	taint.Check(func(f string, a ...any) { fatalMsg = f })
	if fatalMsg != "" {
		t.Errorf("N6: urltail must not be fatal")
	}
}

func TestLogIsRecordedNotFatal(t *testing.T) {
	taint.RequireOverlay(t.Fatalf)
	taint.Reset()
	log.New(io.Discard, "", 0).Printf("got %s", taint.Str("a")) // discard logger short-circuits; use a real writer
	var sb strings.Builder
	log.New(&sb, "", 0).Printf("got %s", taint.Str("a"))
	fl, _ := taint.Flows()
	if taint.Summary(fl) != "log:1" {
		t.Errorf("want log:1, got %q", taint.Summary(fl))
	}
	called := false
	taint.Check(func(string, ...any) { called = true })
	if called {
		t.Error("log must not be fatal by default")
	}
}

func TestExpectAndAllowKeepFlows(t *testing.T) {
	taint.RequireOverlay(t.Fatalf)
	taint.Reset()
	done := taint.Expect(taint.Path, "test opens its argument")
	p2Open(taint.Str("a"))
	done()
	taint.ResetRules()
	bad, ok := taint.Flows()
	if len(bad) != 0 || len(ok) != 1 || !strings.HasPrefix(ok[0].Reason, "Expect:") {
		t.Fatalf("Expect: unexpected=%d allowed=%d", len(bad), len(ok))
	}
	taint.ResetRules()
	// after done(), the same flow is unexpected again
	taint.Reset()
	p2Open(taint.Str("a"))
	bad, _ = taint.Flows()
	if len(bad) != 1 {
		t.Fatalf("after Expect scope ended want 1 unexpected, got %d", len(bad))
	}
	// Allow by op glob + frame
	taint.Reset()
	taint.Allow(taint.Rule{Class: taint.Path, Op: "os.*", Frame: "p2Open", Why: "planted, allowed"})
	p2Open(taint.Str("a"))
	bad, ok = taint.Flows()
	if len(bad) != 0 || len(ok) != 1 {
		t.Fatalf("Allow: unexpected=%d allowed=%d", len(bad), len(ok))
	}
}

// Fuzz target for P5 (needs the fuzzer to find the "GO" condition) and the
// negative control under the real engine.
func FuzzPlantedConditional(f *testing.F) {
	f.Add("seed")
	f.Fuzz(func(t *testing.T, s string) {
		taint.RequireOverlay(t.Fatalf)
		taint.Reset()
		defer taint.Check(t.Fatalf)
		p5Cond(taint.Str(s))
	})
}

func FuzzNegative(f *testing.F) {
	f.Add("seed")
	dir := f.TempDir()
	db := openDB(f)
	f.Fuzz(func(t *testing.T, s string) {
		taint.RequireOverlay(t.Fatalf)
		taint.Reset()
		defer taint.Check(t.Fatalf)
		in := taint.Str(s)
		rows, err := db.QueryContext(context.Background(), "SELECT a FROM t WHERE n = ?", in)
		if err == nil {
			rows.Close()
		}
		_ = os.WriteFile(filepath.Join(dir, "c"), []byte(in), 0o600)
	})
}

func TestRootRule(t *testing.T) {
	taint.RequireOverlay(t.Fatalf)
	dir := t.TempDir()
	taint.Reset()
	taint.ResetRules()
	defer taint.ResetRules()
	taint.Allow(taint.Rule{Class: taint.Path, Root: dir, Why: "confined"})
	p2Open(filepath.Join(dir, taint.Marker()))       // inside: allowed
	p2Open(filepath.Join(dir, "..", taint.Marker())) // escapes: unexpected
	p2Open("/" + taint.Marker())                     // absolute: unexpected
	bad, ok := taint.Flows()
	if len(ok) != 1 || len(bad) != 2 {
		t.Fatalf("Root: allowed=%d unexpected=%d (want 1/2)", len(ok), len(bad))
	}
	// glob root
	taint.Reset()
	taint.ResetRules()
	taint.Allow(taint.Rule{Class: taint.Path, Root: filepath.Join(dir, "x-*"), Why: "glob"})
	p2Open(filepath.Join(dir, "x-123", "sub", taint.Marker()))
	_, ok = taint.Flows()
	if len(ok) != 1 {
		t.Fatalf("glob root: allowed=%d", len(ok))
	}
}
