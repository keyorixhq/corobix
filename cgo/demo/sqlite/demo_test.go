// Real-world demo: run the cgo oracles against mattn/go-sqlite3 v1.14.47,
// the cgo SQLite driver. Short runs. Every result is printed as words and
// numbers; see docs/FINDINGS.md for the interpretation.
package sqlitedemo

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/cgo/boundary"
	"github.com/keyorixhq/corobix/cgo/conc"
	"github.com/keyorixhq/corobix/cgo/rss"

	sqlite3 "github.com/mattn/go-sqlite3"
)

func open(t testing.TB, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// 1. Leak: open, use and close a database over and over.
func TestLeakOpenCloseChurn(t *testing.T) {
	rep := rss.Leak(func() {
		db, err := sql.Open("sqlite3", ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		db.Exec("CREATE TABLE t(v)")
		db.Exec("INSERT INTO t VALUES (1)")
		var n int
		db.QueryRow("SELECT count(*) FROM t").Scan(&n)
		db.Close()
	}, rss.LeakOpts{Warmup: 5000, Iters: 100000})
	t.Logf("open/close churn: C-side %.1f B/iter (second half %.1f), fd %.5f/iter, thread delta %d, words %v", rep.CSideBytesPerIter, rep.LateBytesPerIter, rep.FDPerIter, rep.ThreadDelta, rep.Words)
}

// 1b. Leak: one connection, many prepared statements with bound parameters.
func TestLeakPreparedStatements(t *testing.T) {
	db := open(t, ":memory:")
	defer db.Close()
	db.SetMaxOpenConns(1)
	i := 0
	rep := rss.Leak(func() {
		var n int
		i++
		db.QueryRow("SELECT ?+1", i).Scan(&n)
	}, rss.LeakOpts{Warmup: 2000, Iters: 100000})
	t.Logf("prepared statements: C-side %.1f B/iter (second half %.1f), fd %.5f/iter, thread delta %d, words %v", rep.CSideBytesPerIter, rep.LateBytesPerIter, rep.FDPerIter, rep.ThreadDelta, rep.Words)
}

// 2. File descriptors: file-backed database opened and closed.
func TestLeakFileDescriptors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.db")
	rep := rss.Leak(func() {
		db, err := sql.Open("sqlite3", path)
		if err != nil {
			t.Fatal(err)
		}
		db.Exec("CREATE TABLE IF NOT EXISTS t(v)")
		db.Close()
	}, rss.LeakOpts{Warmup: 1000, Iters: 20000})
	t.Logf("file db open/close: C-side %.1f B/iter (second half %.1f), fd %.5f/iter, thread delta %d, words %v", rep.CSideBytesPerIter, rep.LateBytesPerIter, rep.FDPerIter, rep.ThreadDelta, rep.Words)
}

// 3. Threads: many slow queries at once pin one native thread each.
func TestThreadFlood(t *testing.T) {
	slow := "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<1000000) SELECT count(*) FROM c"
	for _, limit := range []int{4, 0} { // bounded first: threads, once created, stay for a while
		db := open(t, "file::memory:?cache=shared")
		if limit > 0 {
			db.SetMaxOpenConns(limit)
		}
		rep := rss.Flood(48, func() {
			var n int
			db.QueryRow(slow).Scan(&n)
		}, 24)
		db.Close()
		t.Logf("48 slow queries, MaxOpenConns=%d: baseline %d peak %d exceeded=%v", limit, rep.Baseline, rep.Peak, rep.Exceeded)
	}
}

// 4. Embedded NUL: SQL text with a NUL in it.
func TestNULInSQLText(t *testing.T) {
	db := open(t, ":memory:")
	defer db.Close()
	db.SetMaxOpenConns(1)
	run := func(s string) int {
		db.Exec("DROP TABLE IF EXISTS t")
		db.Exec("CREATE TABLE t(v)")
		db.Exec(s)
		var n int
		db.QueryRow("SELECT count(*) FROM t").Scan(&n)
		return n
	}
	// Intended meaning: every statement in the text runs (2 rows), or none does.
	model := func(s string) int {
		if strings.Contains(s, "\x00") {
			return 0
		}
		return strings.Count(s, "INSERT")
	}
	seeds := []string{"INSERT INTO t VALUES (1); INSERT INTO t VALUES (2)", "INSERT INTO t VALUES (1)"}
	fs := boundary.NULDiff(run, model, seeds)
	// Report counts only: how many variants differ, and whether any of them ran
	// a statement from after the NUL.
	t.Logf("SQL text with embedded NUL: %d disagreeing variants over %d seeds", len(fs), len(seeds))
	two := "INSERT INTO t VALUES (1);\x00INSERT INTO t VALUES (2)"
	t.Logf("rows after '<stmt1>;<NUL><stmt2>': %d (model says 0 or 2)", run(two))
}

// NUL in a bound text parameter: must round-trip.
func TestNULInBoundText(t *testing.T) {
	db := open(t, ":memory:")
	defer db.Close()
	db.SetMaxOpenConns(1)
	rt := func(s string) string {
		var out string
		if err := db.QueryRow("SELECT ?", s).Scan(&out); err != nil {
			return "error"
		}
		return out
	}
	seeds := []string{"abc", "a..b", ""}
	fs := boundary.NULDiff(rt, func(s string) string { return s }, seeds)
	t.Logf("bound text parameter with embedded NUL: %d disagreeing variants over %d seeds", len(fs), len(seeds))
}

// 5. Size sweep: a blob parameter of every critical length is bound.
func TestBlobLengthSweep(t *testing.T) {
	db := open(t, ":memory:")
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.Exec("CREATE TABLE b(x BLOB)")
	probe := func(buf []byte) (int64, error) {
		db.Exec("DELETE FROM b")
		if _, err := db.Exec("INSERT INTO b VALUES (?)", buf); err != nil {
			return 0, err // refused (e.g. string or blob too big): correct
		}
		var n int64
		if err := db.QueryRow("SELECT length(x) FROM b").Scan(&n); err != nil {
			return 0, err
		}
		return n, nil
	}
	fs := boundary.SizeSweep(probe, []uint64{1<<15 - 1, 1 << 15, 1<<16 - 1, 1 << 16, 1<<16 + 1})
	t.Logf("blob sweep up to 2^16+1 (really bound, small): findings %v", boundary.Findings(fs))
	fs = boundary.SizeSweep(probe, []uint64{1 << 31, 1<<31 + 1, 1 << 32, 1<<32 + 1})
	t.Logf("blob sweep 2^31..2^32+1 (virtual, refused or exact is correct): findings %v", fs)
}

// 6. Concurrency: serial answers against parallel answers.
func TestParallelEqualsSerial(t *testing.T) {
	db := open(t, "file::memory:?cache=shared")
	defer db.Close()
	inputs := make([]int, 40)
	for i := range inputs {
		inputs[i] = i
	}
	fs := conc.Differential(8, 300, inputs, func(i int) string {
		var s string
		if err := db.QueryRow("SELECT ?||'-'||?", i, i*7).Scan(&s); err != nil {
			return "error"
		}
		return s
	})
	t.Logf("8 workers x 300 rounds x 40 inputs: %d disagreeing inputs", len(fs))
}

// 7. Callback: a panic in a user-defined SQL function unwinds through SQLite's C frames.
func TestPanicInUserFunction(t *testing.T) {
	sql.Register("sqlite3_boom", &sqlite3.SQLiteDriver{ConnectHook: func(c *sqlite3.SQLiteConn) error {
		return c.RegisterFunc("boom", func() int { panic("user function failed") }, true)
	}})
	path := filepath.Join(t.TempDir(), "p.db")
	a, _ := sql.Open("sqlite3_boom", path)
	defer a.Close()
	a.Exec("CREATE TABLE t(v)")
	a.Exec("INSERT INTO t VALUES (1)")
	b, _ := sql.Open("sqlite3", path+"?_busy_timeout=0")
	defer b.Close()
	locked := func() int {
		if _, err := b.Exec("INSERT INTO t VALUES (2)"); err != nil && strings.Contains(err.Error(), "locked") {
			return 1
		}
		return 0
	}
	rep := boundary.PanicThroughC(func() {
		var n int
		a.QueryRow("SELECT boom() FROM t").Scan(&n)
	}, locked, func() {})
	t.Logf("panic in user function: recovered=%v other connection locked out=%d words=%v", rep.Recovered, rep.Live, rep.Words)
	_ = fmt.Sprint()
}

// Characterise the churn finding: is it SQLite memory that was never freed, or
// allocator retention? SQLite counts its own live bytes; RSS does not know.
func TestChurnIsSQLiteMemoryOrAllocator(t *testing.T) {
	churn := func(n int) {
		for i := 0; i < n; i++ {
			db, _ := sql.Open("sqlite3", ":memory:")
			db.Exec("CREATE TABLE t(v)")
			db.Exec("INSERT INTO t VALUES (1)")
			var c int
			db.QueryRow("SELECT count(*) FROM t").Scan(&c)
			db.Close()
		}
	}
	churn(1000)
	m0 := MemoryUsed()
	r0 := rss.Take()
	churn(20000)
	m1 := MemoryUsed()
	r1 := rss.Take()
	churn(60000)
	m2 := MemoryUsed()
	r2 := rss.Take()
	t.Logf("sqlite3_memory_used: %d -> %d -> %d bytes", m0, m1, m2)
	t.Logf("footprint growth per iteration: first 20k %.1f B, next 60k %.1f B", float64(r1.RSS-r0.RSS)/20000, float64(r2.RSS-r1.RSS)/60000)
}

func TestPanicLockDebug(t *testing.T) {
	path := filepath.Join(t.TempDir(), "q.db")
	a, _ := sql.Open("sqlite3_boom", path)
	defer a.Close()
	a.Exec("CREATE TABLE t(v)")
	a.Exec("INSERT INTO t VALUES (1)")
	func() {
		defer func() { recover() }()
		var n int
		a.QueryRow("SELECT boom() FROM t").Scan(&n)
	}()
	b, _ := sql.Open("sqlite3", path+"?_busy_timeout=0")
	defer b.Close()
	_, err := b.Exec("INSERT INTO t VALUES (2)")
	t.Logf("second connection write after the panic: error present=%v", err != nil)
	if err != nil {
		t.Logf("error class: %s", strings.Split(err.Error(), ":")[0])
	}
	st := a.Stats()
	t.Logf("pool of the panicked connection: open=%d inUse=%d", st.OpenConnections, st.InUse)
}

// Isolate the churn: the same open/use/close loop without database/sql. If the
// growth stays, it is SQLite or the allocator; if it goes, it was Go-side.
func TestChurnDirectCAPI(t *testing.T) {
	rep := rss.Leak(ChurnC, rss.LeakOpts{Warmup: 2000, Iters: 100000})
	t.Logf("direct C API open/use/close: C-side %.1f B/iter (second half %.1f), words %v", rep.CSideBytesPerIter, rep.LateBytesPerIter, rep.Words)
	rep = rss.Leak(ChurnC, rss.LeakOpts{Warmup: 2000, Iters: 400000, Samples: 20})
	t.Logf("direct C API, 4x longer: C-side %.1f B/iter (second half %.1f), words %v", rep.CSideBytesPerIter, rep.LateBytesPerIter, rep.Words)
}
