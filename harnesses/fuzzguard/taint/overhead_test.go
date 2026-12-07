package taint_test

// V4 workload: a small mixed target (parse, stat, sql query, log line).
// TAINT_EMBED=1 embeds the marker in every input (case c); =2 also lets it reach
// os.Stat as an Expect-ed flow (case d); unset = case b.

import (
	"context"
	"io"
	"log"
	"os"
	"strings"
	"testing"

	"fuzzcorpus/fuzzguard/taint"
)

func FuzzOverhead(f *testing.F) {
	f.Add("seed")
	db := openDB(f)
	lg := log.New(io.Discard, "", 0)
	mode := os.Getenv("TAINT_EMBED")
	embed := mode != ""
	if mode == "2" {
		taint.Expect(taint.Path, "overhead case d")
	}
	f.Fuzz(func(t *testing.T, s string) {
		in := s
		if embed {
			in = taint.Str(s)
		}
		fields := strings.Fields(in)
		_, _ = os.Stat("/etc/hostname")
		if mode == "2" {
			_, _ = os.Stat("/nonexistent/" + in)
		}
		rows, err := db.QueryContext(context.Background(), "SELECT a FROM t WHERE n = ?", len(fields))
		if err == nil {
			rows.Close()
		}
		lg.Printf("n=%d", len(fields))
	})
}

// BenchmarkOverhead measures the same workload deterministically (the fuzz
// engine's execs/s varied ~10x between identical runs on a shared host, so the
// pre-registered metric alone cannot resolve a 10% effect; this was added after
// seeing that noise and is labelled so in the report).
func benchWorkload(b *testing.B, mode string) {
	db := openDB(b)
	lg := log.New(io.Discard, "", 0)
	if mode == "2" {
		taint.Expect(taint.Path, "overhead case d")
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		in := "seed input here"
		if mode != "" {
			in = taint.Str(in)
		}
		fields := strings.Fields(in)
		_, _ = os.Stat("/etc/hostname")
		if mode == "2" {
			_, _ = os.Stat("/nonexistent/" + in)
		}
		rows, err := db.QueryContext(context.Background(), "SELECT a FROM t WHERE n = ?", len(fields))
		if err == nil {
			rows.Close()
		}
		lg.Printf("n=%d", len(fields))
	}
}

func BenchmarkOverhead(b *testing.B) { benchWorkload(b, os.Getenv("TAINT_EMBED")) }
