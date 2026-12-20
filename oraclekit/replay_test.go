package oraclekit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func corpus(t *testing.T, files map[string]string) string {
	t.Helper()
	d := t.TempDir()
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(d, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func kinds(r ReplayReport) string {
	var k []string
	for _, f := range r.Findings {
		k = append(k, f.Kind)
	}
	return strings.Join(k, ",")
}

func baseFiles() map[string]string {
	m := map[string]string{}
	for i := 0; i < 30; i++ {
		m[fmt.Sprintf("f%02d", i)] = fmt.Sprintf("input-%d", i)
	}
	return m
}

func TestReplayGreen(t *testing.T) {
	d := corpus(t, baseFiles())
	rep, err := Replay(ReplayOpts{Dir: d, Run: func(string, []byte) error { return fmt.Errorf("rejected") }})
	if err != nil || rep.Err() != nil || rep.Inputs != 30 {
		t.Fatalf("err=%v findings=%v inputs=%d", err, rep.Findings, rep.Inputs)
	}
}

func TestReplayLeakedGoroutineRedGreen(t *testing.T) {
	files := baseFiles()
	files["f15"] = "LEAK"
	d := corpus(t, files)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	defer func() { close(stop); wg.Wait() }()
	run := func(leak bool) func(string, []byte) error {
		return func(_ string, b []byte) error {
			if leak && string(b) == "LEAK" {
				wg.Add(1)
				go func() { defer wg.Done(); <-stop }()
			}
			return nil
		}
	}
	rep, err := Replay(ReplayOpts{Dir: d, Run: run(true), Settle: 50 * time.Millisecond})
	if err != nil || kinds(rep) != "goroutine" || !strings.HasPrefix(rep.Findings[0].File, "f15@") {
		t.Fatalf("red: err=%v findings=%v", err, rep.Findings)
	}
	rep, _ = Replay(ReplayOpts{Dir: d, Run: run(false), Settle: 50 * time.Millisecond})
	if rep.Err() != nil {
		t.Fatalf("green (no plant): %v", rep.Err())
	}
}

func TestReplaySlowInputRedGreen(t *testing.T) {
	files := baseFiles()
	files["f07"] = "SLOW"
	d := corpus(t, files)
	run := func(slow bool) func(string, []byte) error {
		return func(_ string, b []byte) error {
			if slow && string(b) == "SLOW" {
				time.Sleep(150 * time.Millisecond)
			}
			return nil
		}
	}
	rep, _ := Replay(ReplayOpts{Dir: d, Run: run(true)})
	if kinds(rep) != "slow" || !strings.HasPrefix(rep.Findings[0].File, "f07@") {
		t.Fatalf("red: %v", rep.Findings)
	}
	rep, _ = Replay(ReplayOpts{Dir: d, Run: run(false)})
	if rep.Err() != nil {
		t.Fatalf("green: %v", rep.Err())
	}
}

func TestReplayPanicsAndCounter(t *testing.T) {
	files := baseFiles()
	files["f03"] = "PANIC"
	files["f20"] = "RECOVERED"
	d := corpus(t, files)
	var recovered uint64
	rep, _ := Replay(ReplayOpts{
		Dir:    d,
		Panics: func() uint64 { return recovered },
		Run: func(_ string, b []byte) error {
			switch string(b) {
			case "PANIC":
				panic("secret-token-in-panic-value")
			case "RECOVERED":
				recovered++
			}
			return nil
		},
	})
	if kinds(rep) != "panic,recovered-panic" {
		t.Fatalf("got %v", rep.Findings)
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.String(), "secret-token") {
			t.Fatalf("finding leaks the panic value: %s", f)
		}
	}
}

var retained [][]byte

func TestReplayHeapGrowth(t *testing.T) {
	d := corpus(t, baseFiles())
	retained = nil
	defer func() { retained = nil }()
	rep, _ := Replay(ReplayOpts{
		Dir: d, HeapWindow: 10, HeapGrowth: 8 << 20,
		Run: func(string, []byte) error { retained = append(retained, make([]byte, 2<<20)); return nil },
	})
	if !strings.Contains(kinds(rep), "heap") {
		t.Fatalf("red: %v", rep.Findings)
	}
	retained = nil
	rep, _ = Replay(ReplayOpts{Dir: d, HeapWindow: 10, HeapGrowth: 8 << 20, Run: func(string, []byte) error { _ = make([]byte, 2<<20); return nil }})
	if rep.Err() != nil {
		t.Fatalf("green: %v", rep.Findings)
	}
}

func TestFindingsHideBytes(t *testing.T) {
	d := corpus(t, map[string]string{"x": "TOPSECRETBYTES"})
	rep, _ := Replay(ReplayOpts{Dir: d, Run: func(string, []byte) error { panic("p") }})
	if len(rep.Findings) != 1 || strings.Contains(rep.Findings[0].String(), "TOPSECRET") || !strings.Contains(rep.Findings[0].File, "@") {
		t.Fatalf("%v", rep.Findings)
	}
}

func TestGoFuzzV1Bytes(t *testing.T) {
	b, ok := GoFuzzV1Bytes([]byte("go test fuzz v1\n[]byte(\"a\\x00b\")\n"))
	if !ok || string(b) != "a\x00b" {
		t.Fatalf("%q %v", b, ok)
	}
	if _, ok := GoFuzzV1Bytes([]byte("go test fuzz v1\nint(3)\n")); ok {
		t.Fatal("non-byte arg must be refused")
	}
	d := corpus(t, map[string]string{"a": "go test fuzz v1\nstring(\"hi\")\n", "b": "garbage"})
	rep, _ := Replay(ReplayOpts{Dir: d, Decode: GoFuzzV1Bytes, Run: func(string, []byte) error { return nil }})
	if rep.Inputs != 1 || rep.Skipped != 1 {
		t.Fatalf("%+v", rep)
	}
}
