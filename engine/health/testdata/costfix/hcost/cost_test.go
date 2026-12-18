package hcost

import (
	"bytes"
	"os"
	"runtime"
	"testing"
	"time"

	"example.com/costfix/lib"
)

// Cost oracles of a harness: time, memory, goroutines, disk. None checks the network.

func TestCostTime(t *testing.T) {
	in := bytes.Repeat([]byte("ab"), 8<<10) // 16 KiB
	start := time.Now()
	lib.Scan(in)
	if d := time.Since(start); d > 30*time.Millisecond {
		t.Fatalf("Scan took %v on 16 KiB: not linear", d)
	}
}

func TestCostMemory(t *testing.T) {
	in := bytes.Repeat([]byte("ab"), 4<<10) // 8 KiB
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	lib.Scan(in)
	runtime.ReadMemStats(&b)
	if d := b.TotalAlloc - a.TotalAlloc; d > uint64(len(in)) {
		t.Fatalf("Scan allocated %d bytes for %d input bytes", d, len(in))
	}
}

func TestCostGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	for i := 0; i < 5; i++ {
		lib.Scan([]byte("abxxx"))
	}
	time.Sleep(20 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("goroutines %d -> %d", before, after)
	}
}

func TestCostDisk(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	lib.Scan(bytes.Repeat([]byte("x"), 1024))
	if es, _ := os.ReadDir(dir); len(es) != 0 {
		t.Fatalf("Scan left %d files in the temp dir", len(es))
	}
}
