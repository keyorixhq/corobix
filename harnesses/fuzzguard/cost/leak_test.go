package cost

import (
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

var keep []*os.File

func TestGoroutineLeakPlantedFlagged(t *testing.T) {
	f, got := capture()
	stop := make(chan struct{})
	defer close(stop)
	AssertNoGoroutineLeak(f, "planted", LeakOpts{Settle: 100 * time.Millisecond}, func() {
		go func() { <-stop }()
	})
	if !strings.HasPrefix(*got, "GOROUTINE-LEAK") {
		t.Fatalf("planted goroutine leak not flagged: %q", *got)
	}
}

func TestGoroutineControlsPass(t *testing.T) {
	f, got := capture()
	// finishes promptly after fn returns (async cleanup within the settle window)
	AssertNoGoroutineLeak(f, "async-cleanup", LeakOpts{Settle: time.Second}, func() {
		go func() { time.Sleep(50 * time.Millisecond) }()
	})
	if *got != "" {
		t.Fatalf("control flagged: %q", *got)
	}
	// joined work
	AssertNoGoroutineLeak(f, "joined", LeakOpts{}, func() {
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() { defer wg.Done() }()
		}
		wg.Wait()
	})
	if *got != "" {
		t.Fatalf("joined control flagged: %q", *got)
	}
}

func TestGoroutineIgnoreOption(t *testing.T) {
	f, got := capture()
	stop := make(chan struct{})
	defer close(stop)
	AssertNoGoroutineLeak(f, "ignored", LeakOpts{Settle: 50 * time.Millisecond, Ignore: []string{"TestGoroutineIgnoreOption"}}, func() {
		go func() { <-stop }()
	})
	if *got != "" {
		t.Fatalf("ignored creator flagged: %q", *got)
	}
}

func TestFDLeakPlantedFlagged(t *testing.T) {
	if OpenFDs() < 0 {
		t.Skip("no fd listing on this platform")
	}
	f, got := capture()
	AssertNoFDLeak(f, "planted", LeakOpts{Settle: 50 * time.Millisecond}, func() {
		for i := 0; i < 8; i++ {
			fh, err := os.Open(os.DevNull)
			if err != nil {
				t.Fatal(err)
			}
			keep = append(keep, fh) // held: a real leak
		}
	})
	if !strings.HasPrefix(*got, "FD-LEAK") {
		t.Fatalf("planted fd leak not flagged: %q", *got)
	}
	for _, fh := range keep {
		_ = fh.Close()
	}
	keep = nil
}

func TestFDControlPasses(t *testing.T) {
	if OpenFDs() < 0 {
		t.Skip("no fd listing on this platform")
	}
	f, got := capture()
	AssertNoFDLeak(f, "closed", LeakOpts{}, func() {
		for i := 0; i < 64; i++ {
			fh, err := os.Open(os.DevNull)
			if err != nil {
				t.Fatal(err)
			}
			_ = fh.Close()
		}
	})
	if *got != "" {
		t.Fatalf("control flagged: %q", *got)
	}
}
