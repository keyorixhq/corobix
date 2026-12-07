package cost

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func capture() (func(string, ...any), *string) {
	var s string
	return func(f string, a ...any) { s = fmt.Sprintf(f, a...) }, &s
}

var sink []byte

// Planted defect: allocation per iteration grows with the scale, so the total
// is quadratic in k. Must be flagged.
func quadratic(k int) {
	for i := 0; i < k*64; i++ {
		sink = make([]byte, k*64*8)
	}
}

// Control: linear in the scale. Must pass.
func linear(k int) {
	for i := 0; i < k*64; i++ {
		sink = make([]byte, 4096)
	}
}

func TestSuperlinearPlantedDefectFlagged(t *testing.T) {
	f, got := capture()
	AssertNotSuperlinear(f, "planted", Opts{}, quadratic)
	if !strings.HasPrefix(*got, "SUPERLINEAR") {
		t.Fatalf("planted quadratic not flagged: %q", *got)
	}
}

func TestSuperlinearControlPasses(t *testing.T) {
	f, got := capture()
	AssertNotSuperlinear(f, "control", Opts{}, linear)
	if *got != "" {
		t.Fatalf("linear control flagged: %q", *got)
	}
}

func TestExponent(t *testing.T) {
	s := Sweep(quadratic, 1, 2, 4)
	if e := Exponent(s, func(p Sample) uint64 { return p.Bytes }); e < 1.7 || e > 2.3 {
		t.Fatalf("quadratic exponent %.2f", e)
	}
	s = Sweep(linear, 1, 2, 4)
	if e := Exponent(s, func(p Sample) uint64 { return p.Bytes }); e < 0.8 || e > 1.2 {
		t.Fatalf("linear exponent %.2f", e)
	}
}

func TestNetPlantedDialFlaggedAndAllowed(t *testing.T) {
	r := NewNetRecorder("allowed.test:25")
	_, _ = r.DialContext(context.Background(), "tcp", "allowed.test:25")
	f, got := capture()
	r.AssertNoUnexpectedDial(f, "control")
	if *got != "" {
		t.Fatalf("allowed dial flagged: %q", *got)
	}
	// Planted defect: an HTTP fetch through the default client.
	old := http.DefaultTransport
	http.DefaultTransport = r
	defer func() { http.DefaultTransport = old }()
	_, _ = http.Get("http://metadata.invalid/x")
	r.AssertNoUnexpectedDial(f, "planted")
	if !strings.HasPrefix(*got, "UNEXPECTED-DIAL") {
		t.Fatalf("planted dial not flagged: %q", *got)
	}
}

func TestNetAmplification(t *testing.T) {
	a, b := net.Pipe()
	r := NewNetRecorder()
	c := r.WrapConn(a)
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := b.Read(buf); err != nil {
				return
			}
		}
	}()
	_, _ = c.Write(make([]byte, 4000)) // planted: client wrote 4000 B, read 0
	f, got := capture()
	r.AssertBoundedSend(f, "planted", 1024, 2)
	if !strings.HasPrefix(*got, "NET-AMPLIFICATION") {
		t.Fatalf("planted send amplification not flagged: %q", *got)
	}
	*got = ""
	r.AssertBoundedSend(f, "control", 8192, 2)
	if *got != "" {
		t.Fatalf("control flagged: %q", *got)
	}
	_ = a.Close()
	_ = b.Close()
}

func TestDiskPlantedAndControl(t *testing.T) {
	dir, done := TempDir()
	defer done()
	f, got := capture()
	AssertBoundedDisk(f, "planted-bytes", dir, 10, DiskLimits{BaselineBytes: 1024, PerInputByte: 4}, func() {
		_ = os.WriteFile(filepath.Join(dir, "big"), make([]byte, 1<<20), 0o600)
	})
	if !strings.HasPrefix(*got, "DISK-AMPLIFICATION") {
		t.Fatalf("planted write not flagged: %q", *got)
	}
	*got = ""
	AssertBoundedDisk(f, "planted-files", dir, 10, DiskLimits{BaselineBytes: 1 << 30, MaxFiles: 4}, func() {
		for i := 0; i < 8; i++ {
			_ = os.WriteFile(filepath.Join(dir, "f"+string(rune('a'+i))), []byte("x"), 0o600)
		}
	})
	if !strings.HasPrefix(*got, "DISK-FILES") {
		t.Fatalf("planted file scatter not flagged: %q", *got)
	}
	*got = ""
	AssertBoundedDisk(f, "control", dir, 10, DiskLimits{BaselineBytes: 1 << 30, PerInputByte: 4}, func() {
		_ = os.WriteFile(filepath.Join(dir, "small"), []byte("ok"), 0o600)
	})
	if *got != "" {
		t.Fatalf("control flagged: %q", *got)
	}
}
