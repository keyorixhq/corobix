// Regression guards for the five gopsutil panics that existed in v3.24.5 and are
// fixed in v4.26.10, plus positive controls and the known-open zoneinfo case.
//
// Each guard asserts NO panic and a sane return. They are only trusted because
// they go RED against v3.24.5: scripts/redproof-gopsutil-v3.sh rewrites the
// import path in a scratch copy of this file and gopsutil_v4_fuzz_test.go
// (which supplies tcpSeed, zoneinfoMeminfo and knownOpenZoneinfo) and runs
// them against v3.
//
//go:build linux && !gopsutil_v3

package dashdiaglibsfuzz

import (
	"context"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	gopsutilnet "github.com/shirou/gopsutil/v4/net"
)

func guardProc(t *testing.T, files map[string]string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("HOST_PROC", root)
	for rel, body := range files {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func guardNoPanic(t *testing.T, what string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("%s panicked: %v\n%s", what, r, debug.Stack())
		}
	}()
	fn()
}

func guardNetDevFile(t *testing.T, content string) string {
	t.Helper()
	fn := filepath.Join(t.TempDir(), "dev")
	if err := os.WriteFile(fn, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return fn
}

// ---- the five fixed panics (v3 PoCs) ----------------------------------------

func TestGuardV4_NetDevShortLine(t *testing.T) {
	fn := guardNetDevFile(t, "h1\nh2\neth0: 1 2 3\n")
	guardNoPanic(t, "IOCountersByFile(short line)", func() {
		got, _ := gopsutilnet.IOCountersByFile(true, fn)
		if len(got) > 1 {
			t.Fatalf("one data line produced %d entries", len(got))
		}
	})
}

func TestGuardV4_NetDevTooFewLines(t *testing.T) {
	for name, content := range map[string]string{"empty": "", "one line": "only one line\n"} {
		fn := guardNetDevFile(t, content)
		guardNoPanic(t, "IOCountersByFile("+name+")", func() {
			got, _ := gopsutilnet.IOCountersByFile(true, fn)
			if len(got) != 0 {
				t.Fatalf("%s produced %d entries", name, len(got))
			}
		})
	}
}

func TestGuardV4_DiskPartitionsShortMountinfo(t *testing.T) {
	guardProc(t, map[string]string{
		"1/mountinfo": "a b c - ext3 dev\n",
		"filesystems": "nodev\text3\n",
	})
	guardNoPanic(t, "PartitionsWithContext(short mountinfo)", func() {
		got, _ := disk.PartitionsWithContext(context.Background(), true)
		if len(got) != 0 {
			t.Fatalf("malformed mountinfo line produced %d partitions", len(got))
		}
	})
}

func TestGuardV4_NetUnixSixFieldLine(t *testing.T) {
	guardProc(t, map[string]string{"net/unix": "header\n0: 1 2 3 4 5\n"})
	guardNoPanic(t, "ConnectionsWithContext(unix, 6 fields)", func() {
		got, _ := gopsutilnet.ConnectionsWithContext(context.Background(), "unix")
		if len(got) > 1 {
			t.Fatalf("one truncated row produced %d connections", len(got))
		}
	})
}

func TestGuardV4_SwapsShortHeader(t *testing.T) {
	guardProc(t, map[string]string{"swaps": "Filename X Size\n"})
	guardNoPanic(t, "SwapDevicesWithContext(3-field header)", func() {
		got, _ := mem.SwapDevicesWithContext(context.Background())
		if len(got) != 0 {
			t.Fatalf("header-only file produced %d devices", len(got))
		}
	})
}

// ---- known-open: calculateAvailVmem blank zoneinfo line ---------------------
//
// Recorded, not fixed, not reported. Passes only while v4 still panics with
// exactly this fingerprint; if upstream fixes it the test fails and the
// tolerance in gopsutil_v4_fuzz_test.go must be removed.
func TestKnownOpenV4_ZoneinfoBlankLine(t *testing.T) {
	guardProc(t, map[string]string{
		"meminfo":  zoneinfoMeminfo,
		"zoneinfo": "\n",
	})
	var recovered any
	var stack []byte
	func() {
		defer func() {
			if r := recover(); r != nil {
				recovered, stack = r, debug.Stack()
			}
		}()
		_, _ = mem.VirtualMemoryWithContext(context.Background())
	}()
	if recovered == nil {
		t.Fatal("known-open zoneinfo panic no longer reproduces: upstream fixed it; remove the tolerance")
	}
	if !knownOpenZoneinfo(recovered, stack) {
		t.Fatalf("panicked, but not with the recorded fingerprint (index out of range in calculateAvailVmem): %v", recovered)
	}
	if !strings.Contains(string(stack), "mem_linux.go") {
		t.Fatalf("fingerprint stack does not point at mem_linux.go:\n%s", stack)
	}
}

// ---- positive controls: the harness really reaches gopsutil's parsers -------

func TestPositiveControl_NetDevParsed(t *testing.T) {
	fn := guardNetDevFile(t, "Inter-|   Receive\n face |bytes\n  eth0: 1234 5 0 0 0 0 0 0 4321 6 0 0 0 0 0 0\n")
	got, err := gopsutilnet.IOCountersByFile(true, fn)
	if err != nil || len(got) != 1 || got[0].Name != "eth0" || got[0].BytesRecv != 1234 || got[0].BytesSent != 4321 {
		t.Fatalf("parser not reached or wrong: %+v err=%v", got, err)
	}
}

func TestPositiveControl_HostProcNetDevViaIOCounters(t *testing.T) {
	guardProc(t, map[string]string{"net/dev": "Inter-|   Receive\n face |bytes\n  eth0: 77 5 0 0 0 0 0 0 88 6 0 0 0 0 0 0\n"})
	got, err := gopsutilnet.IOCountersWithContext(context.Background(), true)
	if err != nil || len(got) != 1 || got[0].BytesRecv != 77 {
		t.Fatalf("HOST_PROC did not steer IOCountersWithContext: %+v err=%v", got, err)
	}
}

func TestPositiveControl_TCPParsed(t *testing.T) {
	guardProc(t, map[string]string{"net/tcp": tcpSeed, "net/tcp6": ""})
	got, err := gopsutilnet.ConnectionsWithContext(context.Background(), "tcp")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range got {
		if c.Laddr.Port == 8080 && c.Status == "LISTEN" {
			return
		}
	}
	t.Fatalf("seed LISTEN :8080 not parsed: %+v", got)
}

func TestPositiveControl_SwapsParsed(t *testing.T) {
	guardProc(t, map[string]string{"swaps": "Filename Type Size Used Priority\n/dev/sda2 partition 1048572 0 -2\n"})
	got, err := mem.SwapDevicesWithContext(context.Background())
	if err != nil || len(got) != 1 || got[0].Name != "/dev/sda2" {
		t.Fatalf("swaps parser not reached: %+v err=%v", got, err)
	}
}

func TestPositiveControl_MountinfoParsed(t *testing.T) {
	guardProc(t, map[string]string{
		"1/mountinfo": "36 35 98:0 / / rw,relatime shared:1 - ext4 /dev/root rw\n",
		"filesystems": "nodev\tsysfs\next4\n",
	})
	got, err := disk.PartitionsWithContext(context.Background(), true)
	if err != nil || len(got) != 1 || got[0].Mountpoint != "/" || got[0].Fstype != "ext4" {
		t.Fatalf("mountinfo parser not reached: %+v err=%v", got, err)
	}
}
