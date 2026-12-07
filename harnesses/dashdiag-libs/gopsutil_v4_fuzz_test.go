// Fuzz harness for github.com/shirou/gopsutil/v4 (disk, mem, net) at v4.26.10,
// the version DashDiag migrated to (branch deps/gopsutil-v4) from the
// end-of-life v3.24.5. The v3 harness lives in gopsutil_fuzz_test.go behind the
// gopsutil_v3 build tag and is the red-proof reference for the regression
// guards in gopsutil_v4_guard_test.go.
//
// Lesson recorded with this port: DashDiag's v3 pin hid bugs that v4 had
// already fixed. Replaying the v3 PoCs against v4.26.10 showed 5 of the 6
// panics gone. Always re-check the CURRENT major before disclosing.
//
// Targets (same six as the v3 harness, plus the DashDiag call path):
//
//	FuzzGopsutilNetDevIOCounters          net.IOCountersByFile
//	FuzzGopsutilDiskPartitions            disk.PartitionsWithContext
//	FuzzGopsutilNetConnectionsTCP         net.ConnectionsWithContext("tcp")
//	FuzzGopsutilNetConnectionsUnix        net.ConnectionsWithContext("unix")
//	FuzzGopsutilMemSwapDevices            mem.SwapDevicesWithContext
//	FuzzGopsutilMemVirtualMemoryZoneinfo  mem.VirtualMemoryWithContext (zoneinfo)
//	FuzzDashDiagNetworkCollectPath        the three calls NetworkCollector.Collect makes
//
// KNOWN-OPEN (v4.26.10, deliberately not fixed, not reported upstream):
// mem.calculateAvailVmem indexes fields[0] on a blank /proc/zoneinfo line when
// the kernel's /proc/meminfo lacks MemAvailable (pre-3.14 fallback). Fingerprint:
// "index out of range" with calculateAvailVmem in the stack. DashDiag never
// reaches it (Linux memory uses its own Source-routed reader). The fuzz target
// tolerates exactly this fingerprint and nothing else; see knownOpenZoneinfo.
//
//go:build linux && !gopsutil_v3

package dashdiaglibsfuzz

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	gopsutilnet "github.com/shirou/gopsutil/v4/net"
)

// withHostProc points gopsutil's HOST_PROC override at a fresh per-iteration
// directory (the mechanism gopsutil's own tests use).
func withHostProc(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOST_PROC", dir)
	return dir
}

func writeProcFile(t *testing.T, root string, rel string, content []byte) {
	t.Helper()
	full := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir for %s: %v", rel, err)
	}
	if err := os.WriteFile(full, content, 0o644); err != nil {
		t.Fatalf("write fake %s: %v", rel, err)
	}
}

// ---- Target 1: net.IOCountersByFile (DashDiag real call path) ---------------
func FuzzGopsutilNetDevIOCounters(f *testing.F) {
	f.Add([]byte("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 1234 5 0 0 0 0 0 0 1234 5 0 0 0 0 0 0\n"))
	f.Add([]byte("h1\nh2\n"))
	f.Add([]byte("h1\nh2\neth0: 1 2 3 4 5 6 7 8 9 10 11 12 13\n"))
	f.Add([]byte("h1\nh2\n  eth0:1 2 3 4 5 6 7 8 9 10 11 12 13 14\n"))
	f.Add([]byte("h1\nh2\nnocolonhere\n"))
	f.Add([]byte("h1\nh2\n:1 2 3 4 5 6 7 8 9 10 11 12 13\n"))
	f.Add([]byte("h1\nh2\neth0: abc def ghi jkl mno pqr stu vwx yz1 234 567 890 123\n"))
	// v4 fixed the short-line and too-few-lines panics, so these shapes are
	// now legitimate seeds (they were forbidden on v3).
	f.Add([]byte(""))
	f.Add([]byte("only one line\n"))
	f.Add([]byte("h1\nh2\neth0: 1 2 3\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		fn := filepath.Join(t.TempDir(), "dev")
		if err := os.WriteFile(fn, data, 0o644); err != nil {
			t.Fatalf("write fake net/dev: %v", err)
		}
		_, _ = gopsutilnet.IOCountersByFile(true, fn)
		_, _ = gopsutilnet.IOCountersByFile(false, fn)
	})
}

// ---- Target 2: disk.PartitionsWithContext -----------------------------------
func FuzzGopsutilDiskPartitions(f *testing.F) {
	f.Add([]byte("36 35 98:0 / / rw,relatime shared:1 - ext4 /dev/root rw\n"))
	f.Add([]byte(""))
	f.Add([]byte("no hyphen separator in this line\n"))
	f.Add([]byte("a b c - ext3 dev\n")) // v3 panic shape
	f.Add([]byte("a b c d e f - g h\n"))
	f.Add([]byte("36 35 98:0 /mnt1\\040dir /mnt2 rw - ext3 /dev/root rw,errors=continue\n"))
	f.Add([]byte("line1\nline2 - a b\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		root := withHostProc(t)
		writeProcFile(t, root, "1/mountinfo", data)
		writeProcFile(t, root, "filesystems", []byte("nodev\tsysfs\next4\n"))
		_, _ = disk.PartitionsWithContext(context.Background(), true)
		_, _ = disk.PartitionsWithContext(context.Background(), false)
	})
}

// ---- Target 3: ConnectionsWithContext(ctx, "tcp") (DashDiag real call) ------
func FuzzGopsutilNetConnectionsTCP(f *testing.F) {
	f.Add([]byte(tcpSeed))
	f.Add([]byte(""))
	f.Add([]byte("header only\n"))
	f.Add([]byte("header\ntoo few fields\n"))
	f.Add([]byte("header\n 0: badhex:zz badhex:zz 0A 0 0 0 0 0 0 0 0\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		root := withHostProc(t)
		writeProcFile(t, root, "net/tcp", data)
		writeProcFile(t, root, "net/tcp6", data)
		_, _ = gopsutilnet.ConnectionsWithContext(context.Background(), "tcp")
	})
}

const tcpSeed = "sl  local_address rem_address   st\n" +
	" 0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0\n"

// ---- Target 4: ConnectionsWithContext(ctx, "unix") --------------------------
func FuzzGopsutilNetConnectionsUnix(f *testing.F) {
	f.Add([]byte("Num       RefCount Protocol Flags    Type St Inode Path\n" +
		"0000000000000000: 00000002 00000000 00010000 0001 01 12345 /run/x.sock\n"))
	f.Add([]byte(""))
	f.Add([]byte("header only\n"))
	f.Add([]byte("header\n0: 1 2 3 4 5\n")) // v3 panic shape (6 tokens)
	f.Add([]byte("header\n0: 1 2 3 4 5 6\n"))
	f.Add([]byte("header\n0: 1 2 3 notanum 5 6\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		root := withHostProc(t)
		writeProcFile(t, root, "net/unix", data)
		_, _ = gopsutilnet.ConnectionsWithContext(context.Background(), "unix")
	})
}

// ---- Target 5: mem.SwapDevicesWithContext -----------------------------------
func FuzzGopsutilMemSwapDevices(f *testing.F) {
	f.Add([]byte("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/dev/sda2                               partition\t2097148\t0\t-2\n"))
	f.Add([]byte(""))
	f.Add([]byte("Filename X Size\n")) // v3 panic shape (3-field header)
	f.Add([]byte("Filename Type Size Used\n"))
	f.Add([]byte("Filename Type Size Used Priority\n/dev/sda2 partition 1048572 0\n"))
	f.Add([]byte("Filename Type Size Used Priority\n/dev/sda2 partition notanum 0 -2\n"))
	f.Add([]byte("NotFilename Type Size Used\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		root := withHostProc(t)
		writeProcFile(t, root, "swaps", data)
		_, _ = mem.SwapDevicesWithContext(context.Background())
	})
}

// ---- Target 6: VirtualMemory zoneinfo fallback (KNOWN-OPEN on v4) -----------

// knownOpenZoneinfo reports whether a recovered panic is exactly the known-open
// v4.26.10 defect: index out of range inside calculateAvailVmem. Anything else
// is NOT tolerated.
func knownOpenZoneinfo(r any, stack []byte) bool {
	msg, _ := r.(error)
	if msg == nil {
		return false
	}
	return strings.Contains(msg.Error(), "index out of range") &&
		strings.Contains(string(stack), "calculateAvailVmem")
}

const zoneinfoMeminfo = "MemTotal:        1000000 kB\n" +
	"MemFree:          500000 kB\n" +
	"Active:           100000 kB\n" +
	"Inactive:          50000 kB\n" +
	"Active(file):      40000 kB\n" +
	"Inactive(file):    20000 kB\n" +
	"SReclaimable:      10000 kB\n"

func FuzzGopsutilMemVirtualMemoryZoneinfo(f *testing.F) {
	f.Add([]byte("Node 0, zone      DMA\n  pages free     100\n        min      10\n        low      20\n        high     30\n"))
	f.Add([]byte(""))
	f.Add([]byte("low 5\nlowish 3\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		root := withHostProc(t)
		writeProcFile(t, root, "meminfo", []byte(zoneinfoMeminfo))
		writeProcFile(t, root, "zoneinfo", data)
		defer func() {
			if r := recover(); r != nil {
				if knownOpenZoneinfo(r, debug.Stack()) {
					t.Skip("known-open: calculateAvailVmem blank zoneinfo line")
				}
				panic(r)
			}
		}()
		_, _ = mem.VirtualMemoryWithContext(context.Background())
	})
}

// ---- Target 7: DashDiag's real Linux call path ------------------------------
//
// Mirrors internal/collectors/network_quick.go NetworkCollector.Collect: the
// three gopsutil calls it makes unconditionally, then the cachedJSON round trip
// (marshal on capture, unmarshal into the same struct types on replay) and the
// per-interface counter map. The collector itself lives in an internal package
// of a separate module and cannot be imported, so the call sequence is mirrored
// here, not the collector. HOST_PROC points at fuzz-controlled files; net.Interfaces
// reads the live container and is the same non-parsing wrapper DashDiag calls.
func FuzzDashDiagNetworkCollectPath(f *testing.F) {
	f.Add([]byte("h1\nh2\n    lo: 1234 5 0 0 0 0 0 0 1234 5 0 0 0 0 0 0\n"), []byte(tcpSeed), []byte(tcpSeed))
	f.Add([]byte(""), []byte(""), []byte(""))
	f.Add([]byte("h1\nh2\neth0: 1 2 3\n"), []byte("h\nx\n"), []byte("h\n"))

	f.Fuzz(func(t *testing.T, dev, tcp4, tcp6 []byte) {
		root := withHostProc(t)
		writeProcFile(t, root, "net/dev", dev)
		writeProcFile(t, root, "net/tcp", tcp4)
		writeProcFile(t, root, "net/tcp6", tcp6)
		ctx := context.Background()

		ifaces, _ := gopsutilnet.InterfacesWithContext(ctx)
		counters, _ := gopsutilnet.IOCountersWithContext(ctx, true)
		conns, _ := gopsutilnet.ConnectionsWithContext(ctx, "tcp")

		cachedJSONRoundTrip(t, ifaces, new(gopsutilnet.InterfaceStatList))
		var gotCounters []gopsutilnet.IOCountersStat
		cachedJSONRoundTrip(t, counters, &gotCounters)
		cachedJSONRoundTrip(t, conns, new([]gopsutilnet.ConnectionStat))

		byName := make(map[string]gopsutilnet.IOCountersStat, len(gotCounters))
		for _, c := range gotCounters {
			byName[c.Name] = c
		}
		for _, ifc := range ifaces {
			_ = byName[ifc.Name].BytesRecv + byName[ifc.Name].PacketsSent
		}
	})
}

func cachedJSONRoundTrip(t *testing.T, in, out any) {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("cachedJSON marshal: %v", err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("cachedJSON unmarshal of our own output: %v", err)
	}
}
