// Fuzz harness for github.com/shirou/gopsutil/v3 (disk, mem, net), pinned to
// DashDiag's exact go.mod version v3.24.5 (see /Users/abeshkov/proj/dashdiag/go.mod).
//
// v3 is a COMPLETELY DIFFERENT module from Keyorix's pinned
// github.com/shirou/gopsutil/v4 v4.26.8 (already tier-3 fuzzed, see
// keyorix-libs-fuzz's gopsutil_fuzz_test.go / "gopsutil (Wave 5)") -- Go's
// major-version import-path suffixing means these are structurally
// independent modules with independent internals. v4 came back CONFIRMED
// CLEAN across cpu/disk. v3 did NOT: this pass found FOUR real, unguarded
// index-out-of-range panics by direct source reading (not by fuzzing first --
// the fuzz targets below exist to CONFIRM each one fires against the real,
// unmodified library code, not to discover them).
//
// ============================================================================
// CALL-PATH EXPOSURE ANALYSIS (see /Users/abeshkov/proj/dashdiag)
// ============================================================================
//
// DashDiag imports v3's disk, mem, and net subpackages only (grep confirmed:
// no cpu, host, load, process, docker import anywhere outside worktree
// noise). Call sites, by file:
//
//   - internal/collectors/network_quick.go's NetworkCollector.Collect: calls
//     gopsutilnet.InterfacesWithContext, IOCountersWithContext(ctx, true), and
//     ConnectionsWithContext(ctx, "tcp") UNCONDITIONALLY -- no runtime.GOOS
//     gate around any of the three. This is DashDiag's one real, cross-platform,
//     unconditional gopsutil call path, and it runs on every `dsd health`/
//     `dsd capture` on Linux.
//   - internal/collectors/disk.go's DiskCollector.Collect: gates
//     collectDarwinBase (which calls disk.PartitionsWithContext and
//     disk.UsageWithContext) behind `runtime.GOOS == "darwin"` (line 120).
//     Never called on Linux -- Linux disk collection goes through a separate,
//     non-gopsutil code path (collectLinuxExtras).
//   - internal/collectors/memory.go's MemoryCollector.Collect: calls
//     mem.VirtualMemoryWithContext only in the `runtime.GOOS != "linux"`
//     branch. On Linux, /proc/meminfo is parsed directly by DashDiag's own
//     parseMeminfo via the Source abstraction (deliberately, per the file's
//     own comment, to keep replay hermetic) -- gopsutil's Linux meminfo parser
//     is NEVER invoked in DashDiag's Linux deployment.
//   - internal/collectors/swap.go's collectDarwin: calls
//     mem.SwapMemoryWithContext, darwin-only.
//
// So DashDiag's ACTUAL Linux call path only ever reaches
// net.IOCountersWithContext and net.ConnectionsWithContext(ctx, "tcp") (plus
// the non-text-parsing net.InterfacesWithContext, a thin wrapper over stdlib
// net.Interfaces() with no parsing surface worth fuzzing). Every disk.*/mem.*
// gopsutil call DashDiag makes runs ONLY on the darwin build, where gopsutil's
// darwin implementations are syscall/sysctl-based with no comparable text
// parsing (disk_darwin.go: getfsstat(2); mem_darwin.go: sysctl + Mach vm
// stats) -- confirmed by reading both files, no line-oriented text parsing
// exists in either. This harness still fuzzes the disk/mem LINUX parsers
// below (PartitionsWithContext, SwapDevicesWithContext, VirtualMemory's
// zoneinfo fallback) because they are real, exported entry points into the
// same package family DashDiag imports, following this campaign's own
// precedent (v4's harness fuzzed cpu.Info/disk.IOCounters despite neither
// being Keyorix's direct call site) -- but their DashDiag reachability is
// explicitly WEAKER than the two net.* targets, and each doc comment below
// says so plainly.
//
// UNTRUSTED-INPUT CHECK (the most important question per this campaign's
// methodology): does any ATTACKER-controlled byte ever reach gopsutil's own
// parsing code, as opposed to the local live (trusted) kernel's /proc?
// DashDiag's `dsd replay`/`dsd diff` load a captured bundle that MAY have
// travelled across machines/users -- genuinely untrusted input. But every
// gopsutil call in DashDiag is wrapped in cachedJSON (internal/collectors/
// fsaccess.go), which on Live/Recorder calls the real gopsutil function and
// JSON-marshals its RESULT into the bundle; on Replay
// (internal/source/replay.go's Cached) it reads the recorded JSON bytes and
// json.Unmarshal's them STRAIGHT INTO THE GOPSUTIL STRUCT TYPE --
// gopsutil's own parsing functions (IOCountersWithContext,
// ConnectionsWithContext, PartitionsWithContext, etc.) are NEVER INVOKED on
// replay. A hostile/tampered bundle can make json.Unmarshal populate a
// PartitionStat or IOCountersStat with adversarial field VALUES (arbitrary
// strings/ints within the struct's own types), but it can never drive
// gopsutil's /proc-line-splitting code with attacker bytes -- that code only
// ever runs against the CAPTURING machine's own live, trusted /proc. So,
// exactly as this campaign found for v4: every bug below requires the
// PARSING MACHINE to already have a malformed/adversarial /proc content
// (i.e. attacker already controls the host kernel or a mounted/namespaced
// /proc), not a remote or bundle-supplied input. Library-robustness findings,
// not remotely-exploitable DashDiag vulnerabilities -- reported anyway
// because two of the four (net/dev, mem/swaps-header) sit on a real,
// unconditional, cross-platform DashDiag call path or its immediate sibling.
//
// ============================================================================
// FOUR CONFIRMED UNGUARDED PANICS (v3.24.5, by direct source reading +
// fuzz-confirmed below)
// ============================================================================
//
//  1. net.IOCountersByFileWithContext (net/net_linux.go) -- parses
//     /proc/net/dev. After splitting a line on ':', it does
//     `fields := strings.Fields(...)` then unconditionally indexes
//     fields[0..12] with ZERO length check. A line with fewer than 13
//     whitespace fields after the colon panics with index-out-of-range.
//     *** THIS IS DASHDIAG'S REAL CALL PATH *** -- reached via
//     IOCountersWithContext(ctx, true), called unconditionally (all OSes)
//     by NetworkCollector.Collect.
//
//  1b. The SAME function has a second, independent unguarded defect found
//      by this harness's own fuzz seed corpus (not by static reading --
//      see the file-history note on FuzzGopsutilNetDevIOCounters): before
//      any line is even inspected, it computes
//      `statlen := len(lines) - 1` and immediately does
//      `ret := make([]IOCountersStat, 0, statlen)`, then indexes
//      `lines[2:]` -- both assume the file has AT LEAST 2 lines with ZERO
//      check. A completely empty /proc/net/dev (0 lines) panics with
//      "makeslice: cap out of range" (statlen == -1); a 1-line file panics
//      with "slice bounds out of range" on `lines[2:]`. Same real
//      DashDiag call path as bug #1.
//
//  2. disk.PartitionsWithContext (disk/disk_linux.go) -- parses
//     /proc/{1,self}/mountinfo. A mountinfo line is split on " - " into
//     exactly 2 parts (guarded: `len(parts) != 2` returns an error, no
//     panic there); but each part is then `strings.Fields`'d and indexed
//     (parts[0]: fields[2], fields[4], fields[5]; parts[1]: fields[0],
//     fields[1]) with ZERO length check on either side. A conforming
//     " - "-containing line with too few fields on either side of the
//     hyphen panics. NOT on DashDiag's call path on Linux (Linux disk
//     collection never calls gopsutil) -- DashDiag only calls this
//     function on darwin, where disk_darwin.go (a different,
//     getfsstat(2)-based implementation) runs instead.
//
//  3. net.processUnix (net/net_linux.go), reached via
//     ConnectionsWithContext(ctx, "unix"/"all") -- parses /proc/net/unix.
//     Guard is `if len(tokens) < 6 { continue }`, but the very next lines
//     index tokens[6] (the Inode column) unconditionally. The guard is
//     off-by-one: it needs `< 7`, not `< 6`. A line with EXACTLY 6
//     whitespace fields (a truncated /proc/net/unix row missing its Inode
//     column) panics. DashDiag never asks for kind "unix" or "all" (only
//     "tcp") so this exact call is not reached, but it is the identical
//     ConnectionsWithContext entry point DashDiag does call with a
//     different kind argument.
//
//  4. mem.parseSwapsFile (mem/mem_linux.go), reached via
//     SwapDevicesWithContext -- parses /proc/swaps. The header-line guard
//     is `if len(headerFields) < usedCol` (usedCol == 3) -- off-by-one, needs
//     `< usedCol+1`. It happens to be masked for headerFields[nameCol] (0)
//     and headerFields[totalCol] (2), both in-bounds at length 3, but once a
//     header line has exactly 3 fields AND those two checks both pass (field
//     0 == "Filename", field 2 == "Size"), the following
//     `headerFields[usedCol] != "Used"` check indexes headerFields[3]
//     unconditionally and panics before any data line is even read. Not on
//     DashDiag's call path (DashDiag's swap.go calls SwapMemoryWithContext,
//     which is sysinfo(2)+vmstat-based and does not go through
//     parseSwapsFile at all) but the same mem package's real, exported,
//     text-parsing entry point.
//
// A fifth candidate, mem.calculateAvailVmem's zoneinfo fallback
// (`fields[0]` on a blank /proc/zoneinfo line with zero length check) is
// ALSO a confirmed unguarded panic by the same reading, fuzzed below for
// completeness, but is reachable only through mem.VirtualMemory on a kernel
// old enough to lack "MemAvailable" in /proc/meminfo -- DashDiag never
// reaches gopsutil's Linux VirtualMemory implementation at all (see above),
// so this one has no DashDiag reachability whatsoever, direct or sibling.
//
// gopsutil's disk/mem/net Linux parsers only compile under //go:build linux,
// so this file is linux-only.
//
//go:build linux && gopsutil_v3

// SUPERSEDED / RED-PROOF ONLY: DashDiag migrated to gopsutil/v4 (see
// gopsutil_v4_fuzz_test.go). This file is kept, behind the gopsutil_v3 build
// tag, as the pinned-v3.24.5 reference whose PoCs prove the v4 regression
// guards can fail: `go test -tags gopsutil_v3 .`.

package dashdiaglibsfuzz

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
	gopsutilnet "github.com/shirou/gopsutil/v3/net"
)

// withHostProc points gopsutil's HOST_PROC override (internal/common.HostProc)
// at a fresh per-iteration directory, exactly the mechanism gopsutil's own
// test suite uses (disk/disk_linux_test.go, net/net_linux_test.go,
// mem/mem_linux_test.go) to inject fake /proc content without root or a real
// kernel. t.Setenv scopes the mutation to this test/fuzz iteration.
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

// ---- Target 1 (REAL DashDiag call path): net.IOCountersByFile ------------
//
// net.IOCountersWithContext(ctx, true) -> IOCountersByFileWithContext ->
// parses /proc/net/dev. IOCountersByFile takes the filename directly (the
// same code IOCountersWithContext calls internally after resolving HOST_PROC),
// so no env-var plumbing is needed here.
func FuzzGopsutilNetDevIOCounters(f *testing.F) {
	f.Add([]byte("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 1234 5 0 0 0 0 0 0 1234 5 0 0 0 0 0 0\n"))
	f.Add([]byte("h1\nh2\n"))
	f.Add([]byte("h1\nh2\neth0: 1 2 3 4 5 6 7 8 9 10 11 12 13\n"))     // exactly 13 fields -- boundary
	f.Add([]byte("h1\nh2\n  eth0:1 2 3 4 5 6 7 8 9 10 11 12 13 14\n")) // 14 fields, extra
	f.Add([]byte("h1\nh2\nnocolonhere\n"))
	f.Add([]byte("h1\nh2\n:1 2 3 4 5 6 7 8 9 10 11 12 13\n")) // empty interface name
	f.Add([]byte("h1\nh2\neth0: abc def ghi jkl mno pqr stu vwx yz1 234 567 890 123\n"))
	// NOTE: deliberately no empty-file or single-line seed here -- both shapes
	// reproducibly panic against the real code (bug #1b above; discovered by
	// an earlier, since-removed seed corpus entry -- see
	// TestNetDevIOCounters_PoC_TooFewLinesPanics below for the deterministic
	// reproduction kept in its place).

	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		fn := filepath.Join(dir, "dev")
		if err := os.WriteFile(fn, data, 0o644); err != nil {
			t.Fatalf("write fake net/dev: %v", err)
		}
		_, _ = gopsutilnet.IOCountersByFile(true, fn)
		_, _ = gopsutilnet.IOCountersByFile(false, fn)
	})
}

// TestNetDevIOCounters_PoC_ShortLinePanics is a deterministic reproduction of
// bug #1 above against the REAL, unmodified gopsutil v3.24.5 code (not a
// mirror) -- confirms IOCountersByFileWithContext panics on a /proc/net/dev
// data line with fewer than 13 whitespace fields after the interface-name
// colon. Never wired into any DashDiag or Keyorix production path. This is
// deliberately a plain Test (not an f.Add fuzz seed) per this campaign's
// rule against committing a reproducibly-crashing seed corpus entry.
func TestNetDevIOCounters_PoC_ShortLinePanics(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected net.IOCountersByFile to panic on a short /proc/net/dev line, but it did not -- either the upstream bug is fixed or this PoC stopped exercising it")
		}
	}()
	dir := t.TempDir()
	fn := filepath.Join(dir, "dev")
	// header (skipped), header (skipped), then a 3-field data line -- needs 13.
	content := []byte("h1\nh2\neth0: 1 2 3\n")
	if err := os.WriteFile(fn, content, 0o644); err != nil {
		t.Fatalf("write fake net/dev: %v", err)
	}
	_, _ = gopsutilnet.IOCountersByFile(true, fn)
}

// TestNetDevIOCounters_PoC_TooFewLinesPanics is a deterministic reproduction
// of bug #1b against the real, unmodified gopsutil v3.24.5 code. Found by
// this harness's OWN fuzz seed corpus during development (an `f.Add([]byte(""))`
// seed panicked when run as a plain test case) -- removed from the seed list
// per the safety discipline against a reproducibly-failing seed, and
// preserved here instead as the deterministic record.
func TestNetDevIOCounters_PoC_TooFewLinesPanics(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected net.IOCountersByFile to panic on an empty /proc/net/dev file, but it did not")
		}
	}()
	dir := t.TempDir()
	fn := filepath.Join(dir, "dev")
	if err := os.WriteFile(fn, []byte(""), 0o644); err != nil {
		t.Fatalf("write fake net/dev: %v", err)
	}
	_, _ = gopsutilnet.IOCountersByFile(true, fn)
}

// ---- Target 2 (real gopsutil surface, DashDiag reaches it on darwin via a
// DIFFERENT, non-text-parsing implementation): disk.PartitionsWithContext --
//
// Parses /proc/{1,self}/mountinfo. getFileSystems(ctx) is also consulted
// (reads /proc/filesystems); calling with all=true skips its early-return-on-
// missing-file/type-filter branches so the mountinfo line-splitting code
// under test always runs regardless of whether a filesystems file exists.
func FuzzGopsutilDiskPartitions(f *testing.F) {
	f.Add([]byte("36 35 98:0 / / rw,relatime shared:1 - ext4 /dev/root rw\n"))
	f.Add([]byte(""))
	f.Add([]byte("no hyphen separator in this line\n"))
	// NOTE: deliberately no "too few fields either side of ' - '" seed here --
	// that shape reproducibly panics against the real code (see bug #2 and its
	// dedicated TestDiskPartitions_PoC_ShortMountinfoFieldsPanics below) and
	// this campaign's safety discipline forbids a seed corpus entry that
	// reproducibly fails.
	f.Add([]byte("a b c d e f - g h\n"))                                                     // minimal well-formed line (6 + 2 fields either side of the hyphen)
	f.Add([]byte("36 35 98:0 /mnt1\\040dir /mnt2 rw - ext3 /dev/root rw,errors=continue\n")) // escaped space
	f.Add([]byte("line1\nline2 - a b\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		root := withHostProc(t)
		writeProcFile(t, root, "1/mountinfo", data)
		writeProcFile(t, root, "filesystems", []byte("nodev\tsysfs\next4\n"))
		_, _ = disk.PartitionsWithContext(context.Background(), true)
		_, _ = disk.PartitionsWithContext(context.Background(), false)
	})
}

// TestDiskPartitions_PoC_ShortMountinfoFieldsPanics is a deterministic
// reproduction of bug #2 against the real, unmodified gopsutil v3.24.5 code.
func TestDiskPartitions_PoC_ShortMountinfoFieldsPanics(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected disk.PartitionsWithContext to panic on a short mountinfo line, but it did not")
		}
	}()
	root := t.TempDir()
	os.Setenv("HOST_PROC", root)
	defer os.Unsetenv("HOST_PROC")
	writeProcFile(t, root, "1/mountinfo", []byte("a b c - ext3 dev\n"))
	writeProcFile(t, root, "filesystems", []byte("nodev\text3\n"))
	_, _ = disk.PartitionsWithContext(context.Background(), true)
}

// ---- Target 3 (REAL DashDiag call path, same entry point as Target 4,
// different kind argument): net.ConnectionsWithContext(ctx, "tcp") ---------
//
// This is the exact call DashDiag's NetworkCollector.Collect makes. Its
// processInetWithContext parser IS correctly guarded (`len(l) < 10`) -- this
// target is expected to come back CLEAN, and its cleanliness is the
// meaningful signal: it shows the guard gopsutil actually wrote for THIS
// entry point works, in contrast to the sibling entry point below.
func FuzzGopsutilNetConnectionsTCP(f *testing.F) {
	f.Add([]byte("sl  local_address rem_address   st\n" +
		" 0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0\n"))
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

// ---- Target 4 (same ConnectionsWithContext entry point as Target 3, "unix"
// kind instead of "tcp" -- not DashDiag's own call, but the same exported
// function DashDiag calls): net.processUnix's off-by-one guard -----------
func FuzzGopsutilNetConnectionsUnix(f *testing.F) {
	f.Add([]byte("Num       RefCount Protocol Flags    Type St Inode Path\n" +
		"0000000000000000: 00000002 00000000 00010000 0001 01 12345 /run/x.sock\n"))
	f.Add([]byte(""))
	f.Add([]byte("header only\n"))
	// NOTE: deliberately no "exactly 6 tokens" seed here -- that shape
	// reproducibly panics against the real code (see bug #3 and its dedicated
	// TestNetConnectionsUnix_PoC_SixFieldLinePanics below).
	f.Add([]byte("header\n0: 1 2 3 4 5 6\n")) // 7 tokens, minimal well-formed
	f.Add([]byte("header\n0: 1 2 3 notanum 5 6\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		root := withHostProc(t)
		writeProcFile(t, root, "net/unix", data)
		_, _ = gopsutilnet.ConnectionsWithContext(context.Background(), "unix")
	})
}

// TestNetConnectionsUnix_PoC_SixFieldLinePanics is a deterministic
// reproduction of bug #3 against the real, unmodified gopsutil v3.24.5 code.
func TestNetConnectionsUnix_PoC_SixFieldLinePanics(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected processUnix (via ConnectionsWithContext) to panic on a 6-field /proc/net/unix line, but it did not")
		}
	}()
	root := t.TempDir()
	os.Setenv("HOST_PROC", root)
	defer os.Unsetenv("HOST_PROC")
	writeProcFile(t, root, "net/unix", []byte("header\n0: 1 2 3 4 5\n"))
	_, _ = gopsutilnet.ConnectionsWithContext(context.Background(), "unix")
}

// ---- Target 5 (same mem package DashDiag imports, different exported
// function than the one DashDiag calls): mem.SwapDevicesWithContext -------
func FuzzGopsutilMemSwapDevices(f *testing.F) {
	f.Add([]byte("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/dev/sda2                               partition\t2097148\t0\t-2\n"))
	f.Add([]byte(""))
	// NOTE: deliberately no "3-field header" or "3-field data line" seed here
	// -- both shapes reproducibly panic against the real code (see bug #4 and
	// its dedicated TestMemSwapDevices_PoC_ShortHeaderPanics below).
	f.Add([]byte("Filename Type Size Used\n"))                                         // header, exactly 4 fields, minimal well-formed
	f.Add([]byte("Filename Type Size Used Priority\n/dev/sda2 partition 1048572 0\n")) // valid header, minimal well-formed 4-field data line
	f.Add([]byte("Filename Type Size Used Priority\n/dev/sda2 partition notanum 0 -2\n"))
	f.Add([]byte("NotFilename Type Size Used\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		root := withHostProc(t)
		writeProcFile(t, root, "swaps", data)
		_, _ = mem.SwapDevicesWithContext(context.Background())
	})
}

// TestMemSwapDevices_PoC_ShortHeaderPanics is a deterministic reproduction of
// bug #4 against the real, unmodified gopsutil v3.24.5 code -- the header
// guard itself is off-by-one, so a 3-field header line panics before any
// data line is read at all.
func TestMemSwapDevices_PoC_ShortHeaderPanics(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected mem.SwapDevicesWithContext to panic on a 3-field /proc/swaps header line, but it did not")
		}
	}()
	root := t.TempDir()
	os.Setenv("HOST_PROC", root)
	defer os.Unsetenv("HOST_PROC")
	writeProcFile(t, root, "swaps", []byte("Filename X Size\n"))
	_, _ = mem.SwapDevicesWithContext(context.Background())
}

// ---- Target 6 (real gopsutil surface with NO DashDiag reachability at
// all -- included for tier-3 completeness per this campaign's precedent of
// fuzzing a package's full real parsing surface, not just the exact call
// site): mem.VirtualMemory's pre-3.14-kernel zoneinfo fallback ------------
//
// calculateAvailVmem only runs when /proc/meminfo lacks "MemAvailable" but
// has "Active(file)", "Inactive(file)" and "SReclaimable" -- meminfo is held
// fixed to force that branch; only /proc/zoneinfo content is fuzzed.
func FuzzGopsutilMemVirtualMemoryZoneinfo(f *testing.F) {
	fixedMeminfo := []byte("MemTotal:        1000000 kB\n" +
		"MemFree:          500000 kB\n" +
		"Active:           100000 kB\n" +
		"Inactive:          50000 kB\n" +
		"Active(file):      40000 kB\n" +
		"Inactive(file):    20000 kB\n" +
		"SReclaimable:      10000 kB\n")

	f.Add([]byte("Node 0, zone      DMA\n  pages free     100\n        min      10\n        low      20\n        high     30\n"))
	f.Add([]byte(""))
	// NOTE: deliberately no blank-line / whitespace-only-line seed here -- that
	// shape reproducibly panics against the real code (fields[0] on an empty
	// strings.Fields result -- see TestMemVirtualMemoryZoneinfo_PoC_BlankLinePanics
	// below).
	f.Add([]byte("low 5\nlowish 3\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		root := withHostProc(t)
		writeProcFile(t, root, "meminfo", fixedMeminfo)
		writeProcFile(t, root, "zoneinfo", data)
		_, _ = mem.VirtualMemoryWithContext(context.Background())
	})
}

// TestMemVirtualMemoryZoneinfo_PoC_BlankLinePanics is a deterministic
// reproduction of the zoneinfo fallback panic against the real, unmodified
// gopsutil v3.24.5 code.
func TestMemVirtualMemoryZoneinfo_PoC_BlankLinePanics(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected mem.VirtualMemoryWithContext's zoneinfo fallback to panic on a blank zoneinfo line, but it did not")
		}
	}()
	root := t.TempDir()
	os.Setenv("HOST_PROC", root)
	defer os.Unsetenv("HOST_PROC")
	writeProcFile(t, root, "meminfo", []byte("MemTotal:        1000000 kB\n"+
		"MemFree:          500000 kB\n"+
		"Active:           100000 kB\n"+
		"Inactive:          50000 kB\n"+
		"Active(file):      40000 kB\n"+
		"Inactive(file):    20000 kB\n"+
		"SReclaimable:      10000 kB\n"))
	writeProcFile(t, root, "zoneinfo", []byte("\n"))
	_, _ = mem.VirtualMemoryWithContext(context.Background())
}
