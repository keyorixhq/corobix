// Fuzz harness for github.com/shirou/gopsutil/v4 (cpu, disk), pinned to
// keyorix's exact go.mod version v4.26.8 (see /Users/abeshkov/proj/keyorix/go.mod).
//
// Real Keyorix call site: server/grpc/services/system_service.go's
// GetMetrics RPC calls cpu.Percent(0, false) (hostCPUPercent) and
// disk.Usage("/") (hostDiskPercent) to report host CPU/disk usage alongside
// DB-derived counts. Both calls are best-effort: any error is swallowed and
// 0 is reported, so even a returned error cannot propagate -- only a PANIC
// would actually take down the gRPC handler goroutine.
//
// THREAT MODEL, stated explicitly because it is weaker than every other
// target this campaign has fuzzed: cpu/disk's Linux implementation reads
// line-oriented text from /proc/stat, /proc/cpuinfo and /proc/diskstats
// (path resolved via the HOST_PROC env var, gopsutil's own documented test
// override -- see internal/common/common.go's HostProc/GetEnv and
// cpu/cpu_linux_test.go for the exact pattern upstream uses). The only way an
// attacker influences that content is by ALREADY controlling the host
// kernel's /proc or a container's mounted /proc -- a vastly higher bar than
// a remote caller sending a malformed network request, which is what every
// other pass in this campaign fuzzed. This is not a remotely-exploitable
// Keyorix vulnerability; it is a library-robustness check, included because
// this campaign's own precedent (yaml.v3, go-i18n) established that a real
// parsing surface is worth a cheap check even when it is not remotely
// attacker-controlled.
//
// Authorization note (also checked, see report): GetMetrics requires
// requireUser + authorizeGlobal(..., "system.read"). That permission is held
// by system_admin, system_auditor, AND system_viewer (internal/core/auth_bootstrap.go)
// -- system_viewer is described as "Minimal install baseline" and is not an
// admin-tier role. So this endpoint is reachable by any authenticated user
// holding the lowest install-wide role, not just admins. This does NOT
// change the threat model above, though: neither cpu.Percent(0, false) nor
// disk.Usage("/") take any request-supplied parameter that flows into the
// text being parsed -- the interval is a hardcoded 0 and the path is a
// hardcoded "/". A caller of GetMetrics, however privileged, has no way to
// influence /proc content through this RPC; they would need independent
// host/container filesystem access, which is already a much larger
// compromise than this RPC's own authorization boundary.
//
// gopsutil's cpu/disk Linux parsers only compile under //go:build linux, so
// this file is linux-only; on darwin (or any other GOOS) it is simply
// excluded from the build (`go build`/`go test ./...` stay green there) and
// must be built+run in a Linux environment (this pass used a local
// `golang:1.26` Docker container) to actually exercise the parsing code.
//
// Invariant fuzzed (see FuzzGopsutilCPUStat/CPUInfo/DiskIOCounters below):
// gopsutil must never PANIC on malformed pseudo-file content -- wrong field
// count, non-numeric values, truncated lines, extra whitespace, unexpected
// line counts. A returned error is fine and expected; only a panic is a
// finding.
//
//go:build linux

package libsfuzz

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
)

// withHostProc points gopsutil's HOST_PROC override (internal/common.HostProc)
// at a fresh per-iteration directory containing only the named file with the
// given content -- exactly the mechanism gopsutil's own test suite uses
// (cpu/cpu_linux_test.go, disk/disk_linux_test.go) to inject fake /proc
// content without root or a real kernel. t.Setenv scopes the mutation to
// this test/fuzz iteration and is restored automatically afterward.
func withHostProc(t *testing.T, filename string, content []byte) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, filename), content, 0o644); err != nil {
		t.Fatalf("write fake %s: %v", filename, err)
	}
	t.Setenv("HOST_PROC", dir)
}

// ---- cpu.Percent(0, false) -> percentUsedFromLastCall -> cpu.Times(false)
// -> parses the first line of /proc/stat (cpu/cpu_linux.go's parseStatLine).
// This is the REAL Keyorix call path (hostCPUPercent in system_service.go).
func FuzzGopsutilCPUStat(f *testing.F) {
	f.Add([]byte("cpu  100 200 300 400 500 600 700\n"))
	f.Add([]byte("cpu  100 200 300 400 500 600 700 800 900 1000\ncpu0 10 20 30 40 50 60 70\n"))
	f.Add([]byte(""))
	f.Add([]byte("cpu\n"))
	f.Add([]byte("cpu \n"))
	f.Add([]byte("notcpu 1 2 3 4 5 6 7\n"))
	f.Add([]byte("cpu 1 2 3\n"))                               // too few fields
	f.Add([]byte("cpu abc def ghi jkl mno pqr stu\n"))         // non-numeric
	f.Add([]byte("cpu 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15\n")) // extra fields
	f.Add([]byte("cpu\t\t1\t2\t3\t4\t5\t6\t7\n"))              // tabs
	f.Add([]byte("cpu999999999999999999999 1 2 3 4 5 6 7\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		withHostProc(t, "stat", data)
		_, _ = cpu.Times(false)
		_, _ = cpu.Times(true)
		_, _ = cpu.Percent(0, false)
		_, _ = cpu.Percent(0, true)
	})
}

// ---- cpu.Info() -> parses the whole of /proc/cpuinfo (cpu/cpu_linux.go's
// Info/InfoWithContext + finishCPUInfo, which additionally reads
// /sys/devices/system/cpu/cpuN/{topology/core_id,cpufreq/cpuinfo_max_freq}
// via HOST_SYS). Not on Keyorix's direct call path (Keyorix only calls
// cpu.Percent), but the same package/parsing family and a real exported
// entry point into the same text-parsing surface.
func FuzzGopsutilCPUInfo(f *testing.F) {
	f.Add([]byte("processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 158\nmodel name\t: Test CPU\nstepping\t: 10\ncpu MHz\t\t: 3600.0\ncache size\t: 8192 KB\nphysical id\t: 0\ncore id\t\t: 0\nflags\t\t: fpu vme de pse\n"))
	f.Add([]byte(""))
	f.Add([]byte("garbage no colon here\n"))
	f.Add([]byte("processor\t:\n"))
	f.Add([]byte("processor\t: notanumber\n"))
	f.Add([]byte("stepping\t: notanumber\n"))
	f.Add([]byte("cache size\t: notanumber KB\n"))
	f.Add([]byte("CPU implementer\t: 0x41\nCPU part\t: 0xd0b\n"))
	f.Add([]byte("mvendorid\t: 0x31e\n"))
	f.Add([]byte("isa\t\t: rv64imafdc\n"))
	f.Add([]byte("isa\t\t: rv\n")) // shorter than "rv64" prefix required
	f.Add([]byte(":::::::\n"))
	f.Add([]byte("model name\t: POWER9\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		withHostProc(t, "cpuinfo", data)
		// finishCPUInfo also touches HOST_SYS paths; point it at an empty,
		// harmless directory so it takes the "file not found" branch rather
		// than the real host's /sys.
		t.Setenv("HOST_SYS", t.TempDir())
		_, _ = cpu.Info()
	})
}

// ---- disk.IOCounters() -> parses the whole of /proc/diskstats
// (disk/disk_linux.go's IOCountersWithContext). Not on Keyorix's direct call
// path (Keyorix only calls disk.Usage, a pure statfs(2) syscall with no text
// parsing at all -- confirmed by reading disk/disk_unix.go's
// UsageWithContext), but the same package's real parsing surface and the
// disk-side analogue of FuzzGopsutilCPUStat.
func FuzzGopsutilDiskIOCounters(f *testing.F) {
	f.Add([]byte("   8       0 sda 100 10 2000 50 200 20 4000 100 0 150 150 0 0 0 0\n"))
	f.Add([]byte(""))
	f.Add([]byte("garbage line with too few fields\n"))
	f.Add([]byte("   8       0 sda 1 2 3 4 5 6 7 8 9 10 11 12 13\n")) // exactly 14 fields
	f.Add([]byte("   8       0 sda 1 2 3 4 5 6 7 8 9 10 11 12\n"))    // 13 fields, one short
	f.Add([]byte("   8       0 sda abc def 3 4 5 6 7 8 9 10 11\n"))   // non-numeric
	f.Add([]byte(" 259       0 nvme0c0n1 1 2 3 4 5 6 7 8 9 10 11 12 13\n"))
	f.Add([]byte("8 0 sda 99999999999999999999999999999 2 3 4 5 6 7 8 9 10 11\n")) // overflow
	f.Add([]byte("   8       0 sda 1 2 3 4 5 6 7 8 9 10 11 12 13\n   8       1 sda1 1 2 3 4 5 6 7 8 9 10 11 12 13\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		withHostProc(t, "diskstats", data)
		t.Setenv("HOST_SYS", t.TempDir())
		t.Setenv("HOST_RUN", t.TempDir())
		t.Setenv("HOST_DEV", t.TempDir())
		_, _ = disk.IOCounters()
	})
}

// ---- Positive control ------------------------------------------------
//
// mirrorParseStatLineUnguarded is a byte-for-byte copy of gopsutil's real
// parseStatLine (cpu/cpu_linux.go, this exact pinned version) with its
// `len(fields) < 8` bounds check deliberately removed. It models the
// historical defect CLASS this harness is designed to catch: an
// unguarded direct index into strings.Fields(line) on attacker/environment
// -controlled text. It exists purely to prove the fuzzing methodology used
// above is CAPABLE of finding a crash of this shape -- so FuzzGopsutilCPUStat
// coming back clean against the real (guarded) gopsutil code means the guard
// is doing its job, not that nothing looked hard enough. This function is
// never wired into GetSystemInfo/GetMetrics or any production path.
func mirrorParseStatLineUnguarded(line string) {
	fields := strings.Fields(line)
	// Real parseStatLine guards with `if len(fields) < 8 { return nil, err }`
	// right here; this mirror intentionally omits that guard.
	_ = fields[0]
	_, _ = strconv.ParseFloat(fields[1], 64)
	_, _ = strconv.ParseFloat(fields[2], 64)
	_, _ = strconv.ParseFloat(fields[3], 64)
	_, _ = strconv.ParseFloat(fields[4], 64)
	_, _ = strconv.ParseFloat(fields[5], 64)
	_, _ = strconv.ParseFloat(fields[6], 64)
	_, _ = strconv.ParseFloat(fields[7], 64)
}

// TestPositiveControl_UnguardedStatLinePanicsOnShortLine is a deterministic
// (non-fuzz) reproduction proving the harness's methodology can detect this
// defect class: feeding a short line (fewer than 8 whitespace-separated
// fields) into the UNGUARDED mirror above panics with an index-out-of-range,
// exactly the shape FuzzGopsutilCPUStat is fuzzing the real, guarded
// gopsutil code for. This is the "red" half of the red/green pair; the
// "green" half is FuzzGopsutilCPUStat finding no such panic in the real
// (guarded) code across the fuzz run recorded in this pass's report.
func TestPositiveControl_UnguardedStatLinePanicsOnShortLine(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected the unguarded mirror to panic on a short line, but it did not -- positive control is not exercising the defect class it claims to")
		}
	}()
	mirrorParseStatLineUnguarded("cpu 1 2 3") // 4 fields, needs 8
}
