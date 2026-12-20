//go:build darwin

package resguard

import (
	"os"
	"syscall"
	"time"
)

// platformName identifies the meter backend in failure messages and docs.
const platformName = "darwin"

// readProcStats samples process CPU (getrusage) and the open-fd count
// (/dev/fd). Threads and write bytes are not available without cgo and read 0,
// so their deltas are structural zeros here.
func readProcStats() procStats {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return procStats{}
	}
	s := procStats{
		ok:  true,
		cpu: time.Duration(ru.Utime.Nano()) + time.Duration(ru.Stime.Nano()),
	}
	if ents, err := os.ReadDir("/dev/fd"); err == nil {
		s.openFDs = len(ents)
	}
	return s
}
