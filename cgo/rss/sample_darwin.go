//go:build darwin

package rss

/*
#include <libproc.h>
#include <sys/proc_info.h>
#include <unistd.h>

static long long footprint(void) {
  struct rusage_info_v4 ri;
  if (proc_pid_rusage(getpid(), RUSAGE_INFO_V4, (rusage_info_t *)&ri) != 0) return -1;
  return (long long)ri.ri_phys_footprint;
}
static int nthreads(void) {
  struct proc_taskinfo ti;
  if (proc_pidinfo(getpid(), PROC_PIDTASKINFO, 0, &ti, sizeof ti) != (int)sizeof ti) return -1;
  return ti.pti_threadnum;
}
*/
import "C"

import "os"

// On macOS "RSS" is phys_footprint from proc_pid_rusage: resident plus
// compressed memory. Plain RSS (ps -o rss) hides pages the memory compressor
// has squeezed, and a leak of compressible data then looks 15x smaller than it is.
func osSample() (rss int64, threads, fds int) {
	rss = int64(C.footprint())
	threads = int(C.nthreads())
	if d, err := os.ReadDir("/dev/fd"); err == nil {
		fds = len(d) - 1 // the directory handle itself
	}
	return
}
