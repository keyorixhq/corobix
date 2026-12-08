//go:build linux

package rss

import (
	"os"
	"strconv"
	"strings"
)

func osSample() (rss int64, threads, fds int) {
	if b, err := os.ReadFile("/proc/self/statm"); err == nil {
		f := strings.Fields(string(b))
		if len(f) > 1 {
			p, _ := strconv.ParseInt(f[1], 10, 64)
			rss = p * int64(os.Getpagesize())
		}
	}
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "Threads:") {
				threads, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(l, "Threads:")))
			}
		}
	}
	if d, err := os.ReadDir("/proc/self/fd"); err == nil {
		fds = len(d)
	}
	return
}
