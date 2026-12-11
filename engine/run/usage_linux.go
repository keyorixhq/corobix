package run

import (
	"bytes"
	"os"
	"strconv"
	"time"
)

// ResourcesSupported says whether CPU time and memory of a run can be measured here.
const ResourcesSupported = true

// userHZ is the unit of the times in /proc/PID/stat; Linux fixes it at 100 for user space.
const userHZ = 100

type procStat struct {
	pid, ppid int
	ticks     int64 // utime+stime, plus the same of the children it has waited for
	rssPages  int64
}

// parseStat reads one /proc/PID/stat line. The command name is in parentheses and
// may itself hold spaces or parentheses, so the fields are counted from the last ")".
func parseStat(b []byte) (procStat, bool) {
	var p procStat
	open, end := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if open < 1 || end < open {
		return p, false
	}
	pid, err := strconv.Atoi(string(bytes.TrimSpace(b[:open])))
	if err != nil {
		return p, false
	}
	f := bytes.Fields(b[end+1:]) // f[0] is field 3 (state)
	if len(f) < 22 {
		return p, false
	}
	num := func(field int) int64 {
		n, _ := strconv.ParseInt(string(f[field-3]), 10, 64)
		return n
	}
	p.pid, p.ppid = pid, int(num(4))
	p.ticks = num(14) + num(15) + num(16) + num(17)
	p.rssPages = num(24)
	return p, true
}

// sampleTree adds up CPU ticks and resident pages of root and all its descendants.
// A process that exits while /proc is read is left out of this sample.
func sampleTree(root int) (ticks, rssPages int64) {
	dir, err := os.Open("/proc")
	if err != nil {
		return 0, 0
	}
	names, _ := dir.Readdirnames(-1)
	dir.Close()
	byPid := map[int]procStat{}
	children := map[int][]int{}
	for _, n := range names {
		if n[0] < '0' || n[0] > '9' {
			continue
		}
		b, err := os.ReadFile("/proc/" + n + "/stat")
		if err != nil {
			continue
		}
		if p, ok := parseStat(b); ok {
			byPid[p.pid] = p
			children[p.ppid] = append(children[p.ppid], p.pid)
		}
	}
	seen := map[int]bool{}
	for todo := []int{root}; len(todo) > 0; {
		pid := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		p, ok := byPid[pid]
		if !ok || seen[pid] {
			continue
		}
		seen[pid] = true
		ticks += p.ticks
		rssPages += p.rssPages
		todo = append(todo, children[pid]...)
	}
	return ticks, rssPages
}

// startSampler watches the tree under pid until the returned function is called,
// after the process has been waited for.
func startSampler(pid int) func(*os.ProcessState) *Usage {
	done := make(chan struct{})
	result := make(chan Usage, 1)
	go func() {
		var u Usage
		timer := time.NewTimer(firstSample)
		defer timer.Stop()
		for {
			select {
			case <-done:
				result <- u
				return
			case <-timer.C:
				ticks, pages := sampleTree(pid)
				u.CPUSeconds = max(u.CPUSeconds, float64(ticks)/userHZ)
				u.PeakRSSBytes = max(u.PeakRSSBytes, pages*int64(os.Getpagesize()))
				timer.Reset(sampleEvery)
			}
		}
	}()
	return func(st *os.ProcessState) *Usage {
		close(done)
		u := <-result
		// The samples miss the time since the last one. The times the kernel hands over
		// at exit cover the process and every descendant that was waited for.
		if st != nil {
			u.CPUSeconds = max(u.CPUSeconds, (st.UserTime() + st.SystemTime()).Seconds())
		}
		return &u
	}
}
