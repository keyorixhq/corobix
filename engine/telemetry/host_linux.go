package telemetry

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// HostSupported says whether host.jsonl can be written here.
const HostSupported = true

// hostReader reads the host from /proc and /sys under root ("/" outside tests).
// It keeps the counters of the previous read, which the two busy fractions need.
type hostReader struct {
	root      string
	cpuBusy   uint64
	cpuTotal  uint64
	diskTicks map[string]uint64 // milliseconds each disk had I/O in flight
	last      time.Time
}

func newHostReader() *hostReader { return &hostReader{root: "/"} }

func (h *hostReader) file(path string) string {
	b, err := os.ReadFile(filepath.Join(h.root, path))
	if err != nil {
		return ""
	}
	return string(b)
}

// read takes one sample. What cannot be read is left out.
func (h *hostReader) read(now time.Time) Sample {
	var s Sample
	if busy, total, ok := parseCPU(h.file("proc/stat")); ok {
		if h.cpuTotal > 0 && total > h.cpuTotal && busy >= h.cpuBusy {
			s.CPUBusy = ratio(float64(busy-h.cpuBusy) / float64(total-h.cpuTotal))
		}
		h.cpuBusy, h.cpuTotal = busy, total
	}
	if f := strings.Fields(h.file("proc/loadavg")); len(f) >= 3 {
		s.Load1, s.Load5, s.Load15 = parseFloat(f[0]), parseFloat(f[1]), parseFloat(f[2])
	}
	mem := parseMeminfo(h.file("proc/meminfo"))
	if v, ok := mem["MemAvailable"]; ok {
		s.MemAvailableBytes = &v
	}
	total, ok1 := mem["SwapTotal"]
	free, ok2 := mem["SwapFree"]
	if ok1 && ok2 {
		used := total - free
		s.SwapUsedBytes = &used
	}
	s.PSICPU = parsePSI(h.file("proc/pressure/cpu"))
	s.PSIMem = parsePSI(h.file("proc/pressure/memory"))
	s.PSIIO = parsePSI(h.file("proc/pressure/io"))
	ticks := h.disks()
	if ms := now.Sub(h.last).Milliseconds(); !h.last.IsZero() && ms > 0 {
		for name, t := range ticks {
			if prev, ok := h.diskTicks[name]; ok && t >= prev {
				busy := ratio(float64(t-prev) / float64(ms))
				if s.DiskBusy == nil || *busy > *s.DiskBusy {
					s.DiskBusy = busy
				}
			}
		}
	}
	h.diskTicks, h.last = ticks, now
	s.CPUTempC = h.cpuTemp()
	return s
}

func (h *hostReader) memTotal() int64 { return parseMeminfo(h.file("proc/meminfo"))["MemTotal"] }

// parseCPU reads the "cpu " line of /proc/stat: busy is everything but idle and
// iowait. guest time is already part of user time and is not added again.
func parseCPU(stat string) (busy, total uint64, ok bool) {
	line, _, _ := strings.Cut(stat, "\n")
	f := strings.Fields(line)
	if len(f) < 6 || f[0] != "cpu" {
		return 0, 0, false
	}
	for i, v := range f[1:min(len(f), 9)] {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return 0, 0, false
		}
		total += n
		if i != 3 && i != 4 { // idle, iowait
			busy += n
		}
	}
	return busy, total, true
}

// parseMeminfo returns /proc/meminfo in bytes.
func parseMeminfo(s string) map[string]int64 {
	out := map[string]int64{}
	for _, line := range strings.Split(s, "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if f := strings.Fields(rest); ok && len(f) == 2 && f[1] == "kB" {
			if n, err := strconv.ParseInt(f[0], 10, 64); err == nil {
				out[name] = n * 1024
			}
		}
	}
	return out
}

// parsePSI returns avg10 of the "some" line of a /proc/pressure file.
func parsePSI(s string) *float64 {
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) > 1 && f[0] == "some" {
			if v, ok := strings.CutPrefix(f[1], "avg10="); ok {
				return parseFloat(v)
			}
		}
	}
	return nil
}

// virtual block devices: their time is that of the disks below, or of no disk.
var virtualDisk = []string{"loop", "ram", "zram", "dm-", "md", "sr", "fd", "nbd", "zd"}

// disks returns the I/O time of every physical disk.
func (h *hostReader) disks() map[string]uint64 {
	out := map[string]uint64{}
next:
	for _, line := range strings.Split(h.file("proc/diskstats"), "\n") {
		f := strings.Fields(line)
		if len(f) < 13 {
			continue
		}
		name := f[2]
		for _, p := range virtualDisk {
			if strings.HasPrefix(name, p) {
				continue next
			}
		}
		// A whole disk has an entry in /sys/block, a partition does not.
		if _, err := os.Stat(filepath.Join(h.root, "sys/block", name)); err != nil {
			continue
		}
		if n, err := strconv.ParseUint(f[12], 10, 64); err == nil {
			out[name] = n
		}
	}
	return out
}

// cpuSensors are the hwmon drivers that measure the processor.
var cpuSensors = map[string]bool{"coretemp": true, "k10temp": true, "zenpower": true, "cpu_thermal": true}

// cpuTemp is the highest reading of a processor sensor, or nil.
func (h *hostReader) cpuTemp() *float64 {
	var best *float64
	names, _ := filepath.Glob(filepath.Join(h.root, "sys/class/hwmon/hwmon*/name"))
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil || !cpuSensors[strings.TrimSpace(string(b))] {
			continue
		}
		inputs, _ := filepath.Glob(filepath.Join(filepath.Dir(n), "temp*_input"))
		for _, in := range inputs {
			v, err := os.ReadFile(in)
			if err != nil {
				continue
			}
			if t := parseFloat(strings.TrimSpace(string(v))); t != nil {
				c := *t / 1000
				if best == nil || c > *best {
					best = &c
				}
			}
		}
	}
	return best
}
