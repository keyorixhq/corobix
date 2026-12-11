package run

import (
	"bytes"
	"os/exec"
	"time"
)

// Usage is what the process tree of one go test run used: the go command, the
// compiler and linker it started, the test binary and its fuzz workers.
type Usage struct {
	CPUSeconds float64 // user plus system time
	// PeakRSSBytes is the largest sum of resident memory over the tree seen in any
	// sample; a spike between two samples is missed, and pages shared between
	// processes are counted once per process.
	PeakRSSBytes int64
}

// sampleEvery is how often the process tree is looked at. The first sample is taken
// after firstSample so that a run shorter than the interval is seen at all.
const (
	sampleEvery = 2 * time.Second
	firstSample = 200 * time.Millisecond
)

// add sums the CPU time of two runs and keeps the higher memory peak.
func (u *Usage) add(v *Usage) *Usage {
	if u == nil {
		return v
	}
	if v == nil {
		return u
	}
	return &Usage{CPUSeconds: u.CPUSeconds + v.CPUSeconds, PeakRSSBytes: max(u.PeakRSSBytes, v.PeakRSSBytes)}
}

// combinedOutputSampled is cmd.CombinedOutput that also watches what the process
// tree uses. The Usage is nil where sampling is not available (ResourcesSupported).
func combinedOutputSampled(cmd *exec.Cmd) ([]byte, *Usage, error) {
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf // the same writer: os/exec serializes the writes
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	stop := startSampler(cmd.Process.Pid)
	err := cmd.Wait()
	return buf.Bytes(), stop(cmd.ProcessState), err
}
