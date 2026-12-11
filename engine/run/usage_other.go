//go:build !linux

package run

import "os"

// ResourcesSupported says whether CPU time and memory of a run can be measured here.
const ResourcesSupported = false

func startSampler(int) func(*os.ProcessState) *Usage {
	return func(*os.ProcessState) *Usage { return nil }
}
