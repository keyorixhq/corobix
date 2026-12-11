//go:build !linux

package telemetry

import "time"

// HostSupported says whether host.jsonl can be written here.
const HostSupported = false

type hostReader struct{}

func newHostReader() *hostReader          { return &hostReader{} }
func (*hostReader) read(time.Time) Sample { return Sample{} }
func (*hostReader) memTotal() int64       { return 0 }
