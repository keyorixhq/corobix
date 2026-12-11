package telemetry

import (
	"math"
	"runtime"
	"runtime/debug"
	"strconv"
	"time"

	"github.com/keyorixhq/corobix/engine/internal/sampleloop"
)

const noteNoHost = "the host is sampled on Linux only: no host.jsonl, only the manifest, events and results"

// NewManifest describes this machine and a run of argv that starts now.
func NewManifest(engineVersion string, argv []string, interval time.Duration) Manifest {
	m := Manifest{
		Schema: Schema,
		Host: Host{Cores: runtime.NumCPU(), MemTotalBytes: newHostReader().memTotal(),
			OS: runtime.GOOS, Arch: runtime.GOARCH, GoVersion: runtime.Version()},
		Engine:  Engine{Version: engineVersion, Commit: commit()},
		Command: SanitizeArgs(argv),
		Start:   time.Now().UTC().Format(timeLayout),
	}
	if HostSupported {
		m.Sampling = Sampling{Host: true, IntervalS: interval.Seconds()}
	} else {
		m.Sampling = Sampling{Note: noteNoHost}
	}
	return m
}

// Now is the current time as the files write it.
func Now() string { return time.Now().UTC().Format(timeLayout) }

// commit is the revision the binary was built from, with "-dirty" for changed files.
func commit() string {
	rev, dirty := "unknown", ""
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				if s.Value == "true" {
					dirty = "-dirty"
				}
			}
		}
	}
	return rev + dirty
}

// StartSampler writes a sample now, then one every interval, and a last one when
// the returned function is called. Where the host cannot be sampled it does nothing.
func (w *Writer) StartSampler(interval time.Duration) (stop func()) {
	if w == nil || !HostSupported {
		return func() {}
	}
	h := newHostReader()
	take := func() { w.Sample(h.read(time.Now())) }
	take()
	end := sampleloop.Start(interval, interval, take)
	return func() {
		end()
		take()
	}
}

// ratio is a fraction held to 0..1, three decimals.
func ratio(v float64) *float64 {
	v = math.Round(min(max(v, 0), 1)*1000) / 1000
	return &v
}

func parseFloat(s string) *float64 {
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return nil
	}
	return &v
}
