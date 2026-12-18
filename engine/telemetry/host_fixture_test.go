//go:build linux

package telemetry

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestHostReaderSharedFixture reads testdata/host/basic, the directory that
// ops/pve01/test-gate-v2.sh reads with the pve01 launch gate. Both sides must see
// the numbers of expect.env ("Host sources" in the schema doc).
func TestHostReaderSharedFixture(t *testing.T) {
	dir := filepath.Join("testdata", "host", "basic")
	raw, err := os.ReadFile(filepath.Join(dir, "expect.env"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(k, "#") {
			want[k] = v
		}
	}
	s := (&hostReader{root: dir}).read(time.Unix(1000, 0))
	f2 := func(p *float64) string {
		if p == nil {
			return "<nil>"
		}
		return strconv.FormatFloat(*p, 'f', 2, 64)
	}
	got := map[string]string{
		"load1":              f2(s.Load1),
		"load5":              f2(s.Load5),
		"load15":             f2(s.Load15),
		"psi_cpu_some_avg10": f2(s.PSICPU),
	}
	if s.MemAvailableBytes == nil || s.CPUTempC == nil {
		t.Fatalf("missing reading: %+v", s)
	}
	got["mem_available_kib"] = strconv.FormatInt(*s.MemAvailableBytes/1024, 10)
	got["cpu_temp_mc"] = strconv.FormatInt(int64(*s.CPUTempC*1000+0.5), 10)
	for k, g := range got {
		if g != want[k] {
			t.Errorf("%s: sampler read %q, expect.env says %q", k, g, want[k])
		}
	}
}
