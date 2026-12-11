package telemetry

import (
	"path/filepath"
	"testing"
	"time"
)

func TestHostReaderOnFakeProc(t *testing.T) {
	root := t.TempDir()
	set := func(files map[string]string) {
		for name, text := range files {
			write(t, filepath.Join(root, name), text)
		}
	}
	set(map[string]string{
		"proc/stat":                          "cpu  100 0 100 700 100 0 0 0 50 0\ncpu0 1 2 3 4\n",
		"proc/loadavg":                       "1.50 2.00 2.50 3/400 123\n",
		"proc/meminfo":                       "MemTotal:  1000 kB\nMemAvailable:  400 kB\nSwapTotal: 100 kB\nSwapFree: 75 kB\nHugePages_Total: 0\n",
		"proc/pressure/cpu":                  "some avg10=12.50 avg60=1.00 avg300=0.00 total=1\nfull avg10=99.00 avg60=0 avg300=0 total=0\n",
		"proc/diskstats":                     "8 0 sda 0 0 0 0 0 0 0 0 0 1000 0\n8 1 sda1 0 0 0 0 0 0 0 0 0 9999 0\n7 0 loop0 0 0 0 0 0 0 0 0 0 5 0\n",
		"sys/block/sda/dev":                  "8:0\n",
		"sys/block/loop0/dev":                "7:0\n",
		"sys/class/hwmon/hwmon0/name":        "nvme\n",
		"sys/class/hwmon/hwmon0/temp1_input": "99000\n",
		"sys/class/hwmon/hwmon1/name":        "k10temp\n",
		"sys/class/hwmon/hwmon1/temp1_input": "61500\n",
		"sys/class/hwmon/hwmon1/temp2_input": "48000\n",
	})
	h := &hostReader{root: root}
	at := time.Unix(1000, 0)
	s := h.read(at)
	if s.CPUBusy != nil || s.DiskBusy != nil {
		t.Errorf("a fraction from one reading: %+v", s)
	}
	if *s.Load1 != 1.5 || *s.Load15 != 2.5 || *s.MemAvailableBytes != 400*1024 || *s.SwapUsedBytes != 25*1024 || *s.PSICPU != 12.5 || s.PSIMem != nil || *s.CPUTempC != 61.5 {
		t.Errorf("%+v", s)
	}
	if h.memTotal() != 1000*1024 {
		t.Error("mem total")
	}
	// 300 busy of 400 ticks; the disk was busy 500 ms of 2 s.
	set(map[string]string{
		"proc/stat":      "cpu  300 0 200 750 150 0 0 0 90 0\n",
		"proc/diskstats": "8 0 sda 0 0 0 0 0 0 0 0 0 1500 0\n8 1 sda1 0 0 0 0 0 0 0 0 0 99999 0\n",
	})
	s = h.read(at.Add(2 * time.Second))
	if s.CPUBusy == nil || *s.CPUBusy != 0.75 || s.DiskBusy == nil || *s.DiskBusy != 0.25 {
		t.Errorf("cpu %v disk %v", s.CPUBusy, s.DiskBusy)
	}
	// A host with none of it gives an empty sample, not zeros.
	if s := (&hostReader{root: t.TempDir()}).read(at); s != (Sample{}) {
		t.Errorf("%+v", s)
	}
}

func TestSamplerWritesFirstAndLast(t *testing.T) {
	w, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w.StartSampler(time.Hour)()
	got, skipped, bad, err := readLines(w.Dir(), HostFile, checkSample)
	if len(got) != 2 || skipped != 0 || bad != nil || err != nil || got[0].Load1 == nil {
		t.Errorf("%d samples, %v %v", len(got), bad, err)
	}
}
