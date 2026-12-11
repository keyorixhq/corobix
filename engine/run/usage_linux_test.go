package run

import (
	"os"
	"os/exec"
	"testing"
)

func TestParseStatWithAwkwardName(t *testing.T) {
	p, ok := parseStat([]byte("42 (a ) b) S 7 1 1 0 -1 0 0 0 0 0 10 20 3 4 20 0 1 0 100 1000 55 0 0\n"))
	if !ok || p.pid != 42 || p.ppid != 7 || p.ticks != 37 || p.rssPages != 55 {
		t.Errorf("got %+v %v", p, ok)
	}
	if _, ok := parseStat([]byte("garbage")); ok {
		t.Error("garbage parsed")
	}
}

// A shell that starts a child which burns CPU and then waits: both the CPU time and
// the memory of the grandchild must be counted.
func TestSamplerOnShortLivedProcess(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	cmd := exec.Command(sh, "-c", `"$0" -c 'i=0; while [ $i -lt 300000 ]; do i=$((i+1)); done; sleep 0.5'; echo done`, sh)
	cmd.Env = os.Environ()
	out, u, err := combinedOutputSampled(cmd)
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if string(out) != "done\n" {
		t.Errorf("output = %q", out)
	}
	if u == nil || u.CPUSeconds <= 0 || u.PeakRSSBytes <= 0 {
		t.Fatalf("usage = %+v", u)
	}
}

func TestSampleTreeIncludesChildren(t *testing.T) {
	cmd := exec.Command("sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	_, child := sampleTree(cmd.Process.Pid)
	_, tree := sampleTree(os.Getpid())
	if child <= 0 || tree <= child {
		t.Errorf("child pages %d, tree pages %d", child, tree)
	}
}
