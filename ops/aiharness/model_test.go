package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newModel(cmd string) *Model {
	return &Model{Cmd: cmd, Timeout: 5 * time.Second, MaxOut: 1 << 16, PriceIn: -1, PriceOut: -1}
}

func TestModelUsageAndCost(t *testing.T) {
	cmd, dir := fakeModel(t, "reply text")
	m := newModel(cmd)
	r, err := m.Run("the prompt")
	if err != nil || r.Text != "reply text" || r.TokensIn != 1000 || r.TokensOut != 200 {
		t.Fatalf("%+v %v", r, err)
	}
	if r.Cost != "unknown" {
		t.Errorf("cost without prices must be unknown, got %s", r.Cost)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "seen", "0.txt")); string(b) != "the prompt" {
		t.Errorf("stdin: %q", b)
	}
	m.PriceIn, m.PriceOut = 3, 15
	r, _ = m.Run("x")
	if r.Cost != "0.006000" {
		t.Errorf("cost %s", r.Cost)
	}
}

func TestModelWithoutUsageIsUnknown(t *testing.T) {
	r, err := newModel("echo hi").Run("")
	if err != nil || r.TokensIn != -1 || r.Cost != "unknown" {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestModelTimeoutKillsTheGroup(t *testing.T) {
	m := newModel("sleep 30 & sleep 30")
	m.Timeout = 300 * time.Millisecond
	start := time.Now()
	if _, err := m.Run(""); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Error("took too long to kill")
	}
}

func TestModelOutputCap(t *testing.T) {
	m := newModel("yes aaaaaaaa")
	m.MaxOut = 4096
	if _, err := m.Run(""); err == nil || !strings.Contains(err.Error(), "over 4096") {
		t.Fatalf("err %v", err)
	}
}

func TestModelEnvAllowList(t *testing.T) {
	t.Setenv("AIH_SECRET_TOKEN", "tok-123")
	m := newModel(`echo "[$AIH_SECRET_TOKEN]"`)
	if r, _ := m.Run(""); strings.Contains(r.Text, "tok-123") {
		t.Error("a variable outside the allow-list reached the model command")
	}
	m.EnvAllow = []string{"AIH_SECRET_TOKEN"}
	if r, _ := m.Run(""); !strings.Contains(r.Text, "tok-123") {
		t.Error("an allowed variable was dropped")
	}
}

func TestModelFailureStatus(t *testing.T) {
	if _, err := newModel("exit 3").Run(""); err == nil || !strings.Contains(err.Error(), "status 3") {
		t.Fatalf("err %v", err)
	}
}
