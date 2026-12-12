package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const canary = "canary-ZQ7" // part of the synthetic reproducer in testdata/fixture

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// treeHash hashes every file name and content under dir.
func treeHash(t *testing.T, dir string) string {
	t.Helper()
	h := sha256.New()
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			h.Write([]byte(p))
			h.Write(b)
		}
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))
}

// fixtureCopy copies testdata/fixture so a test can change it.
func fixtureCopy(t *testing.T) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "mod")
	if err := copyTree("testdata/fixture", dst); err != nil {
		t.Fatal(err)
	}
	return dst
}

func patchText(t *testing.T, name string) string {
	return mustRead(t, "testdata/patches/"+name+".patch")
}

// fakeModel writes a model script. It saves the prompt next to itself, records the
// environment it was given, and answers with the fixed reply (the only thing it does).
type fakeModel struct {
	Model *Model
	Dir   string
}

func newFake(t *testing.T, reply string) *fakeModel {
	t.Helper()
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "reply.json"), []byte(reply), 0o644)
	script := "#!/bin/sh\ncat > " + d + "/prompt.txt\nenv > " + d + "/env.txt\ncat " + d + "/reply.json\necho 'USAGE in=11 out=7' >&2\n"
	os.WriteFile(filepath.Join(d, "model.sh"), []byte(script), 0o755)
	return &fakeModel{Dir: d, Model: &Model{Cmd: filepath.Join(d, "model.sh"), Name: "fake", Version: "0", Temperature: "0",
		Timeout: 10 * time.Second, MaxReply: 1 << 16}}
}

func replyOf(t *testing.T, patch string) string {
	b, err := json.Marshal(Reply{Patch: patch, Explanation: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func opts(t *testing.T, mod string, m *Model) Options {
	return Options{Module: mod, Pkg: ".", Fuzz: "FuzzRecords", Repro: "repro-len-overrun", Out: filepath.Join(t.TempDir(), "out"),
		Model: m, Attempts: 1, MaxLines: 80, MaxMessage: 2000, StepTimeout: 3 * time.Minute}
}

// runWith runs the tool on a copy of the fixture with a fake model answering reply.
func runWith(t *testing.T, reply string, tweak func(*Options)) (*Report, Options, *fakeModel) {
	t.Helper()
	f := newFake(t, reply)
	o := opts(t, fixtureCopy(t), f.Model)
	if tweak != nil {
		tweak(&o)
	}
	rep, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	return rep, o, f
}

func outcomeOf(rep *Report) string {
	if len(rep.Attempts) == 0 {
		return rep.Outcome
	}
	return rep.Attempts[0].Outcome
}

func hasAll(s string, subs ...string) bool {
	for _, x := range subs {
		if !strings.Contains(s, x) {
			return false
		}
	}
	return true
}
