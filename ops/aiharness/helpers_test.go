package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mini = "testdata/mini"

// fakeModel writes a model command to a temp dir: it stores every prompt it is
// given in seen/N.txt and answers with reply1, reply2, ... (the last one is
// repeated), and reports USAGE on stderr.
func fakeModel(t *testing.T, replies ...string) (cmd, dir string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "seen"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i, r := range replies {
		write(t, filepath.Join(dir, "reply"+string(rune('1'+i))), r)
	}
	script := `#!/bin/sh
d="` + dir + `"
n=$(ls "$d/seen" | wc -l | tr -d " ")
cat > "$d/seen/$n.txt"
n=$((n+1))
[ -f "$d/reply$n" ] || n=` + string(rune('0'+len(replies))) + `
cat "$d/reply$n"
echo "USAGE in=1000 out=200" >&2
`
	write(t, filepath.Join(dir, "model.sh"), script)
	if err := os.Chmod(filepath.Join(dir, "model.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "model.sh"), dir
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fence(src string) string { return "Here you go.\n```go\n" + src + "\n```\n" }

// leaks reports every file under dir that contains needle.
func leaks(t *testing.T, dir, needle string) []string {
	t.Helper()
	var hit []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), needle) {
				hit = append(hit, p)
			}
		}
		return nil
	})
	return hit
}
