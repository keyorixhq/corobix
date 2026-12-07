package changed

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/corobix/engine/target"
)

func TestFilterKeepsPackagesWithChangedCode(t *testing.T) {
	ts := []target.Target{
		{ID: "a.X", File: "/m/a/x.go"},
		{ID: "a.Y", File: "/m/a/y.go"},
		{ID: "b.Z", File: "/m/b/z.go"},
	}
	got := Filter(ts, []string{"/m/a/y.go", "/m/b/z_test.go"})
	if len(got) != 2 || got[0].ID != "a.X" || got[1].ID != "a.Y" {
		t.Fatalf("%+v", got)
	}
	if len(Filter(ts, nil)) != 0 {
		t.Fatal("no changes must select nothing")
	}
}

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t"}, args...)...)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v %s", args, err, b)
	}
}

func TestFilesAgainstRef(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	gitIn(t, dir, "init", "-q", "-b", "main")
	os.MkdirAll(filepath.Join(dir, "p"), 0o755)
	os.WriteFile(filepath.Join(dir, "p", "a.go"), []byte("package p\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "p", "b.go"), []byte("package p\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "README.md"), []byte("x\n"), 0o644)
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", "base")
	os.WriteFile(filepath.Join(dir, "p", "a.go"), []byte("package p\n// changed\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "README.md"), []byte("y\n"), 0o644)
	gitIn(t, dir, "rm", "-q", "p/b.go")
	got, err := Files(dir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != filepath.Join(dir, "p", "a.go") {
		t.Fatalf("%v", got)
	}
}

func TestRejectsOptionLikeRef(t *testing.T) {
	if _, err := Files(t.TempDir(), "--output=/tmp/x"); err == nil {
		t.Fatal("a ref that looks like an option must be refused")
	}
}
