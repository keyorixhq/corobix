package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/target"
)

// PlantMarker is the panic text the planted-defect check injects.
const PlantMarker = "crbx-fz-planted-defect"

// GoEnv is the environment for every go command crbx-fz starts: two cores at
// most, so a laptop stays usable.
func GoEnv() []string {
	return append(os.Environ(), "GOMAXPROCS=2", "GOFLAGS=-p=2", "GOTOOLCHAIN=local")
}

// RunGo runs the go tool in dir and returns combined output.
func RunGo(dir string, timeout time.Duration, env []string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	cmd.Env = withPWD(env, dir)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return string(out), fmt.Errorf("timed out after %s", timeout)
	}
	return string(out), err
}

// withPWD sets PWD to dir. The go command trusts an inherited PWD when it names
// the current directory, so a PWD that goes through a symlink (/tmp on macOS,
// a linked checkout) makes it print and match overlay paths in the unresolved
// spelling, while the planted-defect check keys its overlay by the resolved
// one: every target was then rejected.
func withPWD(env []string, dir string) []string {
	out := make([]string, 0, len(env)+1)
	for _, e := range env {
		if !strings.HasPrefix(e, "PWD=") {
			out = append(out, e)
		}
	}
	if abs, err := filepath.Abs(dir); err == nil {
		if r, err := filepath.EvalSymlinks(abs); err == nil {
			abs = r
		}
		out = append(out, "PWD="+abs)
	}
	return out
}

var compileErr = regexp.MustCompile(`(?m)^(?:\./)?(\S*?(FuzzCrbx_\w+)_test\.go):(\d+):\d+: (.*)$`)

// Validate checks every generated harness before it is trusted:
//
//  1. it compiles (a harness that does not is rejected with the compiler's
//     message, never silently dropped);
//  2. the seeds run through it without a failure;
//  3. planted-defect check: a copy of the target function that panics on entry
//     is swapped in with `go test -overlay`; the harness must then fail with
//     that panic. If it does not, the harness never reaches the function, and a
//     fuzzer pointed at it would report "nothing found" with no meaning.
//
// Statuses are written into the targets.
func Validate(root string, targets []target.Target, logf func(string, ...interface{})) {
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	byDir := map[string][]int{}
	for i := range targets {
		if targets[i].Status == StatusRejected {
			continue
		}
		byDir[targets[i].HarnessDir] = append(byDir[targets[i].HarnessDir], i)
	}
	for dir, idxs := range byDir {
		rel := "./" + filepath.ToSlash(dir)
		compileLoop(root, rel, dir, targets, idxs, logf)
		for _, i := range idxs {
			t := &targets[i]
			if t.Status == StatusRejected {
				continue
			}
			smoke(root, rel, t, logf)
			if t.Status == StatusRejected {
				continue
			}
			plant(root, rel, t, logf)
		}
	}
}

func compileLoop(root, rel, dir string, ts []target.Target, idxs []int, logf func(string, ...interface{})) {
	for attempt := 0; attempt <= len(idxs); attempt++ {
		out, err := RunGo(root, 4*time.Minute, GoEnv(), "test", "-c", "-o", os.DevNull, rel)
		if err == nil {
			return
		}
		ms := compileErr.FindAllStringSubmatch(out, -1)
		bad := map[string]string{}
		for _, m := range ms {
			if _, ok := bad[m[2]]; !ok {
				bad[m[2]] = fmt.Sprintf("%s:%s: %s", m[2], m[3], m[4])
			}
		}
		if len(bad) == 0 {
			// Not attributable to one fuzz file: the whole package is unusable.
			for _, i := range idxs {
				ts[i].Status, ts[i].StatusNote = StatusRejected, compileCause(out)+firstLines(out, 3)
			}
			return
		}
		for _, i := range idxs {
			if msg, ok := bad[ts[i].FuzzFunc]; ok && ts[i].Status != StatusRejected {
				ts[i].Status, ts[i].StatusNote = StatusRejected, "generated harness does not compile: "+msg
				_ = os.Remove(filepath.Join(root, dir, ts[i].FuzzFunc+"_test.go"))
				logf("rejected %s: %s", ts[i].ID, msg)
			}
		}
	}
}

func smoke(root, rel string, t *target.Target, logf func(string, ...interface{})) {
	out, err := RunGo(root, 3*time.Minute, GoEnv(), "test", "-count=1", "-timeout=120s", "-run", "^"+t.FuzzFunc+"$", rel)
	if err != nil {
		// A starting input that fails inside the target (a panic, a loop that does not end, a check
		// that fired) is a candidate finding on documented input. It must not stop the fuzzing of
		// the target: the failing input is left out of the starting inputs and kept as the seed hit.
		cause, where := SeedCause(out)
		if cause == CauseTarget || cause == CauseTargetSpin || cause == CauseOracle {
			if hit, ok := pruneSeeds(root, rel, t, seedNote(cause, where, firstLines(failureText(out), 2)), logf); ok {
				t.SeedHit = hit
				out, err = "", nil
			}
		}
	}
	if err == nil {
		t.Status = StatusUnchecked // upgraded by plant()
		// Once more with the cost check on the starting inputs, only to say what they show.
		env := append(GoEnv(), "CRBXFZ_SEED_COST=1")
		if out2, err2 := RunGo(root, 3*time.Minute, env, "test", "-count=1", "-timeout=120s", "-run", "^"+t.FuzzFunc+"$", rel); err2 != nil && strings.Contains(out2, "crbx-fz: SUPERLINEAR") {
			t.SeedCost = firstLines(failureText(out2), 1)
			logf("%s: a starting input shows more than linear cost (not a reason to skip the target)", t.ID)
		}
		return
	}
	t.Status = StatusSeedCrash
	cause, where := SeedCause(out)
	t.SeedCause = cause
	t.StatusNote = seedNote(cause, where, firstLines(failureText(out), 2))
	logf("%s: seed already fails", t.ID)
}

// failureText picks the informative part of go test output.
func failureText(out string) string {
	for _, k := range []string{"panic:", "crbx-fz:", "fatal error:", "--- FAIL"} {
		if i := strings.Index(out, k); i >= 0 {
			return out[i:]
		}
	}
	return out
}

func plant(root, rel string, t *target.Target, logf func(string, ...interface{})) {
	fn, recv := t.Name, t.Recv
	if t.Pair != nil {
		fn, recv = t.Pair.Dec, ""
	}
	file, src, err := plantedSource(t.PkgDir, fn, recv)
	if err != nil {
		if t.Status == StatusUnchecked {
			t.StatusNote = "planted-defect check not applied: " + err.Error()
		}
		return
	}
	tmp, err := os.MkdirTemp("", "crbx-fz-plant")
	if err != nil {
		return
	}
	defer os.RemoveAll(tmp)
	repl := filepath.Join(tmp, filepath.Base(file))
	if err := os.WriteFile(repl, []byte(src), 0o644); err != nil {
		return
	}
	ov := filepath.Join(tmp, "overlay.json")
	b, _ := json.Marshal(map[string]map[string]string{"Replace": {file: repl}})
	_ = os.WriteFile(ov, b, 0o644)
	out, err := RunGo(root, 3*time.Minute, GoEnv(), "test", "-count=1", "-timeout=120s", "-overlay="+ov, "-run", "^"+t.FuzzFunc+"$", rel)
	switch {
	case err != nil && strings.Contains(out, PlantMarker):
		if t.Status == StatusSeedCrash {
			return // stays seed-crash: the harness works, the function already fails
		}
		t.Status, t.StatusNote = StatusValidated, ""
	case t.Status == StatusSeedCrash:
		return
	default:
		t.Status = StatusRejected
		t.StatusNote = "the harness never reached the function: a planted panic inside it was not seen"
		logf("rejected %s: planted defect not seen", t.ID)
	}
}

// plantedSource returns the file declaring the function and its source with a
// panic as the first statement of the body.
func plantedSource(pkgDir, name, recv string) (string, string, error) {
	files, _ := filepath.Glob(filepath.Join(pkgDir, "*.go"))
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		af, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			continue
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Name.Name != name || fd.Body == nil || recvOf(fd) != recv {
				continue
			}
			off := fset.Position(fd.Body.Lbrace).Offset
			out := string(src[:off+1]) + fmt.Sprintf("panic(%q);", PlantMarker) + string(src[off+1:])
			if r, err := filepath.EvalSymlinks(f); err == nil {
				f = r // the overlay key must be the path the go command sees
			}
			return f, out, nil
		}
	}
	return "", "", fmt.Errorf("could not find the source of %s to plant a defect in", name)
}

func recvOf(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	e := fd.Recv.List[0].Type
	if s, ok := e.(*ast.StarExpr); ok {
		e = s.X
	}
	if ix, ok := e.(*ast.IndexExpr); ok {
		e = ix.X
	}
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func firstLines(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = ls[:n]
	}
	return strings.Join(ls, " | ")
}

var errLine = regexp.MustCompile(`(?m)^(\S+\.go):\d+:\d+:`)

// compileCause says whose code does not compile when the error is not tied to
// one generated file: a file of the library (not a harness defect) or of the
// generated harness package.
func compileCause(out string) string {
	lib, gen := false, false
	for _, m := range errLine.FindAllStringSubmatch(out, -1) {
		if strings.Contains(m[1], "/.crbx-fz/harness/") || strings.Contains(m[1], ".crbx-fz/harness/") {
			gen = true
		} else {
			lib = true
		}
	}
	switch {
	case lib && !gen:
		return "the library itself does not compile here (not a harness defect): "
	case gen:
		return "generated harness code does not compile (a tool defect): "
	}
	return "harness package does not compile: "
}

// pruneSeeds runs every starting input of the harness package alone against the target. When some
// fail and some pass, the failing ones are removed from the seeds file and the target is checked
// again; true when it then passes. The seeds file is shared by every target of the package, so the
// removal holds for all of them (a seed that hangs one target is not a useful start for the others
// either). On failure the file is put back as it was.
func pruneSeeds(root, rel string, t *target.Target, note string, logf func(string, ...interface{})) (string, bool) {
	path := filepath.Join(root, strings.TrimPrefix(rel, "./"), "crbxfz_seeds_test.go")
	orig, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	lines := strings.Split(string(orig), "\n")
	var items []int // line numbers of the starting inputs, in order
	for i, l := range lines {
		if strings.HasPrefix(l, "\t\t[]byte(") {
			items = append(items, i)
		}
	}
	var bad []int
	for n := range items {
		_, err := RunGo(root, 90*time.Second, GoEnv(), "test", "-count=1", "-timeout=60s", "-run", fmt.Sprintf("^%s$/^seed#%d$", t.FuzzFunc, n), rel)
		if err != nil {
			bad = append(bad, n)
		}
	}
	if len(bad) == 0 || len(bad) == len(items) {
		return "", false
	}
	drop := map[int]bool{}
	for _, n := range bad {
		drop[items[n]] = true
	}
	var kept []string
	for i, l := range lines {
		if !drop[i] {
			kept = append(kept, l)
		}
	}
	if err := os.WriteFile(path, []byte(strings.Join(kept, "\n")), 0o644); err != nil {
		return "", false
	}
	if _, err := RunGo(root, 3*time.Minute, GoEnv(), "test", "-count=1", "-timeout=120s", "-run", "^"+t.FuzzFunc+"$", rel); err != nil {
		_ = os.WriteFile(path, orig, 0o644)
		return "", false
	}
	logf("%s: %d of %d starting inputs fail inside the target and were left out: %s", t.ID, len(bad), len(items), note)
	return fmt.Sprintf("%d of %d starting inputs fail on their own and were left out of the fuzzing: %s", len(bad), len(items), note), true
}
