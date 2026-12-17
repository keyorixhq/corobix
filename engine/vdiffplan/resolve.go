package vdiffplan

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/fuzzconf"
)

// Discovered is what the mapping needs of a function `crbx-fz discover` lists.
type Discovered struct {
	ID      string // the id `vdiff --target` takes
	PkgPath string
	Name    string // function or method name
	Recv    string // receiver type, "" for a plain function
}

// ScanFunc lists the targets discover finds in a module tree.
type ScanFunc func(tree string) ([]Discovered, error)

// ScanTree is the scan Main uses; tests replace it. The default runs the real
// discovery (go/packages: it reads the tree and, like vdiff itself, needs no
// network when the dependencies are cached).
var ScanTree ScanFunc = func(tree string) ([]Discovered, error) {
	res, err := discover.Scan(discover.Options{Root: tree, Max: 0})
	if err != nil {
		return nil, err
	}
	out := make([]Discovered, 0, len(res.Targets))
	for _, t := range res.Targets {
		out = append(out, Discovered{ID: t.ID, PkgPath: t.PkgPath, Name: t.Name, Recv: t.Recv})
	}
	return out, nil
}

// RunID maps a keyorix target (package path | FuzzFunc) to the discover id of
// the function it exercises. A row of ids (target id -> discover id) wins and
// must name an id that discover lists. Otherwise FuzzXxx names the function or
// method Xxx of the same package, and the match must be unique. On failure the
// id is "" and the reason says why. The match is by name only: that a Fuzz
// function really calls that function is not checked.
func RunID(t fuzzconf.Target, disc []Discovered, ids map[string]string) (id, reason string) {
	if want, ok := ids[t.ID]; ok {
		for _, d := range disc {
			if d.ID == want {
				return want, ""
			}
		}
		return "", "the --ids row names an id that is not listed by discover in the pinned tree"
	}
	name := strings.TrimPrefix(t.FuzzFunc, "Fuzz")
	var hit []string
	for _, d := range disc {
		if d.PkgPath == t.Pkg && d.Name == name && name != "" {
			hit = append(hit, d.ID)
		}
	}
	switch len(hit) {
	case 1:
		return hit[0], ""
	case 0:
		return "", "no discover target " + strconv.Quote(name) + " in package " + t.Pkg + " (add an --ids row if the fuzz function exercises another function)"
	}
	return "", fmt.Sprintf("ambiguous: %d discover targets named %q in package %s (add an --ids row)", len(hit), name, t.Pkg)
}

// escapeModule is the module cache's spelling: capitals become "!" and the lowercase letter.
func escapeModule(m string) string {
	var b strings.Builder
	for _, r := range m {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// TreeDir is where a module version lives in a module cache laid out like
// GOMODCACHE.
func TreeDir(cache, module, version string) string {
	return filepath.Join(cache, escapeModule(module)+"@"+version)
}

var releaseRe = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)(\+incompatible)?$`)

// CacheNewest is the newest release (no pre-release, no pseudo-version) of
// module that cache holds as a directory; "" when there is none. It lists a
// directory and nothing else: no network.
func CacheNewest(cache, module string) string {
	esc := escapeModule(module)
	matches, _ := filepath.Glob(filepath.Join(cache, esc+"@v*"))
	best := ""
	for _, m := range matches {
		v := strings.TrimPrefix(filepath.Base(m), filepath.Base(esc)+"@")
		if !releaseRe.MatchString(v) {
			continue
		}
		if best == "" || Newer(v, best) {
			best = v
		}
	}
	return best
}

// Resolve gives every row the discover id of its target, found in the pinned
// tree of the library under trees (module cache layout). A row that cannot be
// resolved (no pinned tree, scan failed, no unique match) moves to Skipped with
// the reason: after Resolve every row names a runnable target. Each tree is
// scanned once.
func Resolve(p *Plan, ts []fuzzconf.Target, trees string, ids map[string]string, scan ScanFunc) {
	byID := map[string]fuzzconf.Target{}
	for _, t := range ts {
		byID[t.ID] = t
	}
	type scanned struct {
		disc []Discovered
		err  error
	}
	cache := map[string]scanned{}
	rows := p.Rows[:0:0]
	for _, r := range p.Rows {
		dir := TreeDir(trees, r.Library, r.Pinned)
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			p.Skipped = append(p.Skipped, Skip{r.Target, "no pinned tree " + filepath.Base(dir) + " under --trees"})
			continue
		}
		sc, ok := cache[dir]
		if !ok {
			sc.disc, sc.err = scan(dir)
			cache[dir] = sc
		}
		if sc.err != nil {
			p.Skipped = append(p.Skipped, Skip{r.Target, "discover failed in the pinned tree: " + strings.ReplaceAll(sc.err.Error(), "\n", "; ")})
			continue
		}
		id, why := RunID(byID[r.Target], sc.disc, ids)
		if id == "" {
			p.Skipped = append(p.Skipped, Skip{r.Target, why})
			continue
		}
		r.RunID = id
		rows = append(rows, r)
	}
	p.Rows = rows
	p.Resolved = true
	sort.Slice(p.Skipped, func(i, j int) bool { return p.Skipped[i].Target < p.Skipped[j].Target })
}

// ParseIDs reads `target id<TAB>discover id` lines (# comments allowed); the
// format is the one of --libs.
func ParseIDs(r io.Reader) (map[string]string, error) { return ParseLibs(r) }
