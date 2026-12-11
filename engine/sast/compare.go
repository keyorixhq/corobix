package sast

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Range is a run of changed lines of the patched file. A run that only deletes
// lines has no line of its own: Deleted is set and the range is the one line
// that now stands where they were.
type Range struct {
	Start, End int
	Deleted    bool
}

var hunkRe = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// PatchRanges returns, per file of a unified diff (patch -p1: the first path
// component is dropped), the changed line ranges in the patched file.
func PatchRanges(patch string) (map[string][]Range, error) {
	out := map[string][]Range{}
	lines := strings.Split(strings.ReplaceAll(patch, "\r\n", "\n"), "\n")
	file := ""
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if strings.HasPrefix(l, "+++ ") {
			file = patchPath(l[4:])
			continue
		}
		m := hunkRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		if file == "" {
			return nil, fmt.Errorf("hunk before any +++ file line")
		}
		oldN, newN := count(m[2]), count(m[4])
		n, _ := strconv.Atoi(m[3])
		var run struct{ add, del, first int }
		flush := func() {
			switch {
			case run.add > 0:
				out[file] = append(out[file], Range{Start: run.first, End: run.first + run.add - 1})
			case run.del > 0:
				at := run.first
				if at < 1 {
					at = 1
				}
				out[file] = append(out[file], Range{Start: at, End: at, Deleted: true})
			}
			run.add, run.del = 0, 0
		}
		for i++; i < len(lines) && (oldN > 0 || newN > 0); i++ {
			l = lines[i]
			switch {
			case strings.HasPrefix(l, `\`):
			case strings.HasPrefix(l, "+"):
				if run.add == 0 {
					run.first = n
				}
				run.add++
				n++
				newN--
			case strings.HasPrefix(l, "-"):
				if run.add == 0 && run.del == 0 {
					run.first = n
				}
				run.del++
				oldN--
			default: // context (a blank context line may have lost its space)
				flush()
				n++
				oldN--
				newN--
			}
		}
		flush()
		i--
		if oldN != 0 || newN != 0 {
			return nil, fmt.Errorf("file %s: hunk is shorter than its header says", file)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no hunk found")
	}
	return out, nil
}

func count(s string) int {
	if s == "" {
		return 1
	}
	n, _ := strconv.Atoi(s)
	return n
}

// patchPath turns "b/dir/f.go\t2024..." into "dir/f.go".
func patchPath(s string) string {
	if i := strings.IndexAny(s, "\t"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[i+1:]
	}
	return filepath.ToSlash(filepath.Clean(s))
}

// Verdicts of Compare.
const (
	Seen    = "SEEN"
	NotSeen = "NOT-SEEN"
)

// Hit is a finding that overlaps a changed range.
type Hit struct {
	Tool string `json:"tool"`
	Rule string `json:"rule"`
	File string `json:"file"`
	Line int    `json:"line"`
}

// Result is the verdict for one planted defect.
type Result struct {
	ID      string `json:"id"`
	Verdict string `json:"verdict"`
	Hits    []Hit  `json:"hits,omitempty"`
}

// Overlaps reports whether findings lines [fs,fe] touch the range r widened by window lines.
func Overlaps(fs, fe int, r Range, window int) bool {
	return fs <= r.End+window && fe >= r.Start-window
}

var patchName = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9_.-]*)\.patch$`)

// Compare checks every patches/<id>.patch of a plant defects directory against
// the findings. Files are only read.
func Compare(findings []Finding, defectsDir string, window int) ([]Result, error) {
	if window < 0 {
		return nil, fmt.Errorf("window must not be negative")
	}
	ents, err := os.ReadDir(filepath.Join(defectsDir, "patches"))
	if err != nil {
		return nil, err
	}
	var res []Result
	for _, e := range ents {
		m := patchName.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(defectsDir, "patches", e.Name()))
		if err != nil {
			return nil, err
		}
		ranges, err := PatchRanges(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %v", e.Name(), err)
		}
		r := Result{ID: m[1], Verdict: NotSeen}
		for _, f := range findings {
			for _, rg := range ranges[f.File] {
				if Overlaps(f.Start, f.End, rg, window) {
					r.Hits = append(r.Hits, Hit{f.Tool, f.Rule, f.File, f.Start})
					break
				}
			}
		}
		if len(r.Hits) > 0 {
			r.Verdict = Seen
		}
		res = append(res, r)
	}
	if len(res) == 0 {
		return nil, fmt.Errorf("no patches/<id>.patch in %s", defectsDir)
	}
	sort.Slice(res, func(i, j int) bool { return res[i].ID < res[j].ID })
	return res, nil
}

// Summary is "seen N of M".
func Summary(rs []Result) string {
	n := 0
	for _, r := range rs {
		if r.Verdict == Seen {
			n++
		}
	}
	return fmt.Sprintf("seen %d of %d", n, len(rs))
}
