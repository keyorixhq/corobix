package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Reply is the strict schema of the model reply. It is data, never instructions.
type Reply struct {
	Patch       string `json:"patch"`
	Explanation string `json:"explanation"`
}

// ParseReply accepts exactly one JSON object with the two keys and nothing after it.
func ParseReply(b []byte) (Reply, error) {
	var r Reply
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, fmt.Errorf("reply is not the schema {patch, explanation}: %v", err)
	}
	if dec.More() {
		return r, errors.New("data after the reply object")
	}
	var keys map[string]json.RawMessage
	json.Unmarshal(b, &keys)
	if _, ok := keys["patch"]; !ok {
		return r, errors.New("reply has no patch key")
	}
	if _, ok := keys["explanation"]; !ok {
		return r, errors.New("reply has no explanation key")
	}
	if strings.TrimSpace(r.Patch) == "" {
		return r, errors.New("empty patch")
	}
	return r, nil
}

// Hunk is one @@ block; Lines keep their one-character prefix (' ', '+', '-').
type Hunk struct {
	OldStart int
	Lines    []string
}

// FilePatch is the change of one file (modification or creation).
type FilePatch struct {
	Path  string // slash-separated, relative to the module root
	New   bool
	Hunks []Hunk
}

// Changed counts added plus removed lines.
func Changed(fps []FilePatch) (add, del int) {
	for _, f := range fps {
		for _, h := range f.Hunks {
			for _, l := range h.Lines {
				switch l[0] {
				case '+':
					add++
				case '-':
					del++
				}
			}
		}
	}
	return
}

var hunkRe = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

func headerName(l, prefix string) string {
	s := strings.TrimPrefix(l, prefix)
	if i := strings.IndexByte(s, '\t'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

func stripAB(s string) string {
	if strings.HasPrefix(s, "a/") || strings.HasPrefix(s, "b/") {
		return s[2:]
	}
	return s
}

// ParsePatch reads a unified diff strictly: hunk counts must match, renames,
// deletions, mode changes and binary patches are errors.
func ParsePatch(s string) ([]FilePatch, error) {
	if strings.ContainsRune(s, 0) {
		return nil, errors.New("NUL byte in patch")
	}
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	var fps []FilePatch
	for i := 0; i < len(lines); {
		l := lines[i]
		switch {
		case strings.HasPrefix(l, "diff "), strings.HasPrefix(l, "index "), strings.HasPrefix(l, "new file mode"):
			i++
		case strings.HasPrefix(l, "deleted file"), strings.HasPrefix(l, "rename "), strings.HasPrefix(l, "copy "),
			strings.HasPrefix(l, "old mode"), strings.HasPrefix(l, "new mode"), strings.HasPrefix(l, "Binary files"), strings.HasPrefix(l, "GIT binary"):
			return nil, fmt.Errorf("unsupported patch line %q", l)
		case strings.HasPrefix(l, "--- "):
			if i+1 >= len(lines) || !strings.HasPrefix(lines[i+1], "+++ ") {
				return nil, errors.New("--- without +++")
			}
			oldN, newN := headerName(l, "--- "), headerName(lines[i+1], "+++ ")
			if newN == "/dev/null" {
				return nil, errors.New("file deletion is not allowed")
			}
			fp := FilePatch{Path: stripAB(newN), New: oldN == "/dev/null"}
			if !fp.New && stripAB(oldN) != fp.Path {
				return nil, errors.New("rename is not allowed")
			}
			i += 2
			for i < len(lines) && strings.HasPrefix(lines[i], "@@") {
				m := hunkRe.FindStringSubmatch(lines[i])
				if m == nil {
					return nil, fmt.Errorf("bad hunk header %q", lines[i])
				}
				num := func(x string) int {
					if x == "" {
						return 1
					}
					n, _ := strconv.Atoi(x)
					return n
				}
				h := Hunk{OldStart: num(m[1])}
				oldN, newN := num(m[2]), num(m[4])
				i++
				for (oldN > 0 || newN > 0) && i < len(lines) {
					t := lines[i]
					if t == "" {
						t = " "
					}
					switch t[0] {
					case ' ':
						oldN--
						newN--
					case '-':
						oldN--
					case '+':
						newN--
					case '\\':
						i++
						continue
					default:
						return nil, fmt.Errorf("bad hunk line %q", lines[i])
					}
					h.Lines = append(h.Lines, t)
					i++
				}
				if oldN != 0 || newN != 0 {
					return nil, errors.New("hunk counts do not match its lines")
				}
				for i < len(lines) && strings.HasPrefix(lines[i], "\\") {
					i++
				}
				fp.Hunks = append(fp.Hunks, h)
			}
			if len(fp.Hunks) == 0 {
				return nil, errors.New("file without hunks")
			}
			fps = append(fps, fp)
		default:
			return nil, fmt.Errorf("unexpected line in patch %q", l)
		}
	}
	if len(fps) == 0 {
		return nil, errors.New("no file in patch")
	}
	return fps, nil
}

// CheckScope is the file-scope rule: only non-test .go files inside the module,
// never the harness file or anything under testdata. go.mod, go.sum and go.work
// are covered by the .go-only rule.
func CheckScope(fps []FilePatch, harnessFile string) error {
	for _, f := range fps {
		p := f.Path
		if p == "" || strings.Contains(p, "\\") || path.IsAbs(p) || !filepath.IsLocal(p) || path.Clean(p) != p {
			return fmt.Errorf("path %q is outside the module", p)
		}
		base := path.Base(p)
		switch {
		case !strings.HasSuffix(base, ".go"):
			return fmt.Errorf("%s: only .go files may be patched", p)
		case strings.HasSuffix(base, "_test.go"):
			return fmt.Errorf("%s: test files may not be patched", p)
		case p == harnessFile:
			return fmt.Errorf("%s: the harness may not be patched", p)
		}
		for _, c := range strings.Split(p, "/") {
			if c == "testdata" {
				return fmt.Errorf("%s: testdata may not be patched", p)
			}
		}
	}
	return nil
}

// ApplyPatch applies fps to the module copy at root. A path whose parent or whose
// file is a symlink, or leaves root after resolving, is refused.
func ApplyPatch(root string, fps []FilePatch) error {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	for _, f := range fps {
		full := filepath.Join(realRoot, filepath.FromSlash(f.Path))
		if !f.New {
			if st, err := os.Lstat(full); err != nil || !st.Mode().IsRegular() {
				return fmt.Errorf("%s: not a regular file in the module", f.Path)
			}
		} else if _, err := os.Lstat(full); err == nil {
			return fmt.Errorf("%s: already exists", f.Path)
		}
		if d, err := filepath.EvalSymlinks(filepath.Dir(full)); err != nil || (d != realRoot && !strings.HasPrefix(d, realRoot+string(filepath.Separator))) {
			return fmt.Errorf("%s: directory is missing or leaves the module", f.Path)
		}
		var lines []string
		trail := true
		if !f.New {
			b, err := os.ReadFile(full)
			if err != nil {
				return err
			}
			trail = bytes.HasSuffix(b, []byte("\n"))
			lines = strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
			if len(b) == 0 {
				lines = nil
			}
		}
		out, err := applyHunks(lines, f.Hunks)
		if err != nil {
			return fmt.Errorf("%s: %v", f.Path, err)
		}
		s := strings.Join(out, "\n")
		if len(out) > 0 && trail {
			s += "\n"
		}
		if err := os.WriteFile(full, []byte(s), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func applyHunks(lines []string, hunks []Hunk) ([]string, error) {
	delta, floor := 0, 0
	for n, h := range hunks {
		var oldL, newL []string
		for _, l := range h.Lines {
			if l[0] != '+' {
				oldL = append(oldL, l[1:])
			}
			if l[0] != '-' {
				newL = append(newL, l[1:])
			}
		}
		want := h.OldStart - 1 + delta
		if len(oldL) == 0 {
			want++ // a pure insertion names the line before it
		}
		pos := -1
		for d := 0; d <= len(lines) && pos < 0; d++ {
			for _, c := range []int{want - d, want + d} {
				if c >= floor && c+len(oldL) <= len(lines) && equalLines(lines[c:c+len(oldL)], oldL) {
					pos = c
					break
				}
			}
		}
		if pos < 0 {
			return nil, fmt.Errorf("hunk %d does not match the file", n+1)
		}
		lines = append(append(append([]string{}, lines[:pos]...), newL...), lines[pos+len(oldL):]...)
		floor = pos + len(newL)
		delta += len(newL) - len(oldL)
	}
	return lines, nil
}

func equalLines(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
