// Package features turns kept crashing inputs into rows that describe them
// without containing them: a hash, a length and a few words from a small
// vocabulary. It is what may leave a closed folder.
//
// Two layers keep the bytes in. Every field has a fixed shape (Row.check), so
// free text from a log or a manifest cannot travel. Then the finished values
// are searched for the inputs themselves (CheckOutput) before anything is
// written.
package features

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/oracle"
	"github.com/keyorixhq/corobix/engine/triage"
)

// Row describes one input.
type Row struct {
	SHA256   string `json:"sha256"`    // of the input
	Length   int    `json:"length"`    // of the input, in bytes
	Class    string `json:"class"`     // triage class; "unclassified" when not known
	Oracle   string `json:"oracle"`    // "" when not known
	Target   string `json:"target"`    // "" when not known
	FoundAt  string `json:"found_at"`  // RFC 3339 or YYYY-MM-DD; "" when not known
	DefectID string `json:"defect_id"` // from --defect-id or the manifest
}

// Columns are the field names, in output order.
var Columns = []string{"sha256", "length", "class", "oracle", "target", "found_at", "defect_id"}

func (r Row) values() []string {
	return []string{r.SHA256, strconv.Itoa(r.Length), r.Class, r.Oracle, r.Target, r.FoundAt, r.DefectID}
}

var (
	shaRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	oracleRe = regexp.MustCompile(`^[A-Za-z0-9._-]{0,48}$`)
	targetRe = regexp.MustCompile(`^[A-Za-z0-9._/*()#:-]{0,128}$`)
	defectRe = regexp.MustCompile(`^[A-Za-z0-9._/#:-]{0,64}$`)
	fuzzDir  = regexp.MustCompile(`^Fuzz[A-Za-z0-9_]{0,100}$`)
	stampRe  = regexp.MustCompile(`^(?:unverified-)?(\d{8}T\d{6}Z)$`)
)

var classes = map[string]bool{
	triage.ClassPanicIndex: true, triage.ClassPanicNil: true, triage.ClassPanicOther: true,
	triage.ClassStack: true, triage.ClassOOM: true, triage.ClassAlloc: true, triage.ClassTimeout: true,
	triage.ClassSuperlinear: true, triage.ClassMismatch: true, triage.ClassUnknown: true,
	triage.ClassCSanitizer: true, triage.ClassCFault: true, triage.ClassSibling: true,
}

func validTime(s string) bool {
	if s == "" {
		return true
	}
	if _, err := time.Parse(time.RFC3339, s); err == nil {
		return true
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

// check holds every field to its shape. Errors name the field, never its value.
func (r Row) check() error {
	var bad []string
	for name, ok := range map[string]bool{
		"sha256":    shaRe.MatchString(r.SHA256),
		"length":    r.Length >= 0,
		"class":     classes[r.Class],
		"oracle":    oracleRe.MatchString(r.Oracle),
		"target":    targetRe.MatchString(r.Target),
		"found_at":  validTime(r.FoundAt),
		"defect_id": defectRe.MatchString(r.DefectID),
	} {
		if !ok {
			bad = append(bad, name)
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return fmt.Errorf("output refused: field(s) %s do not have the allowed shape", strings.Join(bad, ", "))
	}
	return nil
}

// oracleFor is the check that reports a class, "" when more than one can
// (both allocation checks, both cost checks) or none is known.
func oracleFor(class string) string {
	id := map[string]string{
		triage.ClassPanicIndex: "panic", triage.ClassPanicNil: "panic", triage.ClassPanicOther: "panic",
		triage.ClassStack: "stack-overflow", triage.ClassOOM: "out-of-memory", triage.ClassTimeout: "timeout",
		triage.ClassMismatch: "round-trip", triage.ClassSibling: "sibling",
		triage.ClassCFault: "c-fault", triage.ClassCSanitizer: "c-sanitizer",
	}[class]
	for _, o := range oracle.Table {
		if o.ID == id {
			return id
		}
	}
	return ""
}

// Entry is what a manifest says about one input, found by its sha256. A field
// that is set replaces what the files on disk say.
type Entry struct {
	SHA256   string `json:"sha256"`
	Class    string `json:"class,omitempty"`
	Oracle   string `json:"oracle,omitempty"`
	Target   string `json:"target,omitempty"`
	FoundAt  string `json:"found_at,omitempty"`
	DefectID string `json:"defect_id,omitempty"`
}

// ReadManifest reads a JSON array of entries.
func ReadManifest(path string) (map[string]Entry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var es []Entry
	if err := json.Unmarshal(b, &es); err != nil {
		// The decoder's message can quote the file; the file may be the wrong one.
		return nil, errors.New("manifest is not a JSON array of {sha256, defect_id, class, oracle, target, found_at}")
	}
	m := map[string]Entry{}
	for i, e := range es {
		if !shaRe.MatchString(e.SHA256) {
			return nil, fmt.Errorf("manifest entry %d: sha256 must be 64 lower-case hex digits", i)
		}
		if _, dup := m[e.SHA256]; dup {
			return nil, fmt.Errorf("manifest entry %d: sha256 listed twice", i)
		}
		m[e.SHA256] = e
	}
	return m, nil
}

// Options changes what Collect writes into the rows.
type Options struct {
	DefectID string           // defect_id of every row the manifest gives none
	Manifest map[string]Entry // by sha256
}

// Set is the result of Collect: the rows, and the inputs they describe, kept
// only so that Write can prove none of them is in what it writes.
type Set struct {
	Rows   []Row
	inputs [][]byte
	// WholeFile counts rows whose sha256 and length are of the file as stored,
	// because it is not a Go corpus file with exactly one []byte or string value.
	WholeFile int
	// Skipped counts files met in a directory that are not Go corpus files
	// (logs, meta.txt, records).
	Skipped int
	// Unmatched counts manifest entries no input was found for.
	Unmatched int
}

// maxFile is the largest file read as an input.
const maxFile = 64 << 20

const corpusHeader = "go test fuzz v1"

// Collect reads the inputs under paths. A file named directly is one input,
// whether it is a Go corpus file or raw bytes. In a directory only Go corpus
// files count. Symlinks inside a directory are not followed.
func Collect(paths []string, o Options) (Set, error) {
	var s Set
	seen := map[string]int{} // sha256 + target -> index into s.Rows
	used := map[string]bool{}
	add := func(path string, named bool) error {
		st, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !named {
			ok, err := isCorpusFile(path)
			if err != nil {
				return err
			}
			if !ok {
				s.Skipped++
				return nil
			}
		}
		if st.Size() > maxFile {
			return fmt.Errorf("%s: larger than %d MiB, not read", path, maxFile>>20)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		input, decoded := b, false
		if strings.HasPrefix(string(b), corpusHeader) {
			// ParseCorpusFile's error quotes the value, so it is dropped here.
			if v, ok := singleValue(b); ok {
				input, decoded = v, true
			}
		}
		sum := sha256.Sum256(input)
		r := Row{SHA256: hex.EncodeToString(sum[:]), Length: len(input), Class: triage.ClassUnknown}
		abs, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		r.Target = targetOf(abs)
		r.FoundAt = foundAt(abs, st.ModTime())
		if c := bundleClass(abs); c != "" {
			r.Class = c
		}
		r.Oracle = oracleFor(r.Class)
		if e, ok := o.Manifest[r.SHA256]; ok {
			used[r.SHA256] = true
			apply(&r, e)
		}
		if r.DefectID == "" {
			r.DefectID = o.DefectID
		}
		// The file as stored is looked for too: it spells the input out.
		s.inputs = append(s.inputs, input)
		if decoded {
			s.inputs = append(s.inputs, corpusValues(b))
		} else {
			// A multi-argument corpus file: look for each []byte or string in it.
			s.inputs = append(s.inputs, eachValue(b)...)
		}
		key := r.SHA256 + " " + r.Target
		if i, ok := seen[key]; ok {
			merge(&s.Rows[i], r)
			return nil
		}
		seen[key] = len(s.Rows)
		s.Rows = append(s.Rows, r)
		if !decoded {
			s.WholeFile++
		}
		return nil
	}
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return s, err
		}
		if !st.IsDir() {
			if err := add(p, true); err != nil {
				return s, err
			}
			continue
		}
		// WalkDir does not enter a root that is itself a symlink.
		root, err := filepath.EvalSymlinks(p)
		if err != nil {
			return s, err
		}
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == ".git" {
				return filepath.SkipDir
			}
			if !d.Type().IsRegular() {
				return nil
			}
			return add(path, false)
		})
		if err != nil {
			return s, err
		}
	}
	s.Unmatched = len(o.Manifest) - len(used)
	sort.Slice(s.Rows, func(i, j int) bool {
		a, b := s.Rows[i], s.Rows[j]
		if a.SHA256 != b.SHA256 {
			return a.SHA256 < b.SHA256
		}
		return a.Target < b.Target
	})
	return s, nil
}

func isCorpusFile(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := make([]byte, len(corpusHeader)+1)
	if _, err := io.ReadFull(f, h); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, nil
		}
		return false, err
	}
	return string(h) == corpusHeader+"\n", nil
}

// singleValue decodes a corpus file that holds exactly one []byte or string.
func singleValue(b []byte) ([]byte, bool) {
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) != 2 {
		return nil, false
	}
	v, err := triage.ParseCorpusFile(b)
	return v, err == nil
}

// corpusValues is the corpus file without its header line.
func corpusValues(b []byte) []byte {
	_, rest, _ := strings.Cut(string(b), "\n")
	rest = strings.TrimSpace(rest)
	for _, p := range []string{`[]byte("`, `string("`} {
		if v, ok := strings.CutPrefix(rest, p); ok {
			return []byte(strings.TrimSuffix(v, `")`))
		}
	}
	return []byte(rest)
}

// eachValue decodes the []byte and string lines of a corpus file.
func eachValue(b []byte) [][]byte {
	if !strings.HasPrefix(string(b), corpusHeader) {
		return nil
	}
	var out [][]byte
	for _, l := range strings.Split(string(b), "\n")[1:] {
		if v, err := triage.ParseCorpusFile([]byte(corpusHeader + "\n" + l)); err == nil {
			out = append(out, v, corpusValues([]byte(corpusHeader+"\n"+l)))
		}
	}
	return out
}

// targetOf is the name of the nearest directory above the file that is a fuzz
// function: testdata/fuzz/<Fn>/ and the bundle layouts of the shell runner,
// the harvester and the lane all have one.
func targetOf(path string) string {
	for d := filepath.Dir(path); d != filepath.Dir(d); d = filepath.Dir(d) {
		if n := filepath.Base(d); fuzzDir.MatchString(n) {
			return n
		}
	}
	return ""
}

// foundAt takes the time from, in order: the harvester's meta.txt next to the
// file; a directory named by the runner's timestamp; the file's own time, only
// under .crbx-fz, where the fuzzer wrote it (elsewhere a checkout or a copy
// sets it, and it says nothing).
func foundAt(path string, mtime time.Time) string {
	if meta, ok := readMeta(path); ok {
		for _, l := range strings.Split(meta, "\n") {
			if v, ok := strings.CutPrefix(l, "input_mtime="); ok {
				if t, err := time.Parse(time.RFC3339, strings.TrimSpace(v)); err == nil {
					return t.UTC().Format(time.RFC3339)
				}
			}
		}
	}
	if m := stampRe.FindStringSubmatch(filepath.Base(filepath.Dir(path))); m != nil {
		if t, err := time.Parse("20060102T150405Z", m[1]); err == nil {
			return t.Format(time.RFC3339)
		}
	}
	if strings.Contains(filepath.ToSlash(path), "/.crbx-fz/") {
		return mtime.UTC().Format(time.RFC3339)
	}
	return ""
}

// readMeta reads the meta.txt of a harvest bundle, which names its input after
// the bundle directory.
func readMeta(input string) (string, bool) {
	dir := filepath.Dir(input)
	if filepath.Base(dir) != filepath.Base(input) {
		return "", false
	}
	b, err := os.ReadFile(filepath.Join(dir, "meta.txt"))
	return string(b), err == nil
}

// bundleClass classifies the failure block a harvest bundle keeps. Only the
// class word comes out of that text.
func bundleClass(input string) string {
	meta, ok := readMeta(input)
	if !ok {
		return ""
	}
	_, block, ok := strings.Cut(meta, "--- failure (first log) ---\n")
	if !ok {
		return ""
	}
	return triage.Classify(block)
}

func apply(r *Row, e Entry) {
	if e.Class != "" {
		r.Class = e.Class
		r.Oracle = oracleFor(e.Class)
	}
	if e.Oracle != "" {
		r.Oracle = e.Oracle
	}
	if e.Target != "" {
		r.Target = e.Target
	}
	if e.FoundAt != "" {
		r.FoundAt = e.FoundAt
	}
	if e.DefectID != "" {
		r.DefectID = e.DefectID
	}
}

// merge folds a second copy of the same input for the same target into r: a
// known value wins over an unknown one, and the earliest time wins.
func merge(r *Row, o Row) {
	if r.Class == triage.ClassUnknown && o.Class != triage.ClassUnknown {
		r.Class, r.Oracle = o.Class, o.Oracle
	}
	if r.Oracle == "" {
		r.Oracle = o.Oracle
	}
	if o.FoundAt != "" && (r.FoundAt == "" || o.FoundAt < r.FoundAt) {
		r.FoundAt = o.FoundAt
	}
	if r.DefectID == "" {
		r.DefectID = o.DefectID
	}
}

// Formats Write knows.
const (
	TSV  = "tsv"
	JSON = "json"
)

// freeValues are the values that carry text from outside: oracle, target and
// defect_id. The others are computed here (sha256, length) or held to a closed
// vocabulary or a time layout by check, and searching them only gives false
// alarms: the crashing input of a time parser is often a date.
func (r Row) freeValues() []string {
	o := r.Oracle
	if o == oracleFor(r.Class) {
		o = ""
	}
	return []string{o, r.Target, r.DefectID}
}

// Write renders the rows. Nothing is written unless every field has its shape
// and length and no input can be found in the values.
func (s Set) Write(w io.Writer, format string) error {
	var all, free []string
	for _, r := range s.Rows {
		if err := CheckFields(MaxField, Columns, r.values()); err != nil {
			return err
		}
		if err := r.check(); err != nil {
			return err
		}
		all = append(all, strings.Join(r.values(), "\t"))
		free = append(free, strings.Join(r.freeValues(), "\t"))
	}
	// Values are searched, not the finished document: an input that happens to
	// look like the header or the JSON keys is not a leak.
	if err := CheckOutput([]byte(strings.Join(free, "\n")), s.inputs...); err != nil {
		return err
	}
	switch format {
	case TSV:
		_, err := fmt.Fprintln(w, strings.Join(append([]string{strings.Join(Columns, "\t")}, all...), "\n"))
		return err
	case JSON:
		rows := s.Rows
		if rows == nil {
			rows = []Row{}
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}
	return fmt.Errorf("unknown format %q (tsv or json)", format)
}
