// Package entries reads the oracle-health entries of keyorix
// (scripts/fuzzing/oracle-health/entries.d: one <id>.conf per entry, with its
// patch files) into the engine's model. It only reads: nothing is written, and
// nothing an entry names (CMD, REPLAY_GEN, a patch) is run or applied.
//
// The format and its rules are those of oh_parse_conf in oracle-health/lib.sh.
// Where this reader is stricter than the script it says so at the rule.
//
// A diagnostic names the file, the line and the rule. It never repeats anything
// written in a line, neither the key nor the value.
package entries

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// Kind is how an entry proves that an oracle sees a defect.
type Kind string

// The kinds of an entry.
const (
	KindPlant    Kind = "plant"    // apply a patch, run the harness
	KindSelftest Kind = "selftest" // run a command that tests the oracle itself
)

// Needs is the outside service an entry cannot run without.
type Needs string

// The values of NEEDS.
const (
	NeedsNone        Needs = "none"
	NeedsPG          Needs = "pg"
	NeedsPGSuperuser Needs = "pg-superuser"
)

const (
	defaultModuleDir = "."
	defaultTimeout   = 300
	// maxConfBytes bounds what is read from one conf; real ones are about 1 KB.
	maxConfBytes = 1 << 20
)

var knownKeys = []string{
	"FAMILY", "DESC", "KIND", "MODULE_DIR", "PKG", "RUN", "TARGET", "NEEDS", "MARKERS",
	"PATCH", "REPLAY_GEN", "REPLAY_DIR", "TIMEOUT", "KNOWN_BLIND", "HEAVY", "CMD", "VERIFIED",
}

// Entry is one oracle-health entry. Text fields are as written in the conf.
type Entry struct {
	ID         string // base name of the conf, without .conf
	Family     string
	Desc       string
	Kind       Kind
	ModuleDir  string
	Pkg        string
	Run        string
	Target     string
	Needs      Needs
	Markers    string // all markers, separated by " || "
	Patch      string // PATCH as written; empty means <id>.patch
	ReplayGen  string // never run
	ReplayDir  string
	Timeout    int // seconds
	KnownBlind string
	Heavy      bool
	Cmd        string // never run
	Verified   string

	// Dir is the entries directory. Set by LoadDir.
	Dir string
	// PatchFiles are the paths of the entry's patches, inside the entries
	// directory. Set by LoadDir (Parse sees no directory).
	PatchFiles []string
	// Lines maps a key that was set to the line it was last set on.
	Lines map[string]int
}

// Error is one broken rule. Line is 0 when the rule is about the file as a whole.
type Error struct {
	File string
	Line int
	Rule string
}

func (e *Error) Error() string {
	f := e.File
	if q := strconv.Quote(f); q != `"`+f+`"` {
		f = q // a file name cannot send control characters to the terminal
	}
	if e.Line == 0 {
		return f + ": " + e.Rule
	}
	return fmt.Sprintf("%s:%d: %s", f, e.Line, e.Rule)
}

// Errors is every broken rule that was found, in file and line order.
type Errors []*Error

func (es Errors) Error() string {
	s := make([]string, len(es))
	for i, e := range es {
		s[i] = e.Error()
	}
	return strings.Join(s, "\n")
}

// Warning is something that does not stop the entries from loading.
type Warning struct {
	File string `json:"file"`
	Line int    `json:"line,omitempty"`
	Msg  string `json:"msg"`
}

func (w Warning) String() string {
	return (&Error{File: w.File, Line: w.Line, Rule: w.Msg}).Error()
}

// Parse reads one conf. A broken rule gives an Errors value with all of them.
func Parse(r io.Reader, id string) (Entry, error) {
	e, _, errs := parse(r, id)
	if len(errs) > 0 {
		return Entry{}, errs
	}
	return e, nil
}

func parse(r io.Reader, id string) (Entry, []Warning, Errors) {
	file := id + ".conf"
	var errs Errors
	var warns []Warning
	bad := func(line int, rule string) { errs = append(errs, &Error{File: file, Line: line, Rule: rule}) }

	vals := map[string]string{}
	lines := map[string]int{}
	br := bufio.NewReader(io.LimitReader(r, maxConfBytes+1))
	total := 0
	for n := 1; ; n++ {
		line, err := br.ReadString('\n')
		total += len(line)
		if err != nil && !errors.Is(err, io.EOF) {
			bad(n, "cannot be read")
			return Entry{}, warns, errs
		}
		if total > maxConfBytes {
			bad(0, "file is larger than 1 MiB")
			return Entry{}, warns, errs
		}
		last := err != nil
		// As bash `IFS= read -r`: NUL bytes are dropped, nothing is trimmed,
		// so a CR stays and only a '#' in the first column is a comment.
		line = strings.ReplaceAll(strings.TrimSuffix(line, "\n"), "\x00", "")
		if line != "" && !strings.HasPrefix(line, "#") {
			key, val, ok := strings.Cut(line, "=")
			switch {
			case !ok:
				bad(n, "not KEY=VALUE")
			case !slices.Contains(knownKeys, key):
				bad(n, "unknown key")
			default:
				if first, dup := lines[key]; dup {
					warns = append(warns, Warning{File: file, Line: n,
						Msg: fmt.Sprintf("%s is set again (first on line %d); the last one counts", key, first)})
				}
				vals[key], lines[key] = val, n
			}
		}
		if last {
			break
		}
	}

	// As bash `${VAR:=default}`: a key set to nothing gets the default too.
	or := func(key, def string) string {
		if v := vals[key]; v != "" {
			return v
		}
		return def
	}
	e := Entry{
		ID:         id,
		Family:     vals["FAMILY"],
		Desc:       vals["DESC"],
		Kind:       Kind(or("KIND", string(KindPlant))),
		ModuleDir:  or("MODULE_DIR", defaultModuleDir),
		Pkg:        vals["PKG"],
		Run:        vals["RUN"],
		Target:     vals["TARGET"],
		Needs:      Needs(or("NEEDS", string(NeedsNone))),
		Markers:    vals["MARKERS"],
		Patch:      vals["PATCH"],
		ReplayGen:  vals["REPLAY_GEN"],
		ReplayDir:  vals["REPLAY_DIR"],
		Timeout:    defaultTimeout,
		KnownBlind: vals["KNOWN_BLIND"],
		Cmd:        vals["CMD"],
		Verified:   vals["VERIFIED"],
		Lines:      lines,
	}

	switch e.Kind {
	case KindPlant:
		if e.Pkg == "" || e.Run == "" || e.Markers == "" {
			bad(lines["KIND"], "KIND=plant needs PKG, RUN and MARKERS")
		}
	case KindSelftest:
		if e.Cmd == "" || e.Markers == "" {
			bad(lines["KIND"], "KIND=selftest needs CMD and MARKERS")
		}
	default:
		bad(lines["KIND"], "KIND must be plant or selftest")
	}
	switch e.Needs {
	case NeedsNone, NeedsPG, NeedsPGSuperuser:
	default:
		bad(lines["NEEDS"], "NEEDS must be none, pg or pg-superuser")
	}
	// Stricter than oh_parse_conf, which does not look at these two: the typed
	// fields cannot hold anything else.
	if v := vals["TIMEOUT"]; v != "" {
		t, err := strconv.Atoi(v)
		if err != nil || t <= 0 {
			bad(lines["TIMEOUT"], "TIMEOUT must be a positive whole number of seconds")
		}
		e.Timeout = t
	}
	switch or("HEAVY", "0") {
	case "0":
	case "1":
		e.Heavy = true
	default:
		bad(lines["HEAVY"], "HEAVY must be 0 or 1")
	}
	return e, warns, errs
}
