package parity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/keyorixhq/corobix/engine/outcome"
)

// Source names a producer of oracle-health output that Convert understands.
const (
	SourceBash = "oracle-health-bash" // lines `id<WS>WORD[<WS>rest]` of oracle-health.sh
	SourceJSON = "oracle-health-json" // the JSON report of tools/oraclehealth (per-mutant verdicts)
)

// BashWords is the explicit table of the words oracle-health.sh writes for one
// entry. It is spelled out here, not derived, so that a word is mapped on
// purpose; TestBashTableAgreesWithOutcomeMap keeps it equal to outcome.Table.
var BashWords = map[string]outcome.Outcome{
	"DETECTED":     outcome.KilledBySeeds,
	"MISSED":       outcome.Survived,
	"KNOWN-BLIND":  outcome.KnownBlind,
	"BLIND-FIXED":  outcome.KilledBySeeds,
	"WRONG-MARKER": outcome.WrongMarker,
	"CONTROL-RED":  outcome.ControlFailed,
	"PLANT-STALE":  outcome.HarnessError,
	"PLANT-BROKEN": outcome.HarnessError,
	"SKIP":         outcome.Skip,
}

// JSONVerdicts is the table of the per-mutant verdicts of tools/oraclehealth.
// Judgement calls (design doc, "Converting oracle-health output"): KILLED is
// killed-by-seeds, because the gate compares against `plant --mode seeds`;
// EQUIVALENT-SUSPECTED survived and nobody proved it equivalent; TIMEOUT,
// BUILD-FAIL and ERROR say nothing about the defect, so they are harness-error.
var JSONVerdicts = map[string]outcome.Outcome{
	"KILLED":               outcome.KilledBySeeds,
	"SURVIVED":             outcome.Survived,
	"EQUIVALENT-SUSPECTED": outcome.Survived,
	"TIMEOUT":              outcome.HarnessError,
	"BUILD-FAIL":           outcome.HarnessError,
	"ERROR":                outcome.HarnessError,
}

// Converted is one row of a converted result: one entry id and its unified word.
type Converted struct {
	ID      string
	Outcome outcome.Outcome
}

var safeToken = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,64}$`)

// say quotes a token for a diagnostic: only a short run of plain characters is
// echoed, anything else is replaced, so a diagnostic never carries free text.
func say(s string) string {
	if safeToken.MatchString(s) {
		return "\"" + s + "\""
	}
	return "(not printable)"
}

// ConvertBash reads oracle-health.sh output. Blank lines and lines starting
// with "#" are ignored; CRLF is accepted. Every other line is `id` and `WORD`
// separated by a tab or blanks, anything after them is ignored. The last line
// must end with a newline: a run that was cut off is an error, never a result.
func ConvertBash(r io.Reader) ([]Converted, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxResultSize+1))
	if err != nil {
		return nil, errors.New("read error")
	}
	if len(b) > maxResultSize {
		return nil, errors.New("input too large")
	}
	var out []Converted
	seen := map[string]bool{}
	for n, rest := 1, b; len(rest) > 0; n++ {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			if strings.TrimSpace(string(rest)) == "" {
				break
			}
			return nil, fmt.Errorf("line %d: partial last line (no newline): the run was cut off?", n)
		}
		line := strings.TrimRight(string(rest[:i]), "\r")
		rest = rest[i+1:]
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			return nil, fmt.Errorf("line %d: want id and word", n)
		}
		o, ok := BashWords[f[1]]
		if !ok {
			return nil, fmt.Errorf("line %d: unknown oracle-health word %s", n, say(f[1]))
		}
		if seen[f[0]] {
			return nil, fmt.Errorf("line %d: duplicate entry id %s", n, say(f[0]))
		}
		seen[f[0]] = true
		out = append(out, Converted{f[0], o})
	}
	if len(out) == 0 {
		return nil, errors.New("no entries in the input")
	}
	return out, nil
}

type jsonMutant struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Verdict string `json:"verdict"`
}

// ConvertJSON reads the JSON report of tools/oraclehealth: either an array of
// mutants or an object whose "mutants" array holds them. A mutant has an
// "id" (or "name") and a "verdict".
func ConvertJSON(r io.Reader) ([]Converted, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxResultSize+1))
	if err != nil {
		return nil, errors.New("read error")
	}
	if len(b) > maxResultSize {
		return nil, errors.New("input too large")
	}
	var ms []jsonMutant
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '[' {
		err = json.Unmarshal(t, &ms)
	} else {
		var doc struct {
			Mutants []jsonMutant `json:"mutants"`
		}
		err = json.Unmarshal(t, &doc)
		ms = doc.Mutants
	}
	if err != nil {
		return nil, errors.New("not a JSON oracle-health report")
	}
	var out []Converted
	seen := map[string]bool{}
	for i, m := range ms {
		id := m.ID
		if id == "" {
			id = m.Name
		}
		if strings.TrimSpace(id) == "" {
			return nil, fmt.Errorf("mutant %d: no id", i+1)
		}
		o, ok := JSONVerdicts[m.Verdict]
		if !ok {
			return nil, fmt.Errorf("mutant %d: unknown oracle-health verdict %s", i+1, say(m.Verdict))
		}
		if seen[id] {
			return nil, fmt.Errorf("mutant %d: duplicate entry id %s", i+1, say(id))
		}
		seen[id] = true
		out = append(out, Converted{id, o})
	}
	if len(out) == 0 {
		return nil, errors.New("no mutants in the input")
	}
	return out, nil
}

// Convert dispatches on the source name.
func Convert(source string, r io.Reader) ([]Converted, error) {
	switch source {
	case SourceBash:
		return ConvertBash(r)
	case SourceJSON:
		return ConvertJSON(r)
	}
	return nil, fmt.Errorf("unknown source %s (want %s or %s)", say(source), SourceBash, SourceJSON)
}

// WriteResults writes the neutral `id<TAB>word` form LoadBash reads, sorted by id.
func WriteResults(w io.Writer, rows []Converted) error {
	rows = append([]Converted(nil), rows...)
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	for _, r := range rows {
		if strings.ContainsAny(r.ID, "\t\r\n") || strings.HasPrefix(r.ID, "#") {
			return fmt.Errorf("entry id %s cannot be written to a tsv", say(r.ID))
		}
		if _, err := fmt.Fprintf(w, "%s\t%s\n", r.ID, r.Outcome); err != nil {
			return err
		}
	}
	return nil
}
