// Package parity is the parity gate of ENG-RIG-3 (docs/design/2026-12-11-one-
// rig-oracle-health-plant-unification.md, step 3): it compares the outcome of
// every entry in the result of the bash oracle-health run with the outcome of
// `crbx-fz plant --mode seeds --entries` for the same entries, both mapped to
// the unified vocabulary (engine/outcome), and lists every difference.
//
// It only reads two result files. It runs nothing, and a diagnostic never
// repeats text of a result file beyond an entry id and a vocabulary word.
package parity

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/keyorixhq/corobix/engine/outcome"
)

// Status is how one entry compares.
type Status string

// The four cases of the table.
const (
	Same          Status = "same"
	Different     Status = "different"
	OnlyBash      Status = "only-in-bash"
	OnlyEngine    Status = "only-in-engine"
	maxResultSize        = 16 << 20
)

// Row is one entry of the comparison.
type Row struct {
	ID      string
	Status  Status
	Bash    outcome.Outcome // empty when the entry is not in the bash result
	Engine  outcome.Outcome // empty when the entry is not in the engine result
	Allowed string          // the reason of the allowlist row, when one covers the entry
}

// Report is the whole comparison, sorted by id.
type Report struct {
	Rows []Row
	// StaleAllow are allowlist ids that cover no difference: the row is out of
	// date and must go, otherwise the allowlist grows into a blanket pass.
	StaleAllow []string
}

// Failing is the number of differences not covered by the allowlist, plus the
// stale allowlist rows. The gate is clean when it is zero.
func (r Report) Failing() int {
	n := len(r.StaleAllow)
	for _, x := range r.Rows {
		if x.Status != Same && x.Allowed == "" {
			n++
		}
	}
	return n
}

// Counts returns the number of rows per status.
func (r Report) Counts() map[Status]int {
	c := map[Status]int{}
	for _, x := range r.Rows {
		c[x.Status]++
	}
	return c
}

// Compare lines the two maps up. allow maps an id to the reason it may differ.
func Compare(bash, engine map[string]outcome.Outcome, allow map[string]string) Report {
	ids := map[string]bool{}
	for id := range bash {
		ids[id] = true
	}
	for id := range engine {
		ids[id] = true
	}
	var rep Report
	for id := range ids {
		b, inB := bash[id]
		e, inE := engine[id]
		row := Row{ID: id, Bash: b, Engine: e}
		switch {
		case inB && !inE:
			row.Status = OnlyBash
		case !inB && inE:
			row.Status = OnlyEngine
		case b == e:
			row.Status = Same
		default:
			row.Status = Different
		}
		if row.Status != Same {
			row.Allowed = allow[id]
		}
		rep.Rows = append(rep.Rows, row)
	}
	sort.Slice(rep.Rows, func(i, j int) bool { return rep.Rows[i].ID < rep.Rows[j].ID })
	for id := range allow {
		if !ids[id] || statusOf(rep.Rows, id) == Same {
			rep.StaleAllow = append(rep.StaleAllow, id)
		}
	}
	sort.Strings(rep.StaleAllow)
	return rep
}

func statusOf(rows []Row, id string) Status {
	i := sort.Search(len(rows), func(i int) bool { return rows[i].ID >= id })
	if i < len(rows) && rows[i].ID == id {
		return rows[i].Status
	}
	return ""
}

// lines reads a result file into trimmed, numbered lines; blank lines and
// lines starting with "#" are dropped.
func readLines(path string) ([][]string, []int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot open %s", filepath.Base(path))
	}
	defer f.Close()
	var rows [][]string
	var nums []int
	sc := bufio.NewScanner(io.LimitReader(f, maxResultSize))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rows = append(rows, strings.Split(line, "\t"))
		nums = append(nums, n)
	}
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("%s: read error", filepath.Base(path))
	}
	return rows, nums, nil
}

func mapWord(file string, line int, word string) (outcome.Outcome, error) {
	o, ok := outcome.Map(strings.TrimSpace(word))
	if !ok {
		return "", fmt.Errorf("%s:%d: outcome word is not in the vocabulary or the mapping table", file, line)
	}
	return o, nil
}

// LoadBash reads DIR/results.tsv of the bash side: one line per entry,
// `id<TAB>word`, where word is a word oracle-health.sh writes (DETECTED,
// MISSED, ...) or one of the unified words. A header line `id<TAB>outcome`
// is accepted. This is the neutral form a converter of the real oracle-health
// output must produce (docs/runbooks/parity-run.md).
func LoadBash(dir string) (map[string]outcome.Outcome, error) {
	path := filepath.Join(dir, "results.tsv")
	rows, nums, err := readLines(path)
	if err != nil {
		return nil, err
	}
	out := map[string]outcome.Outcome{}
	for i, f := range rows {
		if i == 0 && len(f) >= 2 && f[0] == "id" && f[1] == "outcome" {
			continue
		}
		if len(f) < 2 || strings.TrimSpace(f[0]) == "" {
			return nil, fmt.Errorf("results.tsv:%d: want id<TAB>outcome", nums[i])
		}
		id := strings.TrimSpace(f[0])
		if _, dup := out[id]; dup {
			return nil, fmt.Errorf("results.tsv:%d: duplicate entry id", nums[i])
		}
		o, err := mapWord("results.tsv", nums[i], f[1])
		if err != nil {
			return nil, err
		}
		out[id] = o
	}
	return out, nil
}

// LoadEngine reads the results.tsv that `crbx-fz plant` wrote: a header line
// (defect, gen, lib, outcome, ...) and one row per defect. Columns are found by
// name, so the trailing columns may change.
func LoadEngine(path string) (map[string]outcome.Outcome, error) {
	rows, nums, err := readLines(path)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%s: no header line", filepath.Base(path))
	}
	idCol, oCol := -1, -1
	for i, h := range rows[0] {
		switch h {
		case "defect":
			idCol = i
		case "outcome":
			oCol = i
		}
	}
	if idCol < 0 || oCol < 0 {
		return nil, fmt.Errorf("%s:%d: header lacks the defect and outcome columns", filepath.Base(path), nums[0])
	}
	out := map[string]outcome.Outcome{}
	for i := 1; i < len(rows); i++ {
		f := rows[i]
		if len(f) <= idCol || len(f) <= oCol || strings.TrimSpace(f[idCol]) == "" {
			return nil, fmt.Errorf("%s:%d: short row", filepath.Base(path), nums[i])
		}
		id := strings.TrimSpace(f[idCol])
		if _, dup := out[id]; dup {
			return nil, fmt.Errorf("%s:%d: duplicate entry id", filepath.Base(path), nums[i])
		}
		o, err := mapWord(filepath.Base(path), nums[i], f[oCol])
		if err != nil {
			return nil, err
		}
		out[id] = o
	}
	return out, nil
}

// LoadAllow reads the allowlist: `id<TAB>reason` per line, "#" comments. A row
// without a reason is an error: every accepted difference says why.
func LoadAllow(path string) (map[string]string, error) {
	rows, nums, err := readLines(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for i, f := range rows {
		if len(f) < 2 || strings.TrimSpace(f[0]) == "" || strings.TrimSpace(strings.Join(f[1:], " ")) == "" {
			return nil, fmt.Errorf("%s:%d: an allowlist row needs id<TAB>reason", filepath.Base(path), nums[i])
		}
		id := strings.TrimSpace(f[0])
		if _, dup := out[id]; dup {
			return nil, fmt.Errorf("%s:%d: duplicate allowlist id", filepath.Base(path), nums[i])
		}
		out[id] = strings.TrimSpace(strings.Join(f[1:], " "))
	}
	return out, nil
}
