package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// PlanRow is one pre-registered function.
type PlanRow struct {
	Lib, ID, Role string // role: target or control
	Defect        string // patch (patch -p1) that plants the defect; absolute path, "" = none
	Note          string // optional note file for the prompt; absolute path
}

// Plan is the pre-registration: only functions listed in it are run.
type Plan struct {
	Rows []PlanRow
	SHA  string // sha256 of the plan file as read
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// readTSV parses a tab-separated file with a header line; blank lines and lines
// starting with # are skipped.
func readTSV(b []byte) (cols []string, rows [][]string, err error) {
	for i, l := range strings.Split(string(b), "\n") {
		l = strings.TrimRight(l, "\r")
		if strings.TrimSpace(l) == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if cols == nil {
			cols = f
			continue
		}
		for len(f) < len(cols) {
			f = append(f, "")
		}
		if len(f) > len(cols) {
			return nil, nil, fmt.Errorf("line %d: %d fields, header has %d", i+1, len(f), len(cols))
		}
		rows = append(rows, f)
	}
	return cols, rows, nil
}

func colIndex(cols []string, want ...string) (map[string]int, error) {
	m := map[string]int{}
	for i, c := range cols {
		m[c] = i
	}
	for _, w := range want {
		if _, ok := m[w]; !ok {
			return nil, fmt.Errorf("missing column %q", w)
		}
	}
	return m, nil
}

// LoadPlan reads the plan file (format: README.md).
func LoadPlan(path string) (*Plan, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cols, rows, err := readTSV(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	ix, err := colIndex(cols, "lib", "id", "role")
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	p := &Plan{SHA: sha(b)}
	dir := filepath.Dir(path)
	abs := func(f string) string {
		if f == "" || filepath.IsAbs(f) {
			return f
		}
		return filepath.Join(dir, f)
	}
	seen := map[string]bool{}
	for _, r := range rows {
		row := PlanRow{Lib: r[ix["lib"]], ID: r[ix["id"]], Role: r[ix["role"]]}
		if i, ok := ix["defect"]; ok {
			row.Defect = abs(r[i])
		}
		if i, ok := ix["note"]; ok {
			row.Note = abs(r[i])
		}
		if row.Role != "target" && row.Role != "control" {
			return nil, fmt.Errorf("%s: %s: role %q is not target or control", path, row.ID, row.Role)
		}
		if row.ID == "" || seen[row.Lib+"/"+row.ID] {
			return nil, fmt.Errorf("%s: empty or duplicate id %q", path, row.ID)
		}
		seen[row.Lib+"/"+row.ID] = true
		p.Rows = append(p.Rows, row)
	}
	if len(p.Rows) == 0 {
		return nil, fmt.Errorf("%s: no rows", path)
	}
	return p, nil
}

// Find returns the plan row of a function of a library.
func (p *Plan) Find(lib, id string) (PlanRow, bool) {
	for _, r := range p.Rows {
		if r.Lib == lib && r.ID == id {
			return r, true
		}
	}
	return PlanRow{}, false
}

// CheckFunctions confirms every plan row of lib is a row of functions.tsv
// (lib id kind status scope primary_code all_codes detail).
func CheckFunctions(path, lib string, p *Plan) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cols, rows, err := readTSV(b)
	if err != nil {
		return err
	}
	ix, err := colIndex(cols, "lib", "id")
	if err != nil {
		return fmt.Errorf("%s: %v", path, err)
	}
	have := map[string]bool{}
	for _, r := range rows {
		have[r[ix["lib"]]+"/"+r[ix["id"]]] = true
	}
	for _, r := range p.Rows {
		if r.Lib == lib && !have[lib+"/"+r.ID] {
			return fmt.Errorf("plan function %s/%s is not in %s", lib, r.ID, path)
		}
	}
	return nil
}
