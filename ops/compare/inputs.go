package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// Values of a table cell.
const (
	Found   = "found"
	Missed  = "missed"
	Dropped = "dropped-by-llm"
	Unsure  = "unsure"
	NotRun  = "not-run"
)

const maxFile = 64 << 20

var (
	idRe  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	locRe = regexp.MustCompile(`^[A-Za-z0-9_./-]{1,200}:[0-9]+(-[0-9]+)?$`)
)

// Defect is a row of the defect list: id and file:line only.
type Defect struct {
	ID  string `json:"id"`
	Loc string `json:"file_line"`
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, maxFile)
	}
	return b, nil
}

// tsv returns the rows of a tab-separated text as maps keyed by header.
func tsv(b []byte) ([]map[string]string, error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var head []string
	var rows []map[string]string
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if head == nil {
			head = f
			continue
		}
		m := map[string]string{}
		for i, h := range head {
			if i < len(f) {
				m[h] = f[i]
			}
		}
		rows = append(rows, m)
	}
	if head == nil {
		return nil, fmt.Errorf("empty file")
	}
	return rows, sc.Err()
}

// ReadDefects reads defects.tsv: column id, and file:line (or file) for display.
// Only those two columns are read; the description is never copied.
func ReadDefects(path string) ([]Defect, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}
	rows, err := tsv(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	seen := map[string]bool{}
	var ds []Defect
	for i, r := range rows {
		id := r["id"]
		if !idRe.MatchString(id) {
			return nil, fmt.Errorf("%s: row %d: bad or missing id", path, i+1)
		}
		if seen[id] {
			return nil, fmt.Errorf("%s: duplicate id %s", path, id)
		}
		seen[id] = true
		loc := r["file:line"]
		if loc == "" {
			loc = r["file"]
		}
		if loc != "" && !locRe.MatchString(loc) {
			return nil, fmt.Errorf("%s: %s: location is not file:line", path, id)
		}
		ds = append(ds, Defect{ID: id, Loc: loc})
	}
	if len(ds) == 0 {
		return nil, fmt.Errorf("%s: no defects", path)
	}
	return ds, nil
}

func decodeStrict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return fmt.Errorf("trailing data")
	}
	return nil
}

// ReadSast reads `crbx-fz sast compare --json`: id -> found/missed.
func ReadSast(path string) (map[string]string, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}
	var in struct {
		Results []struct{ ID, Verdict string } `json:"results"`
	}
	if err := decodeStrict(b, &in); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if len(in.Results) == 0 {
		return nil, fmt.Errorf("%s: no results (is this `sast compare --json` output?)", path)
	}
	out := map[string]string{}
	for _, r := range in.Results {
		switch r.Verdict {
		case "SEEN":
			out[r.ID] = Found
		case "NOT-SEEN":
			out[r.ID] = Missed
		default:
			return nil, fmt.Errorf("%s: %s: unknown verdict", path, r.ID)
		}
	}
	return out, nil
}

// ReadLLM reads `sastllm eval --json`: id -> cell of the sast+llm column.
// No finding on the defect: missed (SAST did not see it). Any kept finding:
// found. Else any unsure: unsure. Else any finding without verdict: not-run
// (never triaged). Else (all dropped): dropped-by-llm.
func ReadLLM(path string) (map[string]string, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}
	var in struct {
		Defects []struct {
			ID       string
			Findings struct{ Keep, Drop, Unsure, NoVerdict int }
		} `json:"defects"`
	}
	if err := decodeStrict(b, &in); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if len(in.Defects) == 0 {
		return nil, fmt.Errorf("%s: no defects (is this `sastllm eval --json` output?)", path)
	}
	out := map[string]string{}
	for _, d := range in.Defects {
		f := d.Findings
		switch {
		case f.Keep > 0:
			out[d.ID] = Found
		case f.Unsure > 0:
			out[d.ID] = Unsure
		case f.NoVerdict > 0:
			out[d.ID] = NotRun
		case f.Drop > 0:
			out[d.ID] = Dropped
		default:
			out[d.ID] = Missed
		}
	}
	return out, nil
}

// PlantOutcome maps an outcome word of plant's results.tsv to a cell. Only
// a kill is found and only a survival is missed; every other word says
// nothing about the defect and is not-run.
func PlantOutcome(w string) string {
	switch w {
	case "killed-by-seeds", "killed-by-fuzz":
		return Found
	case "survived", "known-blind":
		return Missed
	}
	return NotRun
}

// ReadPlant reads plant's results.tsv (columns defect, gen, lib, outcome; the
// detail column is never read) or a JSON list of {"defect","outcome"}.
// gen and lib select rows when given; one defect twice is an error.
// controls (optional controls.tsv) turns every row of a gen/lib whose control
// is not control-ok into not-run.
func ReadPlant(path, gen, lib, controls string) (map[string]string, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}
	type row struct{ Defect, Gen, Lib, Outcome string }
	var rows []row
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '[' {
		var js []struct{ Defect, Outcome string }
		if err := decodeStrict(b, &js); err != nil {
			return nil, fmt.Errorf("%s: %v", path, err)
		}
		for _, j := range js {
			rows = append(rows, row{Defect: j.Defect, Outcome: j.Outcome})
		}
	} else {
		ts, err := tsv(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", path, err)
		}
		for _, m := range ts {
			rows = append(rows, row{m["defect"], m["gen"], m["lib"], m["outcome"]})
		}
	}
	bad := map[[2]string]bool{}
	if controls != "" {
		cb, err := readFile(controls)
		if err != nil {
			return nil, err
		}
		cs, err := tsv(cb)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", controls, err)
		}
		for _, c := range cs {
			if c["outcome"] != "control-ok" {
				bad[[2]string{c["gen"], c["lib"]}] = true
			}
		}
	}
	out := map[string]string{}
	for _, r := range rows {
		if (gen != "" && r.Gen != gen) || (lib != "" && r.Lib != lib) {
			continue
		}
		if !idRe.MatchString(r.Defect) {
			return nil, fmt.Errorf("%s: bad defect id", path)
		}
		if _, dup := out[r.Defect]; dup {
			return nil, fmt.Errorf("%s: defect %s appears twice (several gen/lib in the file: pass --gen and --lib)", path, r.Defect)
		}
		c := PlantOutcome(r.Outcome)
		if bad[[2]string{r.Gen, r.Lib}] {
			c = NotRun
		}
		out[r.Defect] = c
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no rows (after --gen/--lib)", path)
	}
	return out, nil
}

// ReadReview reads one JSON object per line: {"id":"P01","found":"yes|no|partial"}.
// partial is unsure: it is not counted as found.
func ReadReview(path string) (map[string]string, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for i, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r struct{ ID, Found string }
		d := json.NewDecoder(strings.NewReader(line))
		d.DisallowUnknownFields()
		if err := d.Decode(&r); err != nil || d.More() {
			return nil, fmt.Errorf("%s: line %d: not one {\"id\",\"found\"} object", path, i+1)
		}
		if !idRe.MatchString(r.ID) {
			return nil, fmt.Errorf("%s: line %d: bad id", path, i+1)
		}
		if _, dup := out[r.ID]; dup {
			return nil, fmt.Errorf("%s: line %d: %s twice", path, i+1, r.ID)
		}
		switch r.Found {
		case "yes":
			out[r.ID] = Found
		case "no":
			out[r.ID] = Missed
		case "partial":
			out[r.ID] = Unsure
		default:
			return nil, fmt.Errorf("%s: line %d: found must be yes, no or partial", path, i+1)
		}
	}
	return out, nil
}
